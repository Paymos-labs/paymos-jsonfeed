package paymosjsonfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultClientTimeout is the default total wall-clock timeout per Paymos API call.
	DefaultClientTimeout = 15 * time.Second

	// MaxClientTimeout caps per-request wall-clock deadline.
	MaxClientTimeout = 120 * time.Second

	// DefaultMaxRetries matches contract.json retry.default_max_retries.
	DefaultMaxRetries = 2

	// MaxAllowedRetries caps retry attempts.
	MaxAllowedRetries = 5

	// DefaultBaseRetryDelay matches contract.json retry.default_base_delay_ms (150ms).
	DefaultBaseRetryDelay = 150 * time.Millisecond

	// DefaultMaxPages matches contract.json pagination.default_max_pages (100).
	DefaultMaxPages = 100
)

// PaymosClientConfig configures a zero-dependency, SSRF-hardened Paymos Merchant API v1 client.
type PaymosClientConfig struct {
	// Payment credentials (pk_live_* / pk_test_* + sk_live_* / sk_test_*) for
	// invoices, refunds, payment channels, and payment channel deposits.
	PaymentAPIKey    string
	PaymentAPISecret string

	// Optional Payout credentials (rk_live_* / rk_test_* + sk_live_* / sk_test_*)
	// for balances and withdrawals. If both Payment and Payout keys are provided,
	// they MUST share the same environment (live or sandbox).
	PayoutAPIKey    string
	PayoutAPISecret string

	// BaseURL defaults to CanonicalAPIBaseURL ("https://api.paymos.io").
	BaseURL string

	// AllowLoopbackHTTP allows http://127.0.0.1[:port], http://localhost[:port],
	// or http://[::1][:port] strictly for local automated testing.
	AllowLoopbackHTTP bool

	// Timeout bounds the total wall-clock duration of each API call (including retries).
	Timeout time.Duration

	// MaxRetries defaults to DefaultMaxRetries (2). Set Negative to disable retries.
	MaxRetries int

	// BaseRetryDelay defaults to DefaultBaseRetryDelay (150ms).
	BaseRetryDelay time.Duration

	// Resolver overrides DNS lookup for SSRF testing; defaults to net.DefaultResolver.
	Resolver IPResolver

	// Now overrides the clock used for X-Request-Timestamp signing.
	Now func() time.Time

	// Sleep overrides retry backoff sleep for deterministic unit tests.
	Sleep func(ctx context.Context, d time.Duration) error
}

// APIError represents an upstream Paymos Merchant API HTTP error parsed safely into
// an RFC 9457 ProblemDetails envelope without leaking credentials.
type APIError struct {
	StatusCode int
	Category   string
	Problem    ProblemDetails
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	return fmt.Sprintf("paymos api error (status=%d code=%s): %s", e.StatusCode, e.Problem.Code, e.Problem.Detail)
}

func apiErrorCategory(status int) string {
	switch status {
	case 400:
		return "validation"
	case 401:
		return "authentication"
	case 403:
		return "permission"
	case 404:
		return "not_found"
	case 409:
		return "conflict"
	case 410:
		return "gone"
	case 429:
		return "rate_limit"
	case 500:
		return "server"
	case 503:
		return "unavailable"
	default:
		if status >= 500 {
			return "server"
		}
		return "client"
	}
}

// PaymosClient is a thread-safe, zero-dependency, SSRF-hardened client for
// Paymos Merchant API v1.
type PaymosClient struct {
	mu             sync.RWMutex
	closed         bool
	baseURL        string
	paymentKey     string
	paymentSecret  []byte
	paymentMeta    *KeyMetadata
	payoutKey      string
	payoutSecret   []byte
	payoutMeta     *KeyMetadata
	httpClient     *http.Client
	transport      *http.Transport
	timeout        time.Duration
	maxRetries     int
	baseRetryDelay time.Duration
	nowFn          func() time.Time
	sleepFn        func(ctx context.Context, d time.Duration) error
}

// NewPaymosClient validates credentials, locks the API origin, and constructs an
// SSRF-hardened PaymosClient.
func NewPaymosClient(cfg PaymosClientConfig) (*PaymosClient, error) {
	rawBase := cfg.BaseURL
	if rawBase == "" {
		rawBase = CanonicalAPIBaseURL
	}
	baseURL, err := ValidateAPIBaseURL(rawBase, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}

	var (
		payMeta   *KeyMetadata
		paySecret []byte
		outMeta   *KeyMetadata
		outSecret []byte
	)

	if cfg.PaymentAPIKey != "" || cfg.PaymentAPISecret != "" {
		m, err := ValidateCredentialPair(cfg.PaymentAPIKey, cfg.PaymentAPISecret)
		if err != nil {
			return nil, fmt.Errorf("invalid payment credentials: %w", err)
		}
		if m.Role != KeyRolePayment {
			return nil, errors.New("PaymentAPIKey must be a payment key (pk_live_* or pk_test_*)")
		}
		payMeta = &m
		paySecret = []byte(cfg.PaymentAPISecret)
	}

	if cfg.PayoutAPIKey != "" || cfg.PayoutAPISecret != "" {
		m, err := ValidateCredentialPair(cfg.PayoutAPIKey, cfg.PayoutAPISecret)
		if err != nil {
			ZeroBytes(paySecret)
			return nil, fmt.Errorf("invalid payout credentials: %w", err)
		}
		if m.Role != KeyRolePayout {
			ZeroBytes(paySecret)
			return nil, errors.New("PayoutAPIKey must be a payout key (rk_live_* or rk_test_*)")
		}
		outMeta = &m
		outSecret = []byte(cfg.PayoutAPISecret)
	}

	if payMeta != nil && outMeta != nil && payMeta.Environment != outMeta.Environment {
		ZeroBytes(paySecret)
		ZeroBytes(outSecret)
		return nil, errors.New("payment and payout credentials must target the same environment (live or sandbox)")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultClientTimeout
	}
	if timeout > MaxClientTimeout {
		timeout = MaxClientTimeout
	}

	maxRetries := cfg.MaxRetries
	if maxRetries == 0 {
		maxRetries = DefaultMaxRetries
	} else if maxRetries < 0 {
		maxRetries = 0
	} else if maxRetries > MaxAllowedRetries {
		maxRetries = MaxAllowedRetries
	}

	baseDelay := cfg.BaseRetryDelay
	if baseDelay <= 0 {
		baseDelay = DefaultBaseRetryDelay
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	sleepFn := cfg.Sleep
	if sleepFn == nil {
		sleepFn = defaultContextSleep
	}

	transport := NewHardenedHTTPTransport(SSRFDialerOptions{
		AllowLoopback: cfg.AllowLoopbackHTTP,
		Resolver:      cfg.Resolver,
		DialTimeout:   timeout,
	})

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// NEVER follow 3xx redirects: prevents credential exfiltration & redirect SSRF.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &PaymosClient{
		baseURL:        baseURL,
		paymentKey:     cfg.PaymentAPIKey,
		paymentSecret:  paySecret,
		paymentMeta:    payMeta,
		payoutKey:      cfg.PayoutAPIKey,
		payoutSecret:   outSecret,
		payoutMeta:     outMeta,
		httpClient:     httpClient,
		transport:      transport,
		timeout:        timeout,
		maxRetries:     maxRetries,
		baseRetryDelay: baseDelay,
		nowFn:          nowFn,
		sleepFn:        sleepFn,
	}, nil
}

// Close zeros stored signing secret buffers in memory and closes idle HTTP connections.
func (c *PaymosClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		ZeroBytes(c.paymentSecret)
		ZeroBytes(c.payoutSecret)
		c.paymentSecret = nil
		c.payoutSecret = nil
		c.closed = true
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func defaultContextSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *PaymosClient) extraSecretsLocked() []string {
	var out []string
	if len(c.paymentSecret) > 0 {
		out = append(out, string(c.paymentSecret))
	}
	if len(c.payoutSecret) > 0 {
		out = append(out, string(c.payoutSecret))
	}
	if c.paymentKey != "" {
		out = append(out, c.paymentKey)
	}
	if c.payoutKey != "" {
		out = append(out, c.payoutKey)
	}
	return out
}

func (c *PaymosClient) doRequest(ctx context.Context, method, path string, query url.Values, bodyBytes []byte, role KeyRole, signed bool) ([]byte, int, error) {
	cleanPath, err := ValidateAPIPath(path)
	if err != nil {
		return nil, 0, err
	}
	canonQuery, err := CanonicalQuery(query)
	if err != nil {
		return nil, 0, err
	}
	if int64(len(bodyBytes)) > MaxPayloadBytes {
		return nil, 0, ErrPayloadTooLarge
	}

	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return nil, 0, errors.New("PaymosClient is closed")
	}
	var apiKey string
	var apiSecretCopy []byte
	var meta *KeyMetadata
	if signed {
		switch role {
		case KeyRolePayment:
			if c.paymentMeta == nil || len(c.paymentSecret) == 0 {
				c.mu.RUnlock()
				return nil, 0, errors.New("payment credentials (pk_*) are required for this endpoint")
			}
			apiKey = c.paymentKey
			apiSecretCopy = append([]byte(nil), c.paymentSecret...)
			meta = c.paymentMeta
		case KeyRolePayout:
			if c.payoutMeta == nil || len(c.payoutSecret) == 0 {
				c.mu.RUnlock()
				return nil, 0, errors.New("payout credentials (rk_*) are required for this endpoint")
			}
			apiKey = c.payoutKey
			apiSecretCopy = append([]byte(nil), c.payoutSecret...)
			meta = c.payoutMeta
		default:
			c.mu.RUnlock()
			return nil, 0, errors.New("unsupported API key role")
		}
	}
	extraSecrets := c.extraSecretsLocked()
	c.mu.RUnlock()
	defer ZeroBytes(apiSecretCopy)

	if signed {
		if err := ValidateKeyForRoute(*meta, cleanPath); err != nil {
			return nil, 0, err
		}
	}

	// Enforce a strict wall-clock deadline across all retry attempts.
	callCtx := ctx
	var cancel context.CancelFunc
	if deadline, has := ctx.Deadline(); !has || time.Until(deadline) > c.timeout {
		callCtx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	wallDeadline, _ := callCtx.Deadline()

	targetURL := c.baseURL + cleanPath + canonQuery
	upperMethod := strings.ToUpper(method)
	isSafeRead := upperMethod == http.MethodGet || upperMethod == http.MethodHead || upperMethod == http.MethodOptions

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if callCtx.Err() != nil {
			return nil, 0, callCtx.Err()
		}

		var bodyReader *bytes.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		} else {
			bodyReader = bytes.NewReader(nil)
		}

		req, err := http.NewRequestWithContext(callCtx, upperMethod, targetURL, bodyReader)
		if err != nil {
			return nil, 0, errors.New("failed to construct Paymos API request")
		}
		req.Header.Set("User-Agent", UserAgent)
		req.Header.Set("Accept", "application/json, application/problem+json")
		if len(bodyBytes) > 0 {
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
		}

		if signed {
			ts := c.nowFn().Unix()
			signedReq, err := SignRequest(apiKey, string(apiSecretCopy), ts, upperMethod, cleanPath, canonQuery, bodyBytes)
			if err != nil {
				return nil, 0, err
			}
			req.Header.Set(AuthorizationHeader, signedReq.Authorization)
			req.Header.Set(RequestTimestampHeader, signedReq.Timestamp)
		}

		resp, reqErr := c.httpClient.Do(req)
		if reqErr != nil {
			if isSafeRead && attempt < c.maxRetries && callCtx.Err() == nil {
				if sleepErr := c.waitBackoff(callCtx, wallDeadline, attempt, 0); sleepErr == nil {
					continue
				}
			}
			return nil, 0, fmt.Errorf("paymos API transport error: %s", SanitizeForDisplay(reqErr.Error(), extraSecrets...))
		}

		rawResp, readErr := ReadBoundedBody(resp.Body, MaxResponseBytes)
		_ = resp.Body.Close()

		// Reject 3xx redirects explicitly (never followed).
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, resp.StatusCode, &APIError{
				StatusCode: resp.StatusCode,
				Category:   "redirect_blocked",
				Problem:    NewProblemDetails(http.StatusBadGateway, "redirect_blocked", "Upstream Redirect Blocked", "Upstream API redirect responses are rejected."),
			}
		}

		if readErr != nil {
			if errors.Is(readErr, ErrPayloadTooLarge) {
				return nil, resp.StatusCode, ErrPayloadTooLarge
			}
			if isSafeRead && attempt < c.maxRetries && callCtx.Err() == nil {
				if sleepErr := c.waitBackoff(callCtx, wallDeadline, attempt, 0); sleepErr == nil {
					continue
				}
			}
			return nil, resp.StatusCode, fmt.Errorf("failed reading Paymos API response: %s", SanitizeForDisplay(readErr.Error(), extraSecrets...))
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return rawResp, resp.StatusCode, nil
		}

		retryAfter := parseRetryAfterHeader(resp.Header.Get("Retry-After"), c.nowFn())
		shouldRetry := false
		if resp.StatusCode == http.StatusTooManyRequests && (isSafeRead || upperMethod == http.MethodPost) {
			shouldRetry = true
		} else if resp.StatusCode >= 500 && resp.StatusCode <= 599 && isSafeRead {
			shouldRetry = true
		}

		if shouldRetry && attempt < c.maxRetries && callCtx.Err() == nil {
			if sleepErr := c.waitBackoff(callCtx, wallDeadline, attempt, retryAfter); sleepErr == nil {
				continue
			}
		}

		return nil, resp.StatusCode, parseUpstreamAPIError(resp.StatusCode, rawResp, retryAfter, extraSecrets...)
	}

	return nil, 0, errors.New("paymos API request exhausted retry budget")
}

func (c *PaymosClient) waitBackoff(ctx context.Context, wallDeadline time.Time, attempt int, retryAfter time.Duration) error {
	delay := c.baseRetryDelay << attempt
	if delay > 10*time.Second {
		delay = 10 * time.Second
	}
	if retryAfter > delay {
		delay = retryAfter
	}
	remaining := time.Until(wallDeadline)
	if remaining <= 0 || delay >= remaining {
		return context.DeadlineExceeded
	}
	return c.sleepFn(ctx, delay)
}

func parseRetryAfterHeader(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs > 0 {
		if secs > 60 {
			secs = 60
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d > 0 {
			if d > 60*time.Second {
				d = 60 * time.Second
			}
			return d
		}
	}
	return 0
}

func parseUpstreamAPIError(status int, raw []byte, retryAfter time.Duration, extraSecrets ...string) *APIError {
	cat := apiErrorCategory(status)
	fallback := NewProblemDetails(status, cat, http.StatusText(status), "Paymos API request failed.", extraSecrets...)
	if len(raw) > 0 {
		if obj, err := DecodeStrictRFC8259Object(raw); err == nil {
			p := ProblemDetails{
				Status: status,
				Code:   cat,
				Title:  http.StatusText(status),
				Detail: "Paymos API request failed.",
			}
			if s, ok := obj["type"].(string); ok && s != "" {
				p.Type = s
			}
			if s, ok := obj["title"].(string); ok && s != "" {
				p.Title = s
			}
			if s, ok := obj["detail"].(string); ok && s != "" {
				p.Detail = s
			}
			if s, ok := obj["code"].(string); ok && s != "" {
				p.Code = s
			}
			if s, ok := obj["field"].(string); ok && s != "" {
				p.Field = s
			}
			if errsRaw, ok := obj["errors"].([]any); ok {
				for _, item := range errsRaw {
					if m, ok := item.(map[string]any); ok {
						fe := FieldError{}
						if s, ok := m["code"].(string); ok {
							fe.Code = s
						}
						if s, ok := m["field"].(string); ok {
							fe.Field = s
						}
						if s, ok := m["message"].(string); ok {
							fe.Message = s
						}
						p.Errors = append(p.Errors, fe)
					}
				}
			}
			fallback = SanitizeProblemDetails(p, extraSecrets...)
		}
	}
	return &APIError{
		StatusCode: status,
		Category:   cat,
		Problem:    fallback,
		RetryAfter: retryAfter,
	}
}

// ---------------------------------------------------------------------------
// 1. System: GET /v1/time (unsigned)
// ---------------------------------------------------------------------------

// GetServerTime calls unsigned GET /v1/time and returns the exact server_time Unix seconds.
func (c *PaymosClient) GetServerTime(ctx context.Context) (int64, error) {
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/time", nil, nil, "", false)
	if err != nil {
		return 0, err
	}
	obj, err := DecodeStrictRFC8259Object(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid /v1/time response: %w", err)
	}
	ts, ok := StrictJSONInt64(obj["server_time"])
	if !ok || ts < 1 || ts > MaxUnixTimestamp {
		return 0, errors.New("invalid server_time in /v1/time response")
	}
	return ts, nil
}

// ---------------------------------------------------------------------------
// 2. Balances: GET /v1/balances (Payout rk_* ONLY, top-level JSON array!)
// ---------------------------------------------------------------------------

// BalanceItem represents a single asset entry returned by GET /v1/balances.
type BalanceItem struct {
	Currency  string `json:"currency"`
	Available string `json:"available"`
}

// GetBalances calls GET /v1/balances (Payout rk_* ONLY) and parses the top-level JSON array.
func (c *PaymosClient) GetBalances(ctx context.Context) ([]BalanceItem, error) {
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/balances", nil, nil, KeyRolePayout, true)
	if err != nil {
		return nil, err
	}
	arr, err := DecodeStrictRFC8259Array(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid /v1/balances response (expected top-level JSON array): %w", err)
	}
	if err := AssertNoNumericFinancialFields(arr); err != nil {
		return nil, err
	}
	if err := AssertNoCredentialLeak(arr); err != nil {
		return nil, err
	}

	items := make([]BalanceItem, 0, len(arr))
	for _, elem := range arr {
		m, ok := elem.(map[string]any)
		if !ok {
			return nil, errors.New("balance entry must be a JSON object")
		}
		cur, ok1 := m["currency"].(string)
		avail, ok2 := m["available"].(string)
		if !ok1 || !ok2 {
			return nil, errors.New("balance entry requires string currency and available fields")
		}
		normCur, _, err := ValidateCryptoCurrency(cur)
		if err != nil {
			return nil, fmt.Errorf("invalid balance currency: %w", err)
		}
		if err := ValidateNonNegativeDecimal18(avail); err != nil {
			return nil, fmt.Errorf("invalid balance available amount: %w", err)
		}
		items = append(items, BalanceItem{Currency: normCur, Available: avail})
	}
	return items, nil
}

// ---------------------------------------------------------------------------
// 3. Invoices: GET /v1/invoices, GET /v1/invoices/{id}, POST /v1/invoices,
//    POST /v1/invoices/{id}/confirm-payment, POST /v1/invoices/{id}/cancel
// ---------------------------------------------------------------------------

// ListInvoicesParams defines the EXACT closed 7 query parameters of GET /v1/invoices
// (limit, cursor, status[], external_order_id, created_from, created_to, project_id — NO client_id).
type ListInvoicesParams struct {
	Limit           int
	Cursor          string
	Statuses        []InvoiceStatus
	ExternalOrderID string
	CreatedFrom     *int64
	CreatedTo       *int64
	ProjectID       string
}

// InvoiceListResponse represents a paginated GET /v1/invoices response.
type InvoiceListResponse struct {
	Items      []map[string]any
	NextCursor *string
}

// ListInvoices calls GET /v1/invoices with Payment credentials (pk_*).
func (c *PaymosClient) ListInvoices(ctx context.Context, p ListInvoicesParams) (InvoiceListResponse, error) {
	q := make(url.Values)
	if err := addLimitCursorQuery(q, p.Limit, p.Cursor); err != nil {
		return InvoiceListResponse{}, err
	}
	seen := make(map[InvoiceStatus]struct{}, len(p.Statuses))
	for _, st := range p.Statuses {
		parsed, ok := ParseInvoiceStatus(string(st))
		if !ok {
			return InvoiceListResponse{}, fmt.Errorf("invalid invoice status filter: %q", SanitizeForDisplay(string(st)))
		}
		if _, dup := seen[parsed]; dup {
			return InvoiceListResponse{}, fmt.Errorf("duplicate status filter %q", parsed)
		}
		seen[parsed] = struct{}{}
		q.Add("status", string(parsed))
	}
	if p.ExternalOrderID != "" {
		ext, err := validateExternalOrderIDImpl(p.ExternalOrderID, 128, false)
		if err != nil {
			return InvoiceListResponse{}, err
		}
		q.Set("external_order_id", ext)
	}
	if err := addUnixRangeQuery(q, p.CreatedFrom, p.CreatedTo); err != nil {
		return InvoiceListResponse{}, err
	}
	if p.ProjectID != "" {
		prj, err := ValidateProjectID(p.ProjectID)
		if err != nil {
			return InvoiceListResponse{}, err
		}
		q.Set("project_id", prj)
	}

	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/invoices", q, nil, KeyRolePayment, true)
	if err != nil {
		return InvoiceListResponse{}, err
	}
	items, nextCursor, err := decodeCursorListResponse(raw)
	if err != nil {
		return InvoiceListResponse{}, err
	}
	for _, item := range items {
		if err := validateInvoiceObjectResponse(item); err != nil {
			return InvoiceListResponse{}, err
		}
	}
	return InvoiceListResponse{Items: items, NextCursor: nextCursor}, nil
}

// GetInvoice fetches GET /v1/invoices/{id} with Payment credentials (pk_*).
func (c *PaymosClient) GetInvoice(ctx context.Context, invoiceID string) (map[string]any, error) {
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/invoices/"+cleanID, nil, nil, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	return decodeValidatedInvoiceResponse(raw)
}

// CreateInvoiceProduct represents a single line item on POST /v1/invoices.
type CreateInvoiceProduct struct {
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Quantity    int    `json:"quantity"`
	UnitAmount  string `json:"unit_amount"`
}

// CreateInvoiceRequest defines the canonical POST /v1/invoices payload.
type CreateInvoiceRequest struct {
	ProjectID          string                 `json:"project_id"`
	Amount             string                 `json:"amount"`
	Currency           string                 `json:"currency"`
	Network            string                 `json:"network,omitempty"`
	ExternalOrderID    string                 `json:"external_order_id"`
	CustomerFeePercent *int                   `json:"customer_fee_percent,omitempty"`
	ClientID           string                 `json:"client_id,omitempty"`
	Products           []CreateInvoiceProduct `json:"products,omitempty"`
}

// CreateInvoice validates and calls POST /v1/invoices with Payment credentials (pk_*).
// Enforces:
//   - case-sensitive lowercase "wgt_" ban on external_order_id (WGT_* allowed)
//   - fiat + network ban
//   - customer_fee_percent in 0..100
//   - products 1..50 items with title (<=200 runes), optional description (<=2000 runes),
//     quantity in 1..2147483647 (Int32 max), and canonical decimal string unit_amount.
func (c *PaymosClient) CreateInvoice(ctx context.Context, req CreateInvoiceRequest) (map[string]any, error) {
	prjID, err := ValidateProjectID(req.ProjectID)
	if err != nil {
		return nil, err
	}
	amt, cur, err := ValidateAmountForCurrency(req.Amount, req.Currency)
	if err != nil {
		return nil, err
	}
	extID, err := ValidateInvoiceExternalOrderID(req.ExternalOrderID)
	if err != nil {
		return nil, err
	}

	payload := CreateInvoiceRequest{
		ProjectID:       prjID,
		Amount:          amt,
		Currency:        cur,
		ExternalOrderID: extID,
	}

	if req.Network != "" {
		if IsFiatCurrency(cur) {
			return nil, errors.New("network must not be specified for fiat-denominated invoices")
		}
		wireNet, err := ValidateDepositNetwork(req.Network)
		if err != nil {
			return nil, err
		}
		if !IsAssetCompatibleWithNetwork(cur, wireNet, false) {
			return nil, fmt.Errorf("asset %s is not supported on deposit network %s", cur, wireNet)
		}
		payload.Network = wireNet
	}

	if req.CustomerFeePercent != nil {
		v := *req.CustomerFeePercent
		if v < 0 || v > 100 {
			return nil, errors.New("customer_fee_percent must be an integer between 0 and 100")
		}
		payload.CustomerFeePercent = &v
	}

	if req.ClientID != "" {
		cid, err := ValidateClientID(req.ClientID)
		if err != nil {
			return nil, err
		}
		payload.ClientID = cid
	}

	if req.Products != nil {
		if len(req.Products) < 1 || len(req.Products) > 50 {
			return nil, errors.New("products must contain between 1 and 50 items when provided")
		}
		cleanProds := make([]CreateInvoiceProduct, len(req.Products))
		for i, prod := range req.Products {
			if !utf8.ValidString(prod.Title) || ContainsControlChar(prod.Title) {
				return nil, fmt.Errorf("products[%d].title must be valid UTF-8 without controls", i)
			}
			title := strings.TrimSpace(prod.Title)
			if title == "" || utf8.RuneCountInString(title) > 200 {
				return nil, fmt.Errorf("products[%d].title must be 1..200 Unicode characters", i)
			}
			if ContainsAnchoredSecretPrefix(title) || RedactSecrets(title) != title {
				return nil, fmt.Errorf("products[%d].title must not contain credentials", i)
			}
			var desc string
			if prod.Description != "" {
				if !utf8.ValidString(prod.Description) || ContainsControlChar(prod.Description) {
					return nil, fmt.Errorf("products[%d].description must be valid UTF-8 without controls", i)
				}
				desc = strings.TrimSpace(prod.Description)
				if utf8.RuneCountInString(desc) > 2000 {
					return nil, fmt.Errorf("products[%d].description must not exceed 2000 Unicode characters", i)
				}
				if ContainsAnchoredSecretPrefix(desc) || RedactSecrets(desc) != desc {
					return nil, fmt.Errorf("products[%d].description must not contain credentials", i)
				}
			}
			if prod.Quantity < 1 || prod.Quantity > math.MaxInt32 {
				return nil, fmt.Errorf("products[%d].quantity must be between 1 and %d", i, math.MaxInt32)
			}
			unitAmt, err := ValidateProductUnitAmount(prod.UnitAmount)
			if err != nil {
				return nil, fmt.Errorf("products[%d].unit_amount: %w", i, err)
			}
			cleanProds[i] = CreateInvoiceProduct{
				Title:       title,
				Description: desc,
				Quantity:    prod.Quantity,
				UnitAmount:  unitAmt,
			}
		}
		payload.Products = cleanProds
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/invoices", nil, body, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	return decodeValidatedInvoiceResponse(raw)
}

// ConfirmPaymentRequest is the exact 2-field body for POST /v1/invoices/{id}/confirm-payment.
type ConfirmPaymentRequest struct {
	Currency string `json:"currency"`
	Network  string `json:"network"`
}

// ConfirmInvoicePayment locks currency and network on an awaiting_client invoice.
func (c *PaymosClient) ConfirmInvoicePayment(ctx context.Context, invoiceID string, req ConfirmPaymentRequest) (map[string]any, error) {
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return nil, err
	}
	cur, _, err := ValidateCryptoCurrency(req.Currency)
	if err != nil {
		return nil, err
	}
	wireNet, err := ValidateDepositNetwork(req.Network)
	if err != nil {
		return nil, err
	}
	if !IsAssetCompatibleWithNetwork(cur, wireNet, false) {
		return nil, fmt.Errorf("asset %s is not supported on deposit network %s", cur, wireNet)
	}
	body, err := json.Marshal(ConfirmPaymentRequest{Currency: cur, Network: wireNet})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/invoices/"+cleanID+"/confirm-payment", nil, body, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	return decodeValidatedInvoiceResponse(raw)
}

// CancelInvoice cancels an awaiting_client invoice with a 1..500 UTF-16 code-unit reason.
func (c *PaymosClient) CancelInvoice(ctx context.Context, invoiceID, reason string) (map[string]any, error) {
	cleanID, err := ValidateInvoiceID(invoiceID)
	if err != nil {
		return nil, err
	}
	cleanReason, err := ValidateCancellationReason(reason)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Reason string `json:"reason"`
	}{Reason: cleanReason})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/invoices/"+cleanID+"/cancel", nil, body, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	return decodeValidatedInvoiceResponse(raw)
}

// ---------------------------------------------------------------------------
// 4. Payment Channels: GET /v1/payment-channels, POST /v1/payment-channels,
//    GET /v1/payment-channels/{id}
// ---------------------------------------------------------------------------

// ListPaymentChannelsParams defines the closed 5 query parameters of GET /v1/payment-channels.
type ListPaymentChannelsParams struct {
	Limit      int
	Cursor     string
	Statuses   []PaymentChannelStatus
	ExternalID string
	ProjectID  string
}

// PaymentChannelListResponse represents a paginated GET /v1/payment-channels response.
type PaymentChannelListResponse struct {
	Items      []map[string]any
	NextCursor *string
}

// ListPaymentChannels calls GET /v1/payment-channels with Payment credentials (pk_*).
func (c *PaymosClient) ListPaymentChannels(ctx context.Context, p ListPaymentChannelsParams) (PaymentChannelListResponse, error) {
	q := make(url.Values)
	if err := addLimitCursorQuery(q, p.Limit, p.Cursor); err != nil {
		return PaymentChannelListResponse{}, err
	}
	seen := make(map[PaymentChannelStatus]struct{}, len(p.Statuses))
	for _, st := range p.Statuses {
		if !IsPaymentChannelStatus(string(st)) {
			return PaymentChannelListResponse{}, fmt.Errorf("invalid payment channel status filter: %q", SanitizeForDisplay(string(st)))
		}
		if _, dup := seen[st]; dup {
			return PaymentChannelListResponse{}, fmt.Errorf("duplicate payment channel status filter %q", st)
		}
		seen[st] = struct{}{}
		q.Add("status", string(st))
	}
	if p.ExternalID != "" {
		ext, err := ValidatePaymentChannelExternalID(p.ExternalID)
		if err != nil {
			return PaymentChannelListResponse{}, err
		}
		q.Set("external_id", ext)
	}
	if p.ProjectID != "" {
		prj, err := ValidateProjectID(p.ProjectID)
		if err != nil {
			return PaymentChannelListResponse{}, err
		}
		q.Set("project_id", prj)
	}

	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/payment-channels", q, nil, KeyRolePayment, true)
	if err != nil {
		return PaymentChannelListResponse{}, err
	}
	items, nextCursor, err := decodeCursorListResponse(raw)
	if err != nil {
		return PaymentChannelListResponse{}, err
	}
	for _, item := range items {
		if err := validatePaymentChannelObject(item); err != nil {
			return PaymentChannelListResponse{}, err
		}
	}
	return PaymentChannelListResponse{Items: items, NextCursor: nextCursor}, nil
}

// CreatePaymentChannelRequest is the exact 2-field POST /v1/payment-channels body.
type CreatePaymentChannelRequest struct {
	ProjectID  string `json:"project_id"`
	ExternalID string `json:"external_id"`
}

// CreatePaymentChannel calls POST /v1/payment-channels with Payment credentials (pk_*).
// Supports "provisioning" networks where address and minimum_deposit are omitted.
func (c *PaymosClient) CreatePaymentChannel(ctx context.Context, req CreatePaymentChannelRequest) (map[string]any, error) {
	prjID, err := ValidateProjectID(req.ProjectID)
	if err != nil {
		return nil, err
	}
	extID, err := ValidatePaymentChannelExternalID(req.ExternalID)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(CreatePaymentChannelRequest{ProjectID: prjID, ExternalID: extID})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/payment-channels", nil, body, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validatePaymentChannelObject(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// GetPaymentChannel fetches GET /v1/payment-channels/{id} with Payment credentials (pk_*).
func (c *PaymosClient) GetPaymentChannel(ctx context.Context, channelID string) (map[string]any, error) {
	cleanID, err := ValidatePaymentChannelID(channelID)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/payment-channels/"+cleanID, nil, nil, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validatePaymentChannelObject(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func validatePaymentChannelObject(obj map[string]any) error {
	if rawStatus, ok := obj["status"].(string); ok && rawStatus != "" {
		if !IsPaymentChannelStatus(rawStatus) {
			return fmt.Errorf("invalid payment channel status %q", SanitizeForDisplay(rawStatus))
		}
	}
	// Validate networks array if present: "provisioning" entries may omit address & minimum_deposit.
	if rawNets, exists := obj["networks"]; exists && rawNets != nil {
		nets, ok := rawNets.([]any)
		if !ok {
			return errors.New("payment channel networks must be an array")
		}
		for _, n := range nets {
			nm, ok := n.(map[string]any)
			if !ok {
				return errors.New("payment channel network entry must be an object")
			}
			netStatus, _ := nm["status"].(string)
			if netStatus != "" && !IsPaymentChannelStatus(netStatus) {
				return fmt.Errorf("invalid payment channel network status %q", SanitizeForDisplay(netStatus))
			}
			// If address or minimum_deposit is present on any entry, validate string type.
			if rawAddr, hasAddr := nm["address"]; hasAddr && rawAddr != nil {
				if _, ok := rawAddr.(string); !ok {
					return errors.New("payment channel network address must be a string")
				}
			}
			if rawMin, hasMin := nm["minimum_deposit"]; hasMin && rawMin != nil {
				s, ok := rawMin.(string)
				if !ok {
					return errors.New("payment channel network minimum_deposit must be a string")
				}
				if err := ValidateNonNegativeDecimal18(s); err != nil {
					return fmt.Errorf("invalid payment channel minimum_deposit: %w", err)
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 5. Payment Channel Deposits: GET /v1/payment-channel-deposits,
//    GET /v1/payment-channel-deposits/{id}
// ---------------------------------------------------------------------------

// ListPaymentChannelDepositsParams defines the EXACT closed 5 query parameters of
// GET /v1/payment-channel-deposits (NO status filter!).
type ListPaymentChannelDepositsParams struct {
	Limit            int
	Cursor           string
	ProjectID        string
	PaymentChannelID string
	ConfirmedFrom    *int64
}

// DepositFeedBlockage represents the optional paired blocked metadata on
// GET /v1/payment-channel-deposits.
type DepositFeedBlockage struct {
	DepositID string `json:"deposit_id"`
	Reason    string `json:"reason"`
}

// PaymentChannelDepositListResponse represents a paginated GET /v1/payment-channel-deposits response.
// NextCursor is ALWAYS a non-null string (even when Items is empty).
type PaymentChannelDepositListResponse struct {
	Items      []map[string]any
	NextCursor string
	Blocked    *DepositFeedBlockage
}

// ListPaymentChannelDeposits calls GET /v1/payment-channel-deposits with Payment credentials (pk_*).
// Requires non-null string next_cursor and validates paired blocked.{deposit_id, reason}.
func (c *PaymosClient) ListPaymentChannelDeposits(ctx context.Context, p ListPaymentChannelDepositsParams) (PaymentChannelDepositListResponse, error) {
	q := make(url.Values)
	if err := addLimitCursorQuery(q, p.Limit, p.Cursor); err != nil {
		return PaymentChannelDepositListResponse{}, err
	}
	if p.ProjectID != "" {
		prj, err := ValidateProjectID(p.ProjectID)
		if err != nil {
			return PaymentChannelDepositListResponse{}, err
		}
		q.Set("project_id", prj)
	}
	if p.PaymentChannelID != "" {
		pch, err := ValidatePaymentChannelID(p.PaymentChannelID)
		if err != nil {
			return PaymentChannelDepositListResponse{}, err
		}
		q.Set("payment_channel_id", pch)
	}
	if p.ConfirmedFrom != nil {
		cf := *p.ConfirmedFrom
		if cf < 0 || cf > MaxListUnixTimestamp {
			return PaymentChannelDepositListResponse{}, errors.New("confirmed_from must be a valid Unix second timestamp")
		}
		q.Set("confirmed_from", strconv.FormatInt(cf, 10))
	}

	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/payment-channel-deposits", q, nil, KeyRolePayment, true)
	if err != nil {
		return PaymentChannelDepositListResponse{}, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return PaymentChannelDepositListResponse{}, err
	}

	rawItems, ok := obj["items"].([]any)
	if !ok {
		return PaymentChannelDepositListResponse{}, errors.New("payment-channel-deposits response requires items array")
	}
	items := make([]map[string]any, 0, len(rawItems))
	for _, el := range rawItems {
		m, ok := el.(map[string]any)
		if !ok {
			return PaymentChannelDepositListResponse{}, errors.New("payment channel deposit item must be an object")
		}
		if err := validatePaymentChannelDepositObject(m); err != nil {
			return PaymentChannelDepositListResponse{}, err
		}
		items = append(items, m)
	}

	// Wire contract: next_cursor is ALWAYS a non-null string (even when items is empty).
	rawNC, hasNC := obj["next_cursor"]
	if !hasNC || rawNC == nil {
		return PaymentChannelDepositListResponse{}, errors.New("payment-channel-deposits response requires non-null string next_cursor")
	}
	nextCursor, ok := rawNC.(string)
	if !ok || ContainsControlChar(nextCursor) {
		return PaymentChannelDepositListResponse{}, errors.New("payment-channel-deposits next_cursor must be a valid string")
	}

	var blocked *DepositFeedBlockage
	if rawBlocked, hasBlocked := obj["blocked"]; hasBlocked && rawBlocked != nil {
		bm, ok := rawBlocked.(map[string]any)
		if !ok {
			return PaymentChannelDepositListResponse{}, errors.New("payment-channel-deposits blocked field must be an object")
		}
		depIDRaw, ok1 := bm["deposit_id"].(string)
		reasonRaw, ok2 := bm["reason"].(string)
		if !ok1 || !ok2 || depIDRaw == "" || reasonRaw == "" {
			return PaymentChannelDepositListResponse{}, errors.New("payment-channel-deposits blocked must pair non-empty deposit_id and reason")
		}
		depID, err := ValidatePaymentChannelDepositID(depIDRaw)
		if err != nil {
			return PaymentChannelDepositListResponse{}, fmt.Errorf("invalid blocked.deposit_id: %w", err)
		}
		if !IsDepositBlockageReason(reasonRaw) {
			return PaymentChannelDepositListResponse{}, fmt.Errorf("invalid blocked.reason: %q", SanitizeForDisplay(reasonRaw))
		}
		blocked = &DepositFeedBlockage{DepositID: depID, Reason: reasonRaw}
	}

	return PaymentChannelDepositListResponse{
		Items:      items,
		NextCursor: nextCursor,
		Blocked:    blocked,
	}, nil
}

// IteratePaymentChannelDeposits paginates GET /v1/payment-channel-deposits, ALWAYS
// re-sending confirmed_from on page 2+, stopping when items is empty or next_cursor
// repeats / empties, and enforcing maxPages (default 100).
func (c *PaymosClient) IteratePaymentChannelDeposits(ctx context.Context, params ListPaymentChannelDepositsParams, maxPages int, onPage func(PaymentChannelDepositListResponse) error) error {
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	curParams := params
	seenCursors := make(map[string]struct{})
	if curParams.Cursor != "" {
		seenCursors[curParams.Cursor] = struct{}{}
	}
	for page := 0; page < maxPages; page++ {
		res, err := c.ListPaymentChannelDeposits(ctx, curParams)
		if err != nil {
			return err
		}
		if onPage != nil {
			if err := onPage(res); err != nil {
				return err
			}
		}
		if len(res.Items) == 0 || res.NextCursor == "" || res.NextCursor == curParams.Cursor {
			return nil
		}
		if _, dup := seenCursors[res.NextCursor]; dup {
			return errors.New("pagination aborted: repeated next_cursor detected")
		}
		seenCursors[res.NextCursor] = struct{}{}
		curParams.Cursor = res.NextCursor
		// curParams.ConfirmedFrom is intentionally preserved and re-sent on page 2+!
	}
	return nil
}

// GetPaymentChannelDeposit fetches GET /v1/payment-channel-deposits/{id} with Payment credentials (pk_*).
func (c *PaymosClient) GetPaymentChannelDeposit(ctx context.Context, depositID string) (map[string]any, error) {
	cleanID, err := ValidatePaymentChannelDepositID(depositID)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/payment-channel-deposits/"+cleanID, nil, nil, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validatePaymentChannelDepositObject(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func validatePaymentChannelDepositObject(obj map[string]any) error {
	rawIsTest, hasIsTest := obj["is_test"]
	if !hasIsTest || rawIsTest == nil {
		return errors.New("payment channel deposit requires boolean is_test")
	}
	isTest, ok := rawIsTest.(bool)
	if !ok {
		return errors.New("payment channel deposit is_test must be a boolean")
	}
	status, _ := obj["status"].(string)
	if status != "" && !IsPaymentChannelDepositStatus(status) {
		return fmt.Errorf("invalid payment channel deposit status %q", SanitizeForDisplay(status))
	}
	if rawFinal, exists := obj["is_final"]; exists && rawFinal != nil {
		isFinal, ok := rawFinal.(bool)
		if !ok {
			return errors.New("payment channel deposit is_final must be boolean")
		}
		// Wire invariant: is_final is true ONLY for confirmed (never reorged or confirming).
		if isFinal && status != "" && status != string(DepositConfirmed) {
			return errors.New("payment channel deposit is_final=true is only valid for confirmed status")
		}
		if !isFinal && status == string(DepositConfirmed) {
			return errors.New("payment channel deposit confirmed must not report is_final=false")
		}
	}
	if err := validateChainIDsInData(obj, isTest); err != nil {
		return err
	}
	return nil
}

func validateRefundObject(obj map[string]any) error {
	rawIsTest, hasIsTest := obj["is_test"]
	if !hasIsTest || rawIsTest == nil {
		return errors.New("refund response requires boolean is_test")
	}
	isTest, ok := rawIsTest.(bool)
	if !ok {
		return errors.New("refund response is_test must be a boolean")
	}
	if err := validateChainIDsInData(obj, isTest); err != nil {
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// 6. Withdrawals: GET /v1/withdrawals, GET /v1/withdrawals/{id},
//    POST /v1/withdrawals (strictly 5 fields), POST /v1/withdrawals/{id}/cancel
// ---------------------------------------------------------------------------

// ListWithdrawalsParams defines the closed 6 query parameters of GET /v1/withdrawals.
type ListWithdrawalsParams struct {
	Limit           int
	Cursor          string
	Statuses        []WithdrawalStatus
	ExternalOrderID string
	CreatedFrom     *int64
	CreatedTo       *int64
}

// WithdrawalListResponse represents a paginated GET /v1/withdrawals response.
type WithdrawalListResponse struct {
	Items      []map[string]any
	NextCursor *string
}

// ListWithdrawals calls GET /v1/withdrawals with Payout credentials (rk_*).
func (c *PaymosClient) ListWithdrawals(ctx context.Context, p ListWithdrawalsParams) (WithdrawalListResponse, error) {
	q := make(url.Values)
	if err := addLimitCursorQuery(q, p.Limit, p.Cursor); err != nil {
		return WithdrawalListResponse{}, err
	}
	seen := make(map[WithdrawalStatus]struct{}, len(p.Statuses))
	for _, st := range p.Statuses {
		if !IsWithdrawalListStatus(string(st)) {
			return WithdrawalListResponse{}, fmt.Errorf("invalid withdrawal status filter: %q", SanitizeForDisplay(string(st)))
		}
		if _, dup := seen[st]; dup {
			return WithdrawalListResponse{}, fmt.Errorf("duplicate withdrawal status filter %q", st)
		}
		seen[st] = struct{}{}
		q.Add("status", string(st))
	}
	if p.ExternalOrderID != "" {
		ext, err := ValidateWithdrawalExternalOrderID(p.ExternalOrderID)
		if err != nil {
			return WithdrawalListResponse{}, err
		}
		q.Set("external_order_id", ext)
	}
	if err := addUnixRangeQuery(q, p.CreatedFrom, p.CreatedTo); err != nil {
		return WithdrawalListResponse{}, err
	}

	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/withdrawals", q, nil, KeyRolePayout, true)
	if err != nil {
		return WithdrawalListResponse{}, err
	}
	items, nextCursor, err := decodeCursorListResponse(raw)
	if err != nil {
		return WithdrawalListResponse{}, err
	}
	return WithdrawalListResponse{Items: items, NextCursor: nextCursor}, nil
}

// GetWithdrawal fetches GET /v1/withdrawals/{id} with Payout credentials (rk_*).
func (c *PaymosClient) GetWithdrawal(ctx context.Context, withdrawalID string) (map[string]any, error) {
	cleanID, err := ValidateWithdrawalID(withdrawalID)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/withdrawals/"+cleanID, nil, nil, KeyRolePayout, true)
	if err != nil {
		return nil, err
	}
	return decodeStrictValidatedObject(raw)
}

// CreateWithdrawalRequest defines the exact 5-field POST /v1/withdrawals payload.
type CreateWithdrawalRequest struct {
	DestinationAddress string `json:"destination_address"`
	Network            string `json:"network"`
	Currency           string `json:"currency"`
	Amount             string `json:"amount"`
	ExternalOrderID    string `json:"external_order_id"`
}

// CreateWithdrawal validates all 5 fields (11 withdrawal networks rejecting NEAR/SUI,
// TRON Base58Check/EVM/TON/SOL address, crypto currency compatibility, decimal amount,
// external_order_id <=200 without wgt_ ban) and calls POST /v1/withdrawals (Payout rk_*).
func (c *PaymosClient) CreateWithdrawal(ctx context.Context, req CreateWithdrawalRequest) (map[string]any, error) {
	wireNet, err := ValidateWithdrawalNetwork(req.Network)
	if err != nil {
		return nil, err
	}
	cur, _, err := ValidateCryptoCurrency(req.Currency)
	if err != nil {
		return nil, err
	}
	if !IsAssetCompatibleWithNetwork(cur, wireNet, true) {
		return nil, fmt.Errorf("asset %s is not supported for withdrawal on network %s", cur, wireNet)
	}
	if err := ValidateDestinationAddress(req.DestinationAddress, wireNet); err != nil {
		return nil, err
	}
	amt, _, err := ValidateAmountForCurrency(req.Amount, cur)
	if err != nil {
		return nil, err
	}
	extID, err := ValidateWithdrawalExternalOrderID(req.ExternalOrderID)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(CreateWithdrawalRequest{
		DestinationAddress: req.DestinationAddress,
		Network:            wireNet,
		Currency:           cur,
		Amount:             amt,
		ExternalOrderID:    extID,
	})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/withdrawals", nil, body, KeyRolePayout, true)
	if err != nil {
		return nil, err
	}
	return decodeStrictValidatedObject(raw)
}

// CancelWithdrawal calls POST /v1/withdrawals/{id}/cancel (Payout rk_*) with a 1..500 UTF-16 reason.
func (c *PaymosClient) CancelWithdrawal(ctx context.Context, withdrawalID, reason string) (map[string]any, error) {
	cleanID, err := ValidateWithdrawalID(withdrawalID)
	if err != nil {
		return nil, err
	}
	cleanReason, err := ValidateCancellationReason(reason)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Reason string `json:"reason"`
	}{Reason: cleanReason})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/withdrawals/"+cleanID+"/cancel", nil, body, KeyRolePayout, true)
	if err != nil {
		return nil, err
	}
	return decodeStrictValidatedObject(raw)
}

// ---------------------------------------------------------------------------
// 7. Refunds: GET /v1/refunds (RFC 3339), GET /v1/refunds/{id}, POST /v1/refunds
// ---------------------------------------------------------------------------

// ListRefundsParams defines the closed 6 query parameters of GET /v1/refunds.
// CreatedFrom and CreatedTo MUST be strict RFC 3339 timestamps with timezone.
type ListRefundsParams struct {
	Limit       int
	Cursor      string
	InvoiceID   string
	Statuses    []WithdrawalStatus
	CreatedFrom string
	CreatedTo   string
}

// RefundListResponse represents a paginated GET /v1/refunds response.
type RefundListResponse struct {
	Items      []map[string]any
	NextCursor *string
}

// ListRefunds calls GET /v1/refunds with Payment credentials (pk_*), enforcing RFC 3339 dates.
func (c *PaymosClient) ListRefunds(ctx context.Context, p ListRefundsParams) (RefundListResponse, error) {
	q := make(url.Values)
	if err := addLimitCursorQuery(q, p.Limit, p.Cursor); err != nil {
		return RefundListResponse{}, err
	}
	if p.InvoiceID != "" {
		invID, err := ValidateInvoiceID(p.InvoiceID)
		if err != nil {
			return RefundListResponse{}, err
		}
		q.Set("invoice_id", invID)
	}
	seen := make(map[WithdrawalStatus]struct{}, len(p.Statuses))
	for _, st := range p.Statuses {
		if !IsWithdrawalListStatus(string(st)) {
			return RefundListResponse{}, fmt.Errorf("invalid refund status filter: %q", SanitizeForDisplay(string(st)))
		}
		if _, dup := seen[st]; dup {
			return RefundListResponse{}, fmt.Errorf("duplicate refund status filter %q", st)
		}
		seen[st] = struct{}{}
		q.Add("status", string(st))
	}

	var fromTime, toTime time.Time
	if p.CreatedFrom != "" {
		t, err := ParseStrictRFC3339(p.CreatedFrom)
		if err != nil {
			return RefundListResponse{}, fmt.Errorf("invalid created_from (expected RFC 3339): %w", err)
		}
		fromTime = t
		q.Set("created_from", p.CreatedFrom)
	}
	if p.CreatedTo != "" {
		t, err := ParseStrictRFC3339(p.CreatedTo)
		if err != nil {
			return RefundListResponse{}, fmt.Errorf("invalid created_to (expected RFC 3339): %w", err)
		}
		toTime = t
		q.Set("created_to", p.CreatedTo)
	}
	if !fromTime.IsZero() && !toTime.IsZero() && !fromTime.Before(toTime) {
		return RefundListResponse{}, errors.New("created_from must be strictly before created_to")
	}

	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/refunds", q, nil, KeyRolePayment, true)
	if err != nil {
		return RefundListResponse{}, err
	}
	items, nextCursor, err := decodeCursorListResponse(raw)
	if err != nil {
		return RefundListResponse{}, err
	}
	for _, item := range items {
		if err := validateRefundObject(item); err != nil {
			return RefundListResponse{}, err
		}
	}
	return RefundListResponse{Items: items, NextCursor: nextCursor}, nil
}

// GetRefund fetches GET /v1/refunds/{id} with Payment credentials (pk_*).
func (c *PaymosClient) GetRefund(ctx context.Context, withdrawalID string) (map[string]any, error) {
	cleanID, err := ValidateWithdrawalID(withdrawalID)
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodGet, "/v1/refunds/"+cleanID, nil, nil, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validateRefundObject(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// CreateRefundRequest defines the strict 3-field POST /v1/refunds payload.
// Paymos computes refund amounts server-side; amount/currency/network/address/parts are forbidden.
type CreateRefundRequest struct {
	InvoiceID       string `json:"invoice_id"`
	Mode            string `json:"mode"` // "full" or "overpayment"
	ExternalOrderID string `json:"external_order_id"`
}

// CreateRefund calls POST /v1/refunds with Payment credentials (pk_*).
func (c *PaymosClient) CreateRefund(ctx context.Context, req CreateRefundRequest) (map[string]any, error) {
	invID, err := ValidateInvoiceID(req.InvoiceID)
	if err != nil {
		return nil, err
	}
	if req.Mode != "full" && req.Mode != "overpayment" {
		return nil, errors.New(`refund mode must be "full" or "overpayment"`)
	}
	extID, err := ValidateWithdrawalExternalOrderID(req.ExternalOrderID)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(CreateRefundRequest{
		InvoiceID:       invID,
		Mode:            req.Mode,
		ExternalOrderID: extID,
	})
	if err != nil {
		return nil, err
	}
	raw, _, err := c.doRequest(ctx, http.MethodPost, "/v1/refunds", nil, body, KeyRolePayment, true)
	if err != nil {
		return nil, err
	}
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validateRefundObject(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// ---------------------------------------------------------------------------
// Shared query & response validation helpers
// ---------------------------------------------------------------------------

func addLimitCursorQuery(q url.Values, limit int, cursor string) error {
	if limit != 0 {
		if limit < 1 || limit > 100 {
			return errors.New("limit must be between 1 and 100")
		}
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		if len(cursor) > 512 || !utf8.ValidString(cursor) || ContainsControlChar(cursor) || strings.TrimSpace(cursor) != cursor {
			return errors.New("cursor must be a valid non-empty opaque token without whitespace or controls")
		}
		if ContainsAnchoredSecretPrefix(cursor) || RedactSecrets(cursor) != cursor {
			return errors.New("cursor must not contain Paymos credentials")
		}
		q.Set("cursor", cursor)
	}
	return nil
}

func addUnixRangeQuery(q url.Values, from, to *int64) error {
	if from != nil {
		if *from < 0 || *from > MaxListUnixTimestamp {
			return errors.New("created_from must be a valid Unix second timestamp")
		}
		q.Set("created_from", strconv.FormatInt(*from, 10))
	}
	if to != nil {
		if *to < 0 || *to > MaxListUnixTimestamp {
			return errors.New("created_to must be a valid Unix second timestamp")
		}
		q.Set("created_to", strconv.FormatInt(*to, 10))
	}
	if from != nil && to != nil && *from >= *to {
		return errors.New("created_from must be strictly less than created_to")
	}
	return nil
}

func decodeStrictValidatedObject(raw []byte) (map[string]any, error) {
	obj, err := DecodeStrictRFC8259Object(raw)
	if err != nil {
		return nil, err
	}
	if err := AssertNoNumericFinancialFields(obj); err != nil {
		return nil, err
	}
	if err := AssertNoCredentialLeak(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func decodeValidatedInvoiceResponse(raw []byte) (map[string]any, error) {
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, err
	}
	if err := validateInvoiceObjectResponse(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func validateInvoiceObjectResponse(obj map[string]any) error {
	invID, _ := obj["invoice_id"].(string)
	if invID != "" {
		if _, err := ValidateInvoiceID(invID); err != nil {
			return err
		}
	}
	for _, field := range []string{"payment_url", "hosted_checkout_url"} {
		if rawURL, exists := obj[field]; exists && rawURL != nil {
			uStr, ok := rawURL.(string)
			if !ok {
				return fmt.Errorf("invoice %s must be a string", field)
			}
			if _, err := ValidateCheckoutURLForInvoice(uStr, invID); err != nil {
				return fmt.Errorf("invalid invoice %s: %w", field, err)
			}
		}
	}
	isTest, _ := obj["is_test"].(bool)
	if err := validateChainIDsInData(obj, isTest); err != nil {
		return err
	}
	return nil
}

func decodeCursorListResponse(raw []byte) ([]map[string]any, *string, error) {
	obj, err := decodeStrictValidatedObject(raw)
	if err != nil {
		return nil, nil, err
	}
	rawItems, ok := obj["items"].([]any)
	if !ok {
		return nil, nil, errors.New("paginated list response requires items array")
	}
	items := make([]map[string]any, 0, len(rawItems))
	for _, el := range rawItems {
		m, ok := el.(map[string]any)
		if !ok {
			return nil, nil, errors.New("paginated list item must be a JSON object")
		}
		items = append(items, m)
	}
	var nextCursor *string
	if rawNC, exists := obj["next_cursor"]; exists && rawNC != nil {
		s, ok := rawNC.(string)
		if !ok || ContainsControlChar(s) {
			return nil, nil, errors.New("next_cursor must be a string or null")
		}
		nextCursor = &s
	}
	return items, nextCursor, nil
}

// ParseStrictRFC3339 parses a strict RFC 3339 timestamp with explicit timezone
// ("Z" or "+HH:MM" / "-HH:MM"), rejecting naive timestamps, whitespace, or controls.
func ParseStrictRFC3339(raw string) (time.Time, error) {
	if raw == "" || len(raw) > 64 || ContainsControlChar(raw) || strings.TrimSpace(raw) != raw {
		return time.Time{}, errors.New("timestamp must be a canonical RFC 3339 string")
	}
	// Require explicit 'T' (or 't') separator and explicit timezone ('Z'/'z' or +/-HH:MM).
	if !strings.ContainsAny(raw, "Tt") {
		return time.Time{}, errors.New("RFC 3339 timestamp requires T date/time separator")
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, errors.New("timestamp does not conform to RFC 3339")
	}
	return t, nil
}
