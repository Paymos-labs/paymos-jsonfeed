package paymosjsonfeed

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultWebhookBodyReadTimeout caps slow-body (Slowloris) webhook reads.
	DefaultWebhookBodyReadTimeout = 5 * time.Second

	// DefaultFeedCacheControl is the default Cache-Control header on FeedHandler.
	DefaultFeedCacheControl = "private, max-age=30, must-revalidate"
)

// WebhookHandlerConfig configures a production-hardened Paymos webhook HTTP handler.
type WebhookHandlerConfig struct {
	// Primary webhook signing secret (whsec_*).
	Secret []byte

	// Optional secondary rotation secret (whsec_*).
	SecondarySecret []byte

	// ReplayStore deduplicates events across two-stage Acquire/MarkProcessed/Release.
	// If nil, a default ReplayStore is initialized automatically.
	ReplayStore *ReplayStore

	// FeedStore receives verified events to expose via JSON Feed 1.1.
	FeedStore *PaymosFeedStore

	// ExpectedIsTest optionally locks this endpoint strictly to live (false) or sandbox (true).
	// When set, events omitting is_test or mismatching ExpectedIsTest fail with HTTP 403.
	ExpectedIsTest *bool

	// ToleranceSeconds overrides the +/- 300s timestamp replay window.
	ToleranceSeconds *int64

	// MaxPayloadBytes overrides the default 1 MiB body limit (capped at 1 MiB).
	MaxPayloadBytes int64

	// BodyReadTimeout caps slow-body reads (Slowloris protection, defaults to 5s).
	BodyReadTimeout time.Duration

	// Now overrides the verification clock for deterministic testing.
	Now func() time.Time

	// OnEvent is an optional callback invoked after verification & replay lease acquisition.
	// Returning a non-nil error releases the in-flight lease and returns HTTP 500 so Paymos retries.
	OnEvent func(ev WebhookEvent, ingest FeedIngestResult) error
}

// WebhookHandler implements http.Handler with strict defense-in-depth ordering:
//  1. 405 Method Not Allowed (including method-override headers & _method query param)
//  2. 413 Payload Too Large (Content-Length check BEFORE Content-Type or body read)
//  3. 415 Unsupported Media Type (Content-Encoding & strict application/json BEFORE body read)
//  4. 400 Bad Request (forbidden signature aliases / duplicate signature headers)
//  5. 401 Unauthorized (missing signature header)
//  6. Bounded body read with Slowloris deadline -> 408 / 413 / 400
//  7. 401 Unauthorized (constant-time dual-secret HMAC-SHA256 verification)
//  8. 400 Bad Request (strict RFC 8259 JSON + 1-to-1 status + contract validation)
//  9. 403 Forbidden (live vs sandbox is_test enforcement when ExpectedIsTest is set)
//
// 10. Two-stage ReplayStore -> 503 (saturated), 409 (in-flight), 200 (processed/accepted)
//
// All error responses are RFC 9457 application/problem+json with static safe detail strings.
type WebhookHandler struct {
	mu               sync.RWMutex
	closed           bool
	secret           []byte
	secondarySecret  []byte
	replayStore      *ReplayStore
	feedStore        *PaymosFeedStore
	expectedIsTest   *bool
	toleranceSeconds *int64
	maxPayloadBytes  int64
	bodyReadTimeout  time.Duration
	nowFn            func() time.Time
	onEvent          func(ev WebhookEvent, ingest FeedIngestResult) error
	forbiddenAliases []string
}

// NewWebhookHandler validates WebhookHandlerConfig and returns a hardened WebhookHandler.
func NewWebhookHandler(cfg WebhookHandlerConfig) (*WebhookHandler, error) {
	if err := ValidateWebhookSecretBytes(cfg.Secret); err != nil {
		return nil, err
	}
	var sec2 []byte
	if len(cfg.SecondarySecret) > 0 {
		if err := ValidateWebhookSecretBytes(cfg.SecondarySecret); err != nil {
			return nil, err
		}
		sec2 = append([]byte(nil), cfg.SecondarySecret...)
	}

	maxBytes := cfg.MaxPayloadBytes
	if maxBytes <= 0 || maxBytes > MaxWebhookPayloadBytes {
		maxBytes = MaxWebhookPayloadBytes
	}
	bodyTimeout := cfg.BodyReadTimeout
	if bodyTimeout <= 0 {
		bodyTimeout = DefaultWebhookBodyReadTimeout
	}
	replay := cfg.ReplayStore
	if replay == nil {
		replay = NewReplayStore(ReplayStoreConfig{})
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var expTest *bool
	if cfg.ExpectedIsTest != nil {
		v := *cfg.ExpectedIsTest
		expTest = &v
	}
	var tol *int64
	if cfg.ToleranceSeconds != nil {
		v := *cfg.ToleranceSeconds
		if v < MinWebhookToleranceSeconds || v > MaxWebhookToleranceSeconds {
			ZeroBytes(sec2)
			return nil, errors.New("ToleranceSeconds must be between 0 and 86400")
		}
		tol = &v
	}

	return &WebhookHandler{
		secret:           append([]byte(nil), cfg.Secret...),
		secondarySecret:  sec2,
		replayStore:      replay,
		feedStore:        cfg.FeedStore,
		expectedIsTest:   expTest,
		toleranceSeconds: tol,
		maxPayloadBytes:  maxBytes,
		bodyReadTimeout:  bodyTimeout,
		nowFn:            nowFn,
		onEvent:          cfg.OnEvent,
		forbiddenAliases: ForbiddenWebhookSignatureAliases(),
	}, nil
}

// Close zeros stored webhook secret buffers in memory safely under write lock.
func (h *WebhookHandler) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		ZeroBytes(h.secret)
		ZeroBytes(h.secondarySecret)
		h.secret = nil
		h.secondarySecret = nil
		h.closed = true
	}
}

func (h *WebhookHandler) copySecrets() (primary, secondary []byte, closed bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return nil, nil, true
	}
	primary = append([]byte(nil), h.secret...)
	if len(h.secondarySecret) > 0 {
		secondary = append([]byte(nil), h.secondarySecret...)
	}
	return primary, secondary, false
}

func hasMethodOverrideHeader(r *http.Request) bool {
	for _, hdr := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
		if len(r.Header.Values(hdr)) > 0 {
			return true
		}
	}
	return false
}

// validateRequestTarget strictly validates raw path and raw query escapes BEFORE
// any r.URL.Query() call: rejects malformed %XX sequences and percent-decoded
// C0/C1/DEL control chars, and detects raw _method keys even on malformed values.
func validateRequestTarget(r *http.Request) (hasMethodQueryParam bool, malformed bool) {
	if r.URL == nil {
		return false, false
	}
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	if rawPath != "" {
		if hasMalformedPercentEscape(rawPath) || ContainsControlChar(rawPath) {
			return false, true
		}
		forms, ok := DecodePercentFixedPoint(rawPath)
		if !ok {
			return false, true
		}
		for _, f := range forms {
			if ContainsControlChar(f) {
				return false, true
			}
		}
	}

	rawQuery := r.URL.RawQuery
	if rawQuery == "" {
		return false, false
	}
	if ContainsControlChar(rawQuery) {
		malformed = true
	}
	for _, seg := range strings.Split(rawQuery, "&") {
		if seg == "" {
			continue
		}
		rawKey := seg
		rawVal := ""
		if eq := strings.IndexByte(seg, '='); eq >= 0 {
			rawKey = seg[:eq]
			rawVal = seg[eq+1:]
		}
		if strings.EqualFold(rawKey, "_method") {
			hasMethodQueryParam = true
		}
		if hasMalformedPercentEscape(rawKey) || hasMalformedPercentEscape(rawVal) {
			malformed = true
			continue
		}
		keyForms, keyOK := DecodePercentFixedPoint(rawKey)
		if !keyOK {
			malformed = true
		} else {
			for _, kf := range keyForms {
				if ContainsControlChar(kf) {
					malformed = true
				}
				if strings.EqualFold(kf, "_method") {
					hasMethodQueryParam = true
				}
			}
		}
		if rawVal != "" {
			valForms, valOK := DecodePercentFixedPoint(rawVal)
			if !valOK {
				malformed = true
			} else {
				for _, vf := range valForms {
					if ContainsControlChar(vf) {
						malformed = true
					}
				}
			}
		}
	}
	return hasMethodQueryParam, malformed
}

// ServeHTTP handles incoming Paymos webhook POST requests.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. 405 Method Not Allowed FIRST (before 413, 415, or reading body).
	if r.Method != http.MethodPost || hasMethodOverrideHeader(r) {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Only direct POST requests are accepted on this webhook endpoint."),
			map[string]string{"Allow": http.MethodPost, "Connection": "close"},
		)
		return
	}

	// 1b. Strict raw path/query inspection BEFORE r.URL.Query() or body read.
	hasMethodParam, badTarget := validateRequestTarget(r)
	if badTarget {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusBadRequest, "invalid_request_target", "Bad Request", "Request target contains malformed percent-encoding or control characters."),
			map[string]string{"Connection": "close"},
		)
		return
	}
	if hasMethodParam {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Only direct POST requests are accepted on this webhook endpoint."),
			map[string]string{"Allow": http.MethodPost, "Connection": "close"},
		)
		return
	}

	// 2. 413 Payload Too Large BEFORE 415 and BEFORE reading any body bytes.
	if r.ContentLength > h.maxPayloadBytes {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "Webhook request body exceeds the maximum allowed payload size."),
			map[string]string{"Connection": "close"},
		)
		return
	}

	// 3. 415 Unsupported Media Type BEFORE reading body (Content-Encoding + Content-Type).
	if err := ValidateContentEncodingHeader(r.Header.Values("Content-Encoding")); err != nil {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusUnsupportedMediaType, "unsupported_content_encoding", "Unsupported Media Type", "Compressed webhook Content-Encoding is not supported."),
			map[string]string{"Connection": "close"},
		)
		return
	}
	ctValues := r.Header.Values("Content-Type")
	if len(ctValues) != 1 || !IsJSONWebhookContentType(ctValues[0]) {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusUnsupportedMediaType, "unsupported_media_type", "Unsupported Media Type", "Webhook requests must declare Content-Type: application/json."),
			map[string]string{"Connection": "close"},
		)
		return
	}

	// 4. Reject non-canonical signature alias headers & duplicate signature headers.
	for _, alias := range h.forbiddenAliases {
		if len(r.Header.Values(alias)) > 0 {
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusBadRequest, "unsupported_signature_header", "Bad Request", "Non-canonical webhook signature header is not permitted."),
				map[string]string{"Connection": "close"},
			)
			return
		}
	}
	sigValues := r.Header.Values(WebhookSignatureHeader)
	if len(sigValues) > 1 {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusBadRequest, "duplicate_signature_header", "Bad Request", "Multiple X-Webhook-Signature headers are not permitted."),
			map[string]string{"Connection": "close"},
		)
		return
	}
	if len(sigValues) == 0 || sigValues[0] == "" {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusUnauthorized, "missing_signature", "Unauthorized", "Missing X-Webhook-Signature header."),
			map[string]string{"Connection": "close"},
		)
		return
	}
	sigHeader := sigValues[0]

	// Copy signing secrets safely under RLock before reading body.
	localSecret, localSecondary, closed := h.copySecrets()
	defer ZeroBytes(localSecret)
	defer ZeroBytes(localSecondary)
	if closed {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusServiceUnavailable, "handler_closed", "Service Unavailable", "Webhook handler is closed."),
			map[string]string{"Connection": "close"},
		)
		return
	}

	// 5. Bounded body read with Slowloris read deadline; clear deadline upon completion.
	rc := http.NewResponseController(w)
	if rc != nil {
		_ = rc.SetReadDeadline(time.Now().Add(h.bodyReadTimeout))
	}
	rawBody, readErr := ReadBoundedBody(r.Body, h.maxPayloadBytes)
	if readErr != nil {
		switch {
		case errors.Is(readErr, ErrBodyReadTimeout):
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusRequestTimeout, "request_timeout", "Request Timeout", "Reading the webhook request body timed out."),
				map[string]string{"Connection": "close"},
			)
		case errors.Is(readErr, ErrPayloadTooLarge):
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "Webhook request body exceeds the maximum allowed payload size."),
				map[string]string{"Connection": "close"},
			)
		default:
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusBadRequest, "invalid_request_body", "Bad Request", "Unable to read webhook request body."),
				map[string]string{"Connection": "close"},
			)
		}
		return
	}
	if rc != nil {
		_ = rc.SetReadDeadline(time.Time{})
	}

	// 6. Constant-time dual-secret HMAC-SHA256 verification BEFORE JSON parsing.
	vr := VerifyWebhookSignatureDetailedBytes(rawBody, sigHeader, VerifyWebhookOptions{
		Secret:           localSecret,
		SecondarySecret:  localSecondary,
		NowUnix:          h.nowFn().Unix(),
		ToleranceSeconds: h.toleranceSeconds,
	})
	if !vr.Valid {
		detail := "Webhook signature verification failed."
		switch vr.Reason {
		case "timestamp_expired", "timestamp_future":
			detail = "Webhook signature timestamp is outside the accepted tolerance window."
		case "malformed_signature":
			detail = "Webhook signature header format is invalid."
		}
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusUnauthorized, vr.Reason, "Unauthorized", detail),
			nil,
		)
		return
	}

	// 7. Strict RFC 8259 JSON decoding & Paymos contract validation.
	ev, parseErr := ParseWebhookEvent(rawBody)
	if parseErr != nil {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusBadRequest, "invalid_webhook_payload", "Bad Request", "Webhook payload failed strict JSON or schema validation."),
			nil,
		)
		return
	}

	// 8. Live / Sandbox environment isolation enforcement.
	if h.expectedIsTest != nil {
		if ev.IsTest == nil || *ev.IsTest != *h.expectedIsTest {
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusForbidden, "environment_mismatch", "Forbidden", "Webhook event environment does not match endpoint configuration."),
				nil,
			)
			return
		}
	}

	// 9. Two-stage ReplayStore deduplication (partitioned by environment).
	replayKey, keyErr := PartitionKey(ev.IsTest != nil && *ev.IsTest, ev.EventID)
	if keyErr != nil {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusBadRequest, "invalid_event_id", "Bad Request", "Webhook event identifier is invalid."),
			nil,
		)
		return
	}

	lease, acqErr := h.replayStore.Acquire(replayKey)
	if acqErr != nil {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusInternalServerError, "replay_store_error", "Internal Server Error", "Unable to acquire replay deduplication lease."),
			nil,
		)
		return
	}

	switch lease.Status {
	case ReplaySaturated:
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusServiceUnavailable, "replay_store_saturated", "Service Unavailable", "Webhook replay store is temporarily at capacity; retry later."),
			map[string]string{"Retry-After": "5"},
		)
		return
	case ReplayInFlight:
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusConflict, "event_in_flight", "Conflict", "Webhook event is already being processed."),
			nil,
		)
		return
	case ReplayProcessed:
		writeWebhookAckJSON(w, http.StatusOK, "already_processed", ev.EventID)
		return
	}

	var ingest FeedIngestResult
	if h.feedStore != nil {
		var ingErr error
		ingest, ingErr = h.feedStore.IngestWebhookEvent(ev)
		if ingErr != nil {
			h.replayStore.Release(replayKey, lease.Token)
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusInternalServerError, "feed_ingest_failed", "Internal Server Error", "Unable to persist verified event into the JSON Feed store."),
				nil,
			)
			return
		}
	}

	if h.onEvent != nil {
		if cbErr := h.onEvent(ev, ingest); cbErr != nil {
			h.replayStore.Release(replayKey, lease.Token)
			WriteProblemDetails(w,
				NewProblemDetails(http.StatusInternalServerError, "webhook_processing_failed", "Internal Server Error", "Webhook event handler failed to process the verified event."),
				nil,
			)
			return
		}
	}

	h.replayStore.MarkProcessed(replayKey, lease.Token)
	writeWebhookAckJSON(w, http.StatusOK, "accepted", ev.EventID)
}

func writeWebhookAckJSON(w http.ResponseWriter, status int, state, eventID string) {
	payload, _ := json.Marshal(struct {
		Status  string `json:"status"`
		EventID string `json:"event_id"`
	}{
		Status:  state,
		EventID: SanitizeForDisplay(eventID),
	})
	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(payload, '\n'))
}

// FeedHandlerConfig configures an HTTP handler serving a live or sandbox JSON Feed 1.1 document.
type FeedHandlerConfig struct {
	Store        *PaymosFeedStore
	Environment  string // "live" (default) or "sandbox"
	CacheControl string // defaults to DefaultFeedCacheControl
}

// FeedHandler serves GET / HEAD requests for a Paymos JSON Feed 1.1 document
// with Content-Type: application/feed+json; charset=utf-8, strong ETag, and 304 support.
type FeedHandler struct {
	store        *PaymosFeedStore
	environment  string
	cacheControl string
}

// NewFeedHandler validates FeedHandlerConfig and constructs a FeedHandler.
func NewFeedHandler(cfg FeedHandlerConfig) (*FeedHandler, error) {
	if cfg.Store == nil {
		return nil, errors.New("FeedHandler requires a non-nil PaymosFeedStore")
	}
	env := cfg.Environment
	if env == "" {
		env = "live"
	}
	if env != "live" && env != "sandbox" {
		return nil, errors.New(`FeedHandler environment must be "live" or "sandbox"`)
	}
	cc := cfg.CacheControl
	if cc == "" {
		cc = DefaultFeedCacheControl
	}
	if HasForbiddenHeaderValueChar(cc) {
		return nil, errors.New("FeedHandler CacheControl contains forbidden header characters")
	}
	return &FeedHandler{
		store:        cfg.Store,
		environment:  env,
		cacheControl: cc,
	}, nil
}

// ServeHTTP serves GET and HEAD requests with RFC-compliant JSON Feed 1.1 headers.
func (h *FeedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Only GET and HEAD requests are allowed on this JSON Feed endpoint."),
			map[string]string{"Allow": "GET, HEAD", "Connection": "close"},
		)
		return
	}
	if _, badTarget := validateRequestTarget(r); badTarget {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusBadRequest, "invalid_request_target", "Bad Request", "Request target contains malformed percent-encoding or control characters."),
			map[string]string{"Connection": "close"},
		)
		return
	}

	_, body, etag, err := h.store.RenderFeed(h.environment)
	if err != nil {
		WriteProblemDetails(w,
			NewProblemDetails(http.StatusInternalServerError, "feed_render_failed", "Internal Server Error", "Unable to render JSON Feed document."),
			nil,
		)
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Type", FeedMediaType)
	hdr.Set("ETag", etag)
	hdr.Set("Cache-Control", h.cacheControl)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'")
	hdr.Set("Referrer-Policy", "no-referrer")

	if etagMatchesIfNoneMatchValues(r.Header.Values("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

func etagMatchesIfNoneMatchValues(values []string, etag string) bool {
	if etag == "" || len(values) == 0 {
		return false
	}
	for _, headerVal := range values {
		if etagMatchesIfNoneMatch(headerVal, etag) {
			return true
		}
	}
	return false
}

func etagMatchesIfNoneMatch(headerVal, etag string) bool {
	if headerVal == "" || etag == "" {
		return false
	}
	for _, part := range strings.Split(headerVal, ",") {
		tok := strings.TrimSpace(part)
		if tok == "*" {
			return true
		}
		tok = strings.TrimPrefix(tok, "W/")
		if tok == etag {
			return true
		}
	}
	return false
}

// NewHardenedHTTPServer constructs an *http.Server with Slowloris-hardened timeouts
// and header size bounds.
func NewHardenedHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16384,
	}
}
