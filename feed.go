package paymosjsonfeed

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	// FeedVersion11 is the canonical JSON Feed 1.1 version URI.
	FeedVersion11 = "https://jsonfeed.org/version/1.1"

	// FeedVersion10 is the legacy JSON Feed 1.0 version URI accepted on parse.
	FeedVersion10 = "https://jsonfeed.org/version/1"

	// FeedMediaType is the canonical JSON Feed 1.1 Content-Type header value.
	FeedMediaType = "application/feed+json; charset=utf-8"

	// MaxFeedItems bounds items in a single JSON Feed 1.1 document.
	MaxFeedItems = 1000

	// MaxFeedTitleLength caps feed and item titles.
	MaxFeedTitleLength = 256

	// MaxFeedTextLength caps content_text, content_html, summary, description, and user_comment.
	MaxFeedTextLength = 65536

	// MaxFeedTags caps tags per item.
	MaxFeedTags = 32

	// MaxFeedAuthors caps authors on a feed or item.
	MaxFeedAuthors = 16

	// MaxFeedAttachments caps attachments per item.
	MaxFeedAttachments = 16

	// MaxFeedHubs caps WebSub hubs per feed.
	MaxFeedHubs = 8
)

// Author represents a JSON Feed 1.1 author object (Section 2).
type Author struct {
	Name   string `json:"name,omitempty"`
	URL    string `json:"url,omitempty"`
	Avatar string `json:"avatar,omitempty"`
}

// Attachment represents a JSON Feed 1.1 item attachment object (Section 2).
type Attachment struct {
	URL               string `json:"url"`
	MIMEType          string `json:"mime_type"`
	Title             string `json:"title,omitempty"`
	SizeInBytes       *int64 `json:"size_in_bytes,omitempty"`
	DurationInSeconds *int64 `json:"duration_in_seconds,omitempty"`
}

// Hub represents a JSON Feed 1.1 real-time notification endpoint (Section 2).
type Hub struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// PaymosFeedExtension is the JSON Feed 1.1 Section 2 custom extension object
// ("_paymos") attached at the top level of a Paymos payment/webhook feed.
type PaymosFeedExtension struct {
	SchemaVersion int    `json:"schema_version"`
	Environment   string `json:"environment"` // "live" or "sandbox"
	Generator     string `json:"generator"`
	ProjectID     string `json:"project_id,omitempty"`
	DocsURL       string `json:"docs_url,omitempty"`
}

// PaymosItemExtension is the JSON Feed 1.1 Section 2 custom extension object
// ("_paymos") attached to each Paymos payment, withdrawal, refund, or deposit item.
type PaymosItemExtension struct {
	EventID         string       `json:"event_id,omitempty"`
	EventType       string       `json:"event_type,omitempty"`
	ResourceType    string       `json:"resource_type"` // "invoice", "withdrawal", "refund", "payment_channel_deposit"
	ResourceID      string       `json:"resource_id"`
	ProjectID       string       `json:"project_id,omitempty"`
	ExternalOrderID string       `json:"external_order_id,omitempty"`
	Status          string       `json:"status"`
	IsTest          bool         `json:"is_test"`
	IsFinal         bool         `json:"is_final"`
	Order           *MoneyAmount `json:"order,omitempty"`
	Settlement      *MoneyAmount `json:"settlement,omitempty"`
	Network         string       `json:"network,omitempty"`
	ChainID         *int64       `json:"chain_id,omitempty"`
	PaymentURL      string       `json:"payment_url,omitempty"`
	OccurredAt      int64        `json:"occurred_at,omitempty"`
	ExpiresAt       int64        `json:"expires_at,omitempty"`
	PaidLateAt      int64        `json:"paid_late_at,omitempty"`
}

// Item represents a JSON Feed 1.1 item object (https://jsonfeed.org/version/1.1).
type Item struct {
	ID            string               `json:"id"`
	URL           string               `json:"url,omitempty"`
	ExternalURL   string               `json:"external_url,omitempty"`
	Title         string               `json:"title,omitempty"`
	ContentHTML   string               `json:"content_html,omitempty"`
	ContentText   string               `json:"content_text,omitempty"`
	Summary       string               `json:"summary,omitempty"`
	Image         string               `json:"image,omitempty"`
	BannerImage   string               `json:"banner_image,omitempty"`
	DatePublished string               `json:"date_published,omitempty"`
	DateModified  string               `json:"date_modified,omitempty"`
	Author        *Author              `json:"author,omitempty"`
	Authors       []Author             `json:"authors,omitempty"`
	Tags          []string             `json:"tags,omitempty"`
	Language      string               `json:"language,omitempty"`
	Attachments   []Attachment         `json:"attachments,omitempty"`
	Paymos        *PaymosItemExtension `json:"_paymos,omitempty"`
}

// Feed represents a JSON Feed 1.1 top-level document (https://jsonfeed.org/version/1.1).
type Feed struct {
	Version     string               `json:"version"`
	Title       string               `json:"title"`
	HomePageURL string               `json:"home_page_url,omitempty"`
	FeedURL     string               `json:"feed_url,omitempty"`
	Description string               `json:"description,omitempty"`
	UserComment string               `json:"user_comment,omitempty"`
	NextURL     string               `json:"next_url,omitempty"`
	Icon        string               `json:"icon,omitempty"`
	Favicon     string               `json:"favicon,omitempty"`
	Author      *Author              `json:"author,omitempty"`
	Authors     []Author             `json:"authors,omitempty"`
	Language    string               `json:"language,omitempty"`
	Expired     *bool                `json:"expired,omitempty"`
	Hubs        []Hub                `json:"hubs,omitempty"`
	Items       []Item               `json:"items"`
	Paymos      *PaymosFeedExtension `json:"_paymos,omitempty"`
}

// NewFeed constructs a minimal valid JSON Feed 1.1 document with non-nil Items.
func NewFeed(title string) *Feed {
	return &Feed{
		Version: FeedVersion11,
		Title:   title,
		Items:   make([]Item, 0),
	}
}

// ValidateFeedURL strictly validates a JSON Feed URL, allowing ONLY http:// or https://
// schemes and rejecting javascript:, data:, vbscript:, file:, control characters,
// whitespace, userinfo credentials, invalid ports, malformed percent-escapes,
// percent-decoded controls, backslashes, or embedded Paymos secrets.
func ValidateFeedURL(raw string) error {
	if raw == "" || len(raw) > MaxURLLength {
		return errors.New("URL must be non-empty and within 2048 bytes")
	}
	if !utf8.ValidString(raw) || ContainsControlChar(raw) || !isPrintableASCIIOnly(raw) {
		return errors.New("URL must contain printable ASCII without whitespace or control characters")
	}
	if strings.ContainsAny(raw, `\"<>'`+"`{}|^") {
		return errors.New("URL contains disallowed characters")
	}
	if ContainsNonWidgetSecretPrefix(raw) || !IsCleanAllowingWidgetToken(raw) {
		return errors.New("URL must not contain credentials")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return errors.New("malformed URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("disallowed URL scheme %q (only http and https are allowed)", SanitizeForDisplay(parsed.Scheme))
	}
	if parsed.User != nil {
		return errors.New("URL must not contain userinfo credentials")
	}
	host := parsed.Hostname()
	if host == "" || strings.ContainsRune(host, '%') {
		return errors.New("URL must contain a valid non-empty host without zone IDs")
	}
	// [M1]: Strictly validate bracketed IPv6 literal and canonical numeric port when ':' appears in Host.
	if strings.HasPrefix(parsed.Host, "[") {
		closeIdx := strings.IndexByte(parsed.Host, ']')
		if closeIdx <= 1 {
			return errors.New("URL contains malformed bracketed host")
		}
		inner := parsed.Host[1:closeIdx]
		ip, ipErr := netip.ParseAddr(inner)
		if ipErr != nil || !ip.Is6() || ip.Zone() != "" {
			return errors.New("URL bracketed host must be a valid IPv6 literal without zone ID")
		}
		rest := parsed.Host[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !isCanonicalPort(rest[1:]) {
				return errors.New("URL contains invalid port")
			}
		}
	} else if strings.ContainsRune(parsed.Host, ':') {
		port := parsed.Port()
		if !isCanonicalPort(port) || parsed.Host != host+":"+port {
			return errors.New("URL contains invalid or non-canonical port")
		}
	}
	// [M1]: Reject malformed %XX escapes and percent-decoded C0/C1/DEL controls across path, query, and fragment.
	afterScheme := raw[len(parsed.Scheme)+3:] // after "http://" or "https://"
	if sep := strings.IndexAny(afterScheme, "/?#"); sep >= 0 {
		tail := afterScheme[sep:]
		if hasMalformedPercentEscape(tail) {
			return errors.New("URL contains malformed percent-encoding")
		}
		forms, ok := DecodePercentFixedPoint(tail)
		if !ok {
			return errors.New("URL contains malformed or excessively nested percent-encoding")
		}
		for _, f := range forms {
			if ContainsControlChar(f) {
				return errors.New("URL contains percent-encoded control characters")
			}
			if ContainsNonWidgetSecretPrefix(f) {
				return errors.New("URL contains percent-encoded credentials")
			}
		}
	}
	return nil
}

// ValidateLanguageTag validates a conservative BCP 47 language tag (e.g. "en", "en-US", "zh-Hans-CN").
func ValidateLanguageTag(tag string) error {
	if tag == "" || len(tag) > 35 || ContainsControlChar(tag) || strings.TrimSpace(tag) != tag {
		return errors.New("invalid BCP 47 language tag")
	}
	subtags := strings.Split(tag, "-")
	for i, st := range subtags {
		if len(st) < 1 || len(st) > 8 {
			return errors.New("invalid BCP 47 language subtag length")
		}
		for j := 0; j < len(st); j++ {
			c := st[j]
			isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
			isDigit := c >= '0' && c <= '9'
			if i == 0 && !isAlpha {
				return errors.New("primary BCP 47 language subtag must be ASCII letters")
			}
			if !isAlpha && !isDigit {
				return errors.New("BCP 47 language subtag contains disallowed characters")
			}
		}
	}
	return nil
}

func validateFeedTextField(val, label string, maxLen int, allowNewlines bool) error {
	if !utf8.ValidString(val) {
		return fmt.Errorf("%s must be valid UTF-8", label)
	}
	if len(val) > maxLen {
		return fmt.Errorf("%s exceeds maximum length (%d bytes)", label, maxLen)
	}
	for _, r := range val {
		if r == 0 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return fmt.Errorf("%s contains disallowed control characters", label)
		}
		if r < 0x20 {
			if allowNewlines && (r == '\n' || r == '\r' || r == '\t') {
				continue
			}
			return fmt.Errorf("%s contains disallowed control characters", label)
		}
	}
	if ContainsNonWidgetSecretPrefix(val) || !IsCleanAllowingWidgetToken(val) {
		return fmt.Errorf("%s must not contain Paymos credentials or secrets", label)
	}
	return nil
}

func validateAuthor(a Author, label string) error {
	if strings.TrimSpace(a.Name) == "" && a.URL == "" && a.Avatar == "" {
		return fmt.Errorf("%s must specify at least one of name, url, or avatar", label)
	}
	if a.Name != "" {
		if err := validateFeedTextField(a.Name, label+".name", MaxFeedTitleLength, false); err != nil {
			return err
		}
	}
	if a.URL != "" {
		if err := ValidateFeedURL(a.URL); err != nil {
			return fmt.Errorf("%s.url: %w", label, err)
		}
	}
	if a.Avatar != "" {
		if err := ValidateFeedURL(a.Avatar); err != nil {
			return fmt.Errorf("%s.avatar: %w", label, err)
		}
	}
	return nil
}

func validatePaymosFeedExtension(ext *PaymosFeedExtension) error {
	if ext == nil {
		return nil
	}
	if ext.SchemaVersion != 1 {
		return errors.New("_paymos.schema_version must be 1")
	}
	if ext.Environment != "live" && ext.Environment != "sandbox" {
		return errors.New(`_paymos.environment must be "live" or "sandbox"`)
	}
	if ext.Generator != "" {
		if err := validateFeedTextField(ext.Generator, "_paymos.generator", 128, false); err != nil {
			return err
		}
	}
	if ext.ProjectID != "" {
		if _, err := ValidateProjectID(ext.ProjectID); err != nil {
			return fmt.Errorf("_paymos.project_id: %w", err)
		}
	}
	if ext.DocsURL != "" {
		if err := ValidateFeedURL(ext.DocsURL); err != nil {
			return fmt.Errorf("_paymos.docs_url: %w", err)
		}
	}
	return nil
}

func validatePaymosItemExtension(ext *PaymosItemExtension) error {
	if ext == nil {
		return nil
	}
	switch ext.ResourceType {
	case "invoice":
		if _, err := ValidateInvoiceID(ext.ResourceID); err != nil {
			return fmt.Errorf("_paymos.resource_id: %w", err)
		}
		st, ok := ParseInvoiceStatus(ext.Status)
		if !ok {
			return errors.New("_paymos.status is not a canonical invoice status")
		}
		if !st.IsTerminal() && ext.IsFinal {
			return errors.New("_paymos.is_final cannot be true on non-terminal invoice status")
		}
		if ext.PaymentURL != "" {
			if _, err := ValidateCheckoutURLForInvoice(ext.PaymentURL, ext.ResourceID); err != nil {
				return fmt.Errorf("_paymos.payment_url: %w", err)
			}
		}
	case "withdrawal", "refund":
		if _, err := ValidateWithdrawalID(ext.ResourceID); err != nil {
			return fmt.Errorf("_paymos.resource_id: %w", err)
		}
		if ext.PaymentURL != "" {
			return errors.New("_paymos.payment_url is only permitted on invoice items")
		}
		if !IsWithdrawalListStatus(ext.Status) && ext.Status != string(WithdrawalProcessing) {
			return errors.New("_paymos.status is not a canonical withdrawal status")
		}
		if !WithdrawalStatus(ext.Status).IsTerminal() && ext.IsFinal {
			return errors.New("_paymos.is_final cannot be true on non-terminal withdrawal status")
		}
	case "payment_channel_deposit":
		if _, err := ValidatePaymentChannelDepositID(ext.ResourceID); err != nil {
			return fmt.Errorf("_paymos.resource_id: %w", err)
		}
		if ext.PaymentURL != "" {
			return errors.New("_paymos.payment_url is only permitted on invoice items")
		}
		if !IsPaymentChannelDepositStatus(ext.Status) {
			return errors.New("_paymos.status is not a canonical payment channel deposit status")
		}
		if ext.Status != string(DepositConfirmed) && ext.IsFinal {
			return errors.New("_paymos.is_final cannot be true on non-confirmed payment channel deposit")
		}
	default:
		return errors.New("_paymos.resource_type must be invoice, withdrawal, refund, or payment_channel_deposit")
	}

	if ext.EventID != "" {
		if err := ValidateWebhookIdentifier(ext.EventID); err != nil {
			return fmt.Errorf("_paymos.event_id: %w", err)
		}
	}
	if ext.EventType != "" {
		if !IsWebhookEventType(ext.EventType) {
			return errors.New("_paymos.event_type is not a canonical Paymos webhook event type")
		}
		// [L1]: Cross-check event_type against resource_type and status.
		switch ext.ResourceType {
		case "invoice":
			if !strings.HasPrefix(ext.EventType, "invoice.") {
				return errors.New("_paymos.event_type conflicts with resource_type invoice")
			}
		case "withdrawal", "refund":
			if !strings.HasPrefix(ext.EventType, "withdrawal.") {
				return errors.New("_paymos.event_type conflicts with resource_type withdrawal/refund")
			}
		case "payment_channel_deposit":
			if !strings.HasPrefix(ext.EventType, "payment_channel.deposit.") {
				return errors.New("_paymos.event_type conflicts with resource_type payment_channel_deposit")
			}
		}
		allowed := eventTypeExpectedStatuses[ext.EventType]
		statusOK := false
		for _, a := range allowed {
			if ext.Status == a {
				statusOK = true
				break
			}
		}
		if !statusOK {
			return errors.New("_paymos.status conflicts with _paymos.event_type")
		}
	}
	if ext.ProjectID != "" {
		if _, err := ValidateProjectID(ext.ProjectID); err != nil {
			return fmt.Errorf("_paymos.project_id: %w", err)
		}
	}
	if ext.ExternalOrderID != "" {
		if _, err := validateExternalOrderIDImpl(ext.ExternalOrderID, 200, false); err != nil {
			return fmt.Errorf("_paymos.external_order_id: %w", err)
		}
	}
	if ext.Order != nil {
		if ext.Order.Domain != "" && ext.Order.Domain != "order" {
			return errors.New("_paymos.order.domain must be \"order\"")
		}
		if _, err := NewOrderAmount(ext.Order.Amount, ext.Order.Currency); err != nil {
			return fmt.Errorf("_paymos.order: %w", err)
		}
	}
	if ext.Settlement != nil {
		if ext.Settlement.Domain != "" && ext.Settlement.Domain != "settlement" {
			return errors.New("_paymos.settlement.domain must be \"settlement\"")
		}
		if _, err := NewSettlementAmount(ext.Settlement.Amount, ext.Settlement.Currency); err != nil {
			return fmt.Errorf("_paymos.settlement: %w", err)
		}
	}
	var wireNet string
	if ext.Network != "" {
		var err error
		// [L1]: Withdrawals, refunds, and Payment Channel deposits support only the 11 non-deposit-only networks.
		if ext.ResourceType == "invoice" {
			wireNet, err = ValidateDepositNetwork(ext.Network)
		} else {
			wireNet, err = ValidateWithdrawalNetwork(ext.Network)
		}
		if err != nil {
			return fmt.Errorf("_paymos.network: %w", err)
		}
	}
	if ext.ChainID != nil {
		if !IsValidChainID(*ext.ChainID, ext.IsTest) {
			return fmt.Errorf("_paymos.chain_id %d is invalid for is_test=%t", *ext.ChainID, ext.IsTest)
		}
		// [L1]: Cross-check chain_id against network when both are present.
		if wireNet != "" {
			if expectedChain, ok := NetworkChainID(wireNet); ok {
				if ext.IsTest && wireNet == "TON" {
					if *ext.ChainID != ChainIDTON && *ext.ChainID != ChainIDTONTestnet {
						return fmt.Errorf("_paymos.chain_id %d does not match network %s", *ext.ChainID, wireNet)
					}
				} else if *ext.ChainID != expectedChain {
					return fmt.Errorf("_paymos.chain_id %d does not match network %s", *ext.ChainID, wireNet)
				}
			}
		}
	}
	if ext.OccurredAt < 0 || ext.OccurredAt > MaxUnixTimestamp {
		return errors.New("_paymos.occurred_at out of bounds")
	}
	if ext.ExpiresAt < 0 || ext.ExpiresAt > MaxUnixTimestamp {
		return errors.New("_paymos.expires_at out of bounds")
	}
	if ext.PaidLateAt < 0 || ext.PaidLateAt > MaxUnixTimestamp {
		return errors.New("_paymos.paid_late_at out of bounds")
	}
	if ext.PaidLateAt > 0 && ext.ExpiresAt > 0 && ext.PaidLateAt < ext.ExpiresAt {
		return errors.New("_paymos.paid_late_at must be >= expires_at")
	}
	return nil
}

// ValidateFeed strictly validates a JSON Feed 1.1 (or 1.0) document against the
// JSON Feed specification and Paymos security invariants.
func ValidateFeed(f *Feed) error {
	if f == nil {
		return errors.New("feed must not be nil")
	}
	if f.Version != FeedVersion11 && f.Version != FeedVersion10 {
		return fmt.Errorf("unsupported JSON Feed version %q (expected %s or %s)", SanitizeForDisplay(f.Version), FeedVersion11, FeedVersion10)
	}
	if strings.TrimSpace(f.Title) == "" {
		return errors.New("feed title is required")
	}
	if err := validateFeedTextField(f.Title, "title", MaxFeedTitleLength, false); err != nil {
		return err
	}
	for label, u := range map[string]string{
		"home_page_url": f.HomePageURL,
		"feed_url":      f.FeedURL,
		"next_url":      f.NextURL,
		"icon":          f.Icon,
		"favicon":       f.Favicon,
	} {
		if u != "" {
			if err := ValidateFeedURL(u); err != nil {
				return fmt.Errorf("feed %s: %w", label, err)
			}
		}
	}
	if f.Description != "" {
		if err := validateFeedTextField(f.Description, "description", MaxFeedTextLength, true); err != nil {
			return err
		}
	}
	if f.UserComment != "" {
		if err := validateFeedTextField(f.UserComment, "user_comment", MaxFeedTextLength, true); err != nil {
			return err
		}
	}
	if f.Language != "" {
		if err := ValidateLanguageTag(f.Language); err != nil {
			return fmt.Errorf("feed language: %w", err)
		}
	}
	if f.Author != nil {
		if err := validateAuthor(*f.Author, "feed.author"); err != nil {
			return err
		}
	}
	if len(f.Authors) > MaxFeedAuthors {
		return errors.New("feed authors exceeds maximum limit")
	}
	for i, a := range f.Authors {
		if err := validateAuthor(a, fmt.Sprintf("feed.authors[%d]", i)); err != nil {
			return err
		}
	}
	if len(f.Hubs) > MaxFeedHubs {
		return errors.New("feed hubs exceeds maximum limit")
	}
	for i, h := range f.Hubs {
		if strings.TrimSpace(h.Type) == "" {
			return fmt.Errorf("feed.hubs[%d].type is required", i)
		}
		if err := validateFeedTextField(h.Type, fmt.Sprintf("feed.hubs[%d].type", i), 64, false); err != nil {
			return err
		}
		if err := ValidateFeedURL(h.URL); err != nil {
			return fmt.Errorf("feed.hubs[%d].url: %w", i, err)
		}
	}
	if err := validatePaymosFeedExtension(f.Paymos); err != nil {
		return err
	}

	if f.Items == nil {
		return errors.New("feed items array is required (must be [] when empty, not null)")
	}
	if len(f.Items) > MaxFeedItems {
		return fmt.Errorf("feed items count %d exceeds maximum (%d)", len(f.Items), MaxFeedItems)
	}

	seenIDs := make(map[string]struct{}, len(f.Items))
	for i, item := range f.Items {
		if strings.TrimSpace(item.ID) == "" {
			return fmt.Errorf("items[%d].id is required", i)
		}
		if err := validateFeedTextField(item.ID, fmt.Sprintf("items[%d].id", i), 256, false); err != nil {
			return err
		}
		if _, dup := seenIDs[item.ID]; dup {
			return fmt.Errorf("duplicate item id %q", SanitizeForDisplay(item.ID))
		}
		seenIDs[item.ID] = struct{}{}

		if item.ContentText == "" && item.ContentHTML == "" {
			return fmt.Errorf("items[%d] must contain content_text or content_html", i)
		}
		if item.ContentText != "" {
			if err := validateFeedTextField(item.ContentText, fmt.Sprintf("items[%d].content_text", i), MaxFeedTextLength, true); err != nil {
				return err
			}
		}
		if item.ContentHTML != "" {
			if err := validateFeedTextField(item.ContentHTML, fmt.Sprintf("items[%d].content_html", i), MaxFeedTextLength, true); err != nil {
				return err
			}
		}
		if item.Title != "" {
			if err := validateFeedTextField(item.Title, fmt.Sprintf("items[%d].title", i), MaxFeedTitleLength, false); err != nil {
				return err
			}
		}
		if item.Summary != "" {
			if err := validateFeedTextField(item.Summary, fmt.Sprintf("items[%d].summary", i), MaxFeedTextLength, true); err != nil {
				return err
			}
		}
		for label, u := range map[string]string{
			"url":          item.URL,
			"external_url": item.ExternalURL,
			"image":        item.Image,
			"banner_image": item.BannerImage,
		} {
			if u != "" {
				if err := ValidateFeedURL(u); err != nil {
					return fmt.Errorf("items[%d].%s: %w", i, label, err)
				}
			}
		}
		if item.DatePublished != "" {
			if _, err := ParseStrictRFC3339(item.DatePublished); err != nil {
				return fmt.Errorf("items[%d].date_published: %w", i, err)
			}
		}
		if item.DateModified != "" {
			if _, err := ParseStrictRFC3339(item.DateModified); err != nil {
				return fmt.Errorf("items[%d].date_modified: %w", i, err)
			}
		}
		if item.Language != "" {
			if err := ValidateLanguageTag(item.Language); err != nil {
				return fmt.Errorf("items[%d].language: %w", i, err)
			}
		}
		if item.Author != nil {
			if err := validateAuthor(*item.Author, fmt.Sprintf("items[%d].author", i)); err != nil {
				return err
			}
		}
		if len(item.Authors) > MaxFeedAuthors {
			return fmt.Errorf("items[%d].authors exceeds maximum limit", i)
		}
		for j, a := range item.Authors {
			if err := validateAuthor(a, fmt.Sprintf("items[%d].authors[%d]", i, j)); err != nil {
				return err
			}
		}
		if len(item.Tags) > MaxFeedTags {
			return fmt.Errorf("items[%d].tags exceeds maximum limit", i)
		}
		for j, tag := range item.Tags {
			if strings.TrimSpace(tag) == "" {
				return fmt.Errorf("items[%d].tags[%d] must not be empty", i, j)
			}
			if err := validateFeedTextField(tag, fmt.Sprintf("items[%d].tags[%d]", i, j), 64, false); err != nil {
				return err
			}
		}
		if len(item.Attachments) > MaxFeedAttachments {
			return fmt.Errorf("items[%d].attachments exceeds maximum limit", i)
		}
		for j, att := range item.Attachments {
			if err := ValidateFeedURL(att.URL); err != nil {
				return fmt.Errorf("items[%d].attachments[%d].url: %w", i, j, err)
			}
			if att.MIMEType == "" {
				return fmt.Errorf("items[%d].attachments[%d].mime_type is required", i, j)
			}
			// [M4]: Enforce safe text/secret/control-char validation before MIME parsing.
			if err := validateFeedTextField(att.MIMEType, fmt.Sprintf("items[%d].attachments[%d].mime_type", i, j), 256, false); err != nil {
				return err
			}
			if _, _, err := mime.ParseMediaType(att.MIMEType); err != nil {
				return fmt.Errorf("items[%d].attachments[%d].mime_type is invalid", i, j)
			}
			if att.Title != "" {
				if err := validateFeedTextField(att.Title, fmt.Sprintf("items[%d].attachments[%d].title", i, j), MaxFeedTitleLength, false); err != nil {
					return err
				}
			}
			if att.SizeInBytes != nil && *att.SizeInBytes < 0 {
				return fmt.Errorf("items[%d].attachments[%d].size_in_bytes must be >= 0", i, j)
			}
			if att.DurationInSeconds != nil && *att.DurationInSeconds < 0 {
				return fmt.Errorf("items[%d].attachments[%d].duration_in_seconds must be >= 0", i, j)
			}
		}
		if err := validatePaymosItemExtension(item.Paymos); err != nil {
			return fmt.Errorf("items[%d]: %w", i, err)
		}
		if f.Paymos != nil && item.Paymos != nil {
			wantTest := f.Paymos.Environment == "sandbox"
			if item.Paymos.IsTest != wantTest {
				return fmt.Errorf("items[%d] environment conflicts with feed _paymos.environment (%s)", i, f.Paymos.Environment)
			}
		}
	}
	return nil
}

// canonicalFeedKeys lists all JSON Feed 1.1 and _paymos field names whose keys
// MUST appear in exact lowercase (preventing encoding/json case-insensitive shadowing
// such as "TITLE" or "_PAYMOS").
var canonicalFeedKeys = map[string]struct{}{
	"version": {}, "title": {}, "home_page_url": {}, "feed_url": {},
	"description": {}, "user_comment": {}, "next_url": {}, "icon": {},
	"favicon": {}, "author": {}, "authors": {}, "language": {},
	"expired": {}, "hubs": {}, "items": {}, "_paymos": {},
	"id": {}, "url": {}, "external_url": {}, "content_html": {},
	"content_text": {}, "summary": {}, "image": {}, "banner_image": {},
	"date_published": {}, "date_modified": {}, "tags": {}, "attachments": {},
	"name": {}, "avatar": {}, "mime_type": {}, "size_in_bytes": {},
	"duration_in_seconds": {}, "type": {},
	"schema_version": {}, "environment": {}, "generator": {}, "project_id": {},
	"docs_url": {}, "event_id": {}, "event_type": {}, "resource_type": {},
	"resource_id": {}, "external_order_id": {}, "status": {}, "is_test": {},
	"is_final": {}, "order": {}, "settlement": {}, "network": {},
	"chain_id": {}, "payment_url": {}, "occurred_at": {}, "expires_at": {},
	"paid_late_at": {}, "amount": {}, "currency": {}, "domain": {},
}

func validateFeedCaseStrictness(v any, depth int) error {
	if depth > MaxJSONDepth {
		return errors.New("JSON depth exceeded")
	}
	switch node := v.(type) {
	case map[string]any:
		seenLower := make(map[string]struct{}, len(node))
		for k, val := range node {
			lk := strings.ToLower(k)
			if _, dup := seenLower[lk]; dup {
				return fmt.Errorf("case-colliding JSON key %q rejected", SanitizeForDisplay(k))
			}
			seenLower[lk] = struct{}{}
			if _, isCanon := canonicalFeedKeys[lk]; isCanon && k != lk {
				return fmt.Errorf("non-canonical uppercase JSON Feed key %q rejected (must be %q)", SanitizeForDisplay(k), lk)
			}
			if err := validateFeedCaseStrictness(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range node {
			if err := validateFeedCaseStrictness(elem, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ParseFeed strictly decodes and validates a JSON Feed 1.1 (or 1.0) byte payload.
// Enforces <= 1 MiB body size, <= 32 JSON depth, duplicate-key & case-collision
// rejection, lone-surrogate rejection, numeric precision safety, string-only
// monetary fields in _paymos, and full ValidateFeed invariants.
func ParseFeed(raw []byte) (*Feed, error) {
	root, err := DecodeStrictRFC8259Object(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON Feed payload: %w", err)
	}
	// [M2]: Enforce strict case-sensitive JSON Feed / _paymos keys before decoding.
	if err := validateFeedCaseStrictness(root, 0); err != nil {
		return nil, err
	}
	rawItems, exists := root["items"]
	if !exists || rawItems == nil {
		return nil, errors.New("JSON Feed requires non-null items array")
	}
	itemsSlice, ok := rawItems.([]any)
	if !ok {
		return nil, errors.New("JSON Feed items field must be an array")
	}
	// Reject numeric floats on monetary fields inside any _paymos extension before struct decode.
	for _, el := range itemsSlice {
		if m, ok := el.(map[string]any); ok {
			if pExt, ok := m["_paymos"].(map[string]any); ok {
				if err := AssertNoNumericFinancialFields(pExt); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := AssertNoCredentialLeak(root); err != nil {
		return nil, err
	}

	var feed Feed
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&feed); err != nil {
		return nil, fmt.Errorf("failed decoding JSON Feed structure: %w", err)
	}
	if feed.Items == nil {
		feed.Items = make([]Item, 0)
	}
	if err := ValidateFeed(&feed); err != nil {
		return nil, err
	}
	return &feed, nil
}

// MarshalFeed validates and serializes a JSON Feed 1.1 document to canonical UTF-8 JSON bytes.
func MarshalFeed(f *Feed) ([]byte, error) {
	if f == nil {
		return nil, errors.New("feed must not be nil")
	}
	cp := *f
	if cp.Items == nil {
		cp.Items = make([]Item, 0)
	}
	if err := ValidateFeed(&cp); err != nil {
		return nil, err
	}
	out, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	if int64(len(out))+1 > MaxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	return append(out, '\n'), nil
}

// ComputeFeedETag computes a strong quoted SHA-256 ETag for serialized JSON Feed bytes.
func ComputeFeedETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// EscapeFeedHTML safely escapes arbitrary Paymos-derived text before embedding in content_html.
func EscapeFeedHTML(s string, extraSecrets ...string) string {
	return html.EscapeString(SanitizeForDisplay(s, extraSecrets...))
}
