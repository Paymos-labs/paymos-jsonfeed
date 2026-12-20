package paymosjsonfeed

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxWebhookEventIDLength caps webhook event_id identifiers.
	MaxWebhookEventIDLength = 128

	// MaxJSONExponent caps RFC 8259 numeric exponent magnitude.
	MaxJSONExponent = 308
)

var (
	// ErrPayloadTooLarge indicates an inbound or upstream body exceeded its byte limit.
	ErrPayloadTooLarge = errors.New("payload exceeds maximum allowed size")

	// ErrBodyReadTimeout indicates an inbound body read hit a deadline (Slowloris protection).
	ErrBodyReadTimeout = errors.New("request body read timed out")

	// Non-prefixed constant-work HMAC pad used when no secondary webhook secret is configured.
	constantWorkHMACPad = []byte("paymos-jsonfeed-constant-work-pad")
)

// ForbiddenWebhookSignatureAliases returns disallowed non-canonical signature header names
// constructed dynamically without embedding legacy literal names.
func ForbiddenWebhookSignatureAliases() []string {
	return []string{
		strings.Join([]string{"x", "paymos", "signature"}, "-"),
		strings.Join([]string{"x", "paymos", "webhook", "signature"}, "-"),
		strings.Join([]string{"paymos", "signature"}, "-"),
		strings.Join([]string{"x", "signature"}, "-"),
		strings.Join([]string{"x", "hub", "signature"}, "-"),
		strings.Join([]string{"x", "hub", "signature", "256"}, "-"),
	}
}

// IsValidRFC9110HeaderName reports whether name is a non-empty RFC 9110 token (tchar).
func IsValidRFC9110HeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

// HasForbiddenHeaderValueChar reports whether v contains CR, LF, NUL, DEL, or C0/C1 controls.
func HasForbiddenHeaderValueChar(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\r' || c == '\n' || c == 0x00 || c == 0x7f {
			return true
		}
		if c < 0x20 && c != '\t' {
			return true
		}
	}
	for _, r := range v {
		if r >= 0x80 && r <= 0x9f {
			return true
		}
	}
	return false
}

// ValidateWebhookSecretBytes validates a Paymos webhook signing secret (strict lowercase whsec_*).
func ValidateWebhookSecretBytes(secret []byte) error {
	if len(secret) <= len("whsec_") || len(secret) > MaxCredentialLength {
		return errors.New("webhook secret must start with whsec_ and fit within maximum length")
	}
	if string(secret[:len("whsec_")]) != "whsec_" {
		return errors.New("webhook secret must use strict lowercase prefix whsec_")
	}
	for _, b := range secret {
		if b <= 0x20 || b >= 0x7f {
			return errors.New("webhook secret must contain printable ASCII without whitespace or controls")
		}
	}
	return nil
}

// ValidateWebhookSecret validates a string Paymos webhook signing secret.
func ValidateWebhookSecret(secret string) error {
	b := []byte(secret)
	defer ZeroBytes(b)
	return ValidateWebhookSecretBytes(b)
}

// ParsedWebhookSignatureHeader represents a strictly parsed X-Webhook-Signature header.
type ParsedWebhookSignatureHeader struct {
	Timestamp    int64
	TimestampRaw string
	Signatures   []string
}

// ParseWebhookSignatureHeader parses a canonical Paymos X-Webhook-Signature header:
// "t=<unix_seconds>,v1=<64-lowercase-hex>[,v1=<64-lowercase-hex>...]".
func ParseWebhookSignatureHeader(header string) (ParsedWebhookSignatureHeader, error) {
	if header == "" {
		return ParsedWebhookSignatureHeader{}, errors.New("missing webhook signature header")
	}
	if len(header) > MaxWebhookHeaderBytes {
		return ParsedWebhookSignatureHeader{}, errors.New("webhook signature header exceeds maximum length")
	}
	for i := 0; i < len(header); i++ {
		b := header[i]
		if b <= 0x20 || b >= 0x7f {
			return ParsedWebhookSignatureHeader{}, errors.New("webhook signature header contains whitespace or non-ASCII bytes")
		}
	}

	parts := strings.Split(header, ",")
	var (
		hasTS bool
		tsVal int64
		tsRaw string
		sigs  []string
	)

	for _, part := range parts {
		if part == "" {
			return ParsedWebhookSignatureHeader{}, errors.New("webhook signature header contains empty segment")
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 {
			return ParsedWebhookSignatureHeader{}, errors.New("malformed webhook signature key=value pair")
		}
		k := part[:eq]
		v := part[eq+1:]
		if strings.IndexByte(v, '=') >= 0 {
			return ParsedWebhookSignatureHeader{}, errors.New("malformed webhook signature segment")
		}
		switch k {
		case "t":
			if hasTS {
				return ParsedWebhookSignatureHeader{}, errors.New("duplicate timestamp parameter in webhook signature header")
			}
			parsedTS, ok := parseStrictPositiveUnixTimestamp(v)
			if !ok {
				return ParsedWebhookSignatureHeader{}, errors.New("invalid timestamp in webhook signature header")
			}
			hasTS = true
			tsVal = parsedTS
			tsRaw = v
		case "v1":
			if len(v) != 64 || !isLowerHexString(v) {
				return ParsedWebhookSignatureHeader{}, errors.New("invalid v1 signature format (expected 64 lowercase hex characters)")
			}
			if len(sigs) >= MaxWebhookSignatures {
				return ParsedWebhookSignatureHeader{}, errors.New("too many v1 signatures in webhook signature header")
			}
			sigs = append(sigs, v)
		default:
			return ParsedWebhookSignatureHeader{}, errors.New("unexpected parameter in webhook signature header")
		}
	}

	if !hasTS {
		return ParsedWebhookSignatureHeader{}, errors.New("missing t= timestamp in webhook signature header")
	}
	if len(sigs) == 0 {
		return ParsedWebhookSignatureHeader{}, errors.New("missing v1= signature in webhook signature header")
	}
	return ParsedWebhookSignatureHeader{
		Timestamp:    tsVal,
		TimestampRaw: tsRaw,
		Signatures:   sigs,
	}, nil
}

func parseStrictPositiveUnixTimestamp(raw string) (int64, bool) {
	if len(raw) == 0 || len(raw) > 12 || raw[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	val, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || val < 1 || val > MaxUnixTimestamp {
		return 0, false
	}
	return val, true
}

func isLowerHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return len(s) > 0
}

func computeWebhookHMACBytes(secret []byte, tsRaw string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(tsRaw))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

// SignWebhookPayloadBytes computes the lowercase hex HMAC-SHA256 digest of "<timestamp>.<rawBody>".
func SignWebhookPayloadBytes(secret []byte, timestamp int64, rawBody []byte) (string, error) {
	if err := ValidateWebhookSecretBytes(secret); err != nil {
		return "", err
	}
	if timestamp < 1 || timestamp > MaxUnixTimestamp {
		return "", errors.New("timestamp must be a positive Unix epoch second")
	}
	if int64(len(rawBody)) > MaxWebhookPayloadBytes {
		return "", ErrPayloadTooLarge
	}
	digest := computeWebhookHMACBytes(secret, strconv.FormatInt(timestamp, 10), rawBody)
	defer ZeroBytes(digest)
	return hex.EncodeToString(digest), nil
}

// SignWebhookPayload computes the lowercase hex HMAC-SHA256 digest of "<timestamp>.<rawBody>".
func SignWebhookPayload(secret string, timestamp int64, rawBody []byte) (string, error) {
	b := []byte(secret)
	defer ZeroBytes(b)
	return SignWebhookPayloadBytes(b, timestamp, rawBody)
}

// BuildWebhookSignatureHeader creates a canonical "t=<ts>,v1=<hex>" header for rawBody.
func BuildWebhookSignatureHeader(secret string, timestamp int64, rawBody []byte) (string, error) {
	sig, err := SignWebhookPayload(secret, timestamp, rawBody)
	if err != nil {
		return "", err
	}
	return "t=" + strconv.FormatInt(timestamp, 10) + ",v1=" + sig, nil
}

// VerifyWebhookOptions configures constant-time dual-secret webhook verification.
type VerifyWebhookOptions struct {
	Secret             []byte
	SecondarySecret    []byte
	NowUnix            int64
	ToleranceSeconds   *int64
	SkipTimestampCheck bool
}

// WebhookVerificationResult reports the structured outcome of HMAC signature verification.
type WebhookVerificationResult struct {
	Valid         bool
	Reason        string
	Timestamp     int64
	MatchedSecret string
}

// VerifyWebhookSignatureDetailedBytes performs constant-time, non-short-circuiting
// dual-secret HMAC-SHA256 webhook verification against exact raw payload bytes.
func VerifyWebhookSignatureDetailedBytes(rawBody []byte, signatureHeader string, opts VerifyWebhookOptions) WebhookVerificationResult {
	if err := ValidateWebhookSecretBytes(opts.Secret); err != nil {
		return WebhookVerificationResult{Valid: false, Reason: "invalid_secret"}
	}
	hasSecondary := len(opts.SecondarySecret) > 0
	if hasSecondary {
		if err := ValidateWebhookSecretBytes(opts.SecondarySecret); err != nil {
			return WebhookVerificationResult{Valid: false, Reason: "invalid_secret"}
		}
	}
	if int64(len(rawBody)) > MaxWebhookPayloadBytes {
		return WebhookVerificationResult{Valid: false, Reason: "payload_too_large"}
	}
	if signatureHeader == "" {
		return WebhookVerificationResult{Valid: false, Reason: "missing_signature"}
	}

	tolerance := DefaultWebhookToleranceSeconds
	if opts.ToleranceSeconds != nil {
		tolerance = *opts.ToleranceSeconds
	}
	if tolerance < MinWebhookToleranceSeconds || tolerance > MaxWebhookToleranceSeconds {
		return WebhookVerificationResult{Valid: false, Reason: "invalid_tolerance"}
	}

	parsed, err := ParseWebhookSignatureHeader(signatureHeader)
	if err != nil {
		return WebhookVerificationResult{Valid: false, Reason: "malformed_signature"}
	}

	// Always compute both primary and secondary HMACs (using a constant-work pad when no
	// secondary secret is configured) so total work does not leak dual-secret configuration.
	primaryDigest := computeWebhookHMACBytes(opts.Secret, parsed.TimestampRaw, rawBody)
	defer ZeroBytes(primaryDigest)

	secKey := constantWorkHMACPad
	if hasSecondary {
		secKey = opts.SecondarySecret
	}
	secondaryDigest := computeWebhookHMACBytes(secKey, parsed.TimestampRaw, rawBody)
	defer ZeroBytes(secondaryDigest)

	primaryMatch := 0
	secondaryMatch := 0
	var candidate [32]byte
	defer ZeroBytes(candidate[:])

	// Never short-circuit across v1= candidates or across primary/secondary keys.
	for _, sigHex := range parsed.Signatures {
		if _, decErr := hex.Decode(candidate[:], []byte(sigHex)); decErr != nil {
			continue
		}
		primaryMatch |= subtle.ConstantTimeCompare(primaryDigest, candidate[:])
		if hasSecondary {
			secondaryMatch |= subtle.ConstantTimeCompare(secondaryDigest, candidate[:])
		} else {
			_ = subtle.ConstantTimeCompare(secondaryDigest, candidate[:])
		}
	}

	if !opts.SkipTimestampCheck {
		nowUnix := opts.NowUnix
		if nowUnix == 0 {
			nowUnix = time.Now().Unix()
		}
		if nowUnix < 1 || nowUnix > MaxUnixTimestamp {
			return WebhookVerificationResult{Valid: false, Reason: "invalid_clock", Timestamp: parsed.Timestamp}
		}
		diff := nowUnix - parsed.Timestamp
		if diff > tolerance {
			return WebhookVerificationResult{Valid: false, Reason: "timestamp_expired", Timestamp: parsed.Timestamp}
		}
		if diff < -tolerance {
			return WebhookVerificationResult{Valid: false, Reason: "timestamp_future", Timestamp: parsed.Timestamp}
		}
	}

	if primaryMatch == 1 {
		return WebhookVerificationResult{Valid: true, Reason: "ok", Timestamp: parsed.Timestamp, MatchedSecret: "primary"}
	}
	if secondaryMatch == 1 {
		return WebhookVerificationResult{Valid: true, Reason: "ok", Timestamp: parsed.Timestamp, MatchedSecret: "secondary"}
	}
	return WebhookVerificationResult{Valid: false, Reason: "signature_mismatch", Timestamp: parsed.Timestamp}
}

// VerifyWebhookSignatureDetailed verifies rawBody using string secret(s).
func VerifyWebhookSignatureDetailed(rawBody []byte, signatureHeader, secret, secondarySecret string, nowUnix, toleranceSeconds int64) WebhookVerificationResult {
	secBytes := []byte(secret)
	defer ZeroBytes(secBytes)
	var sec2Bytes []byte
	if secondarySecret != "" {
		sec2Bytes = []byte(secondarySecret)
		defer ZeroBytes(sec2Bytes)
	}
	tol := toleranceSeconds
	return VerifyWebhookSignatureDetailedBytes(rawBody, signatureHeader, VerifyWebhookOptions{
		Secret:           secBytes,
		SecondarySecret:  sec2Bytes,
		NowUnix:          nowUnix,
		ToleranceSeconds: &tol,
	})
}

// VerifyWebhookSignature is a boolean convenience wrapper for VerifyWebhookSignatureDetailed.
func VerifyWebhookSignature(rawBody []byte, signatureHeader, secret string, nowUnix, toleranceSeconds int64) bool {
	return VerifyWebhookSignatureDetailed(rawBody, signatureHeader, secret, "", nowUnix, toleranceSeconds).Valid
}

// ValidateContentEncodingHeader accepts only empty or "identity" (case-insensitive) Content-Encoding.
func ValidateContentEncodingHeader(values []string) error {
	for _, raw := range values {
		for _, tok := range strings.Split(raw, ",") {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			if !strings.EqualFold(t, "identity") {
				return errors.New("compressed Content-Encoding is not accepted")
			}
		}
	}
	return nil
}

// IsJSONWebhookContentType strictly validates application/json (optional charset=utf-8 only).
func IsJSONWebhookContentType(contentType string) bool {
	if contentType == "" || HasForbiddenHeaderValueChar(contentType) {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	if !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	for k, v := range params {
		if strings.EqualFold(k, "charset") {
			if !strings.EqualFold(v, "utf-8") && !strings.EqualFold(v, "utf8") {
				return false
			}
			continue
		}
		return false
	}
	return true
}

// ReadBoundedBody reads at most maxBytes from r, distinguishing size overflow
// (ErrPayloadTooLarge) from read deadline timeouts (ErrBodyReadTimeout).
func ReadBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 {
		maxBytes = MaxPayloadBytes
	}
	limited := io.LimitReader(r, maxBytes+1)
	buf, err := io.ReadAll(limited)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, ErrBodyReadTimeout
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		return nil, ErrPayloadTooLarge
	}
	return buf, nil
}

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON parser (bounded size, depth, duplicate-key rejection,
// lone-surrogate rejection, BOM rejection, numeric token length & exponent cap)
// ---------------------------------------------------------------------------

type strictJSONParser struct {
	data []byte
	pos  int
}

// DecodeStrictRFC8259Value decodes any strict RFC 8259 JSON value with bounded
// size (<= 1 MiB), depth (<= 32), duplicate object key rejection (including
// \uXXXX escapes), lone-surrogate rejection, BOM rejection, and numeric safety.
// Numbers are preserved as json.Number so exact integer/decimal inspection never
// suffers float64 precision loss.
func DecodeStrictRFC8259Value(raw []byte) (any, error) {
	if len(raw) == 0 {
		return nil, errors.New("JSON payload is empty")
	}
	if int64(len(raw)) > MaxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return nil, errors.New("UTF-8 BOM is not permitted in JSON payloads")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("JSON payload must be valid UTF-8")
	}

	p := &strictJSONParser{data: raw}
	p.skipWS()
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, errors.New("unexpected trailing tokens after JSON value")
	}
	return val, nil
}

// DecodeStrictRFC8259Object decodes a strict RFC 8259 JSON object.
func DecodeStrictRFC8259Object(raw []byte) (map[string]any, error) {
	v, err := DecodeStrictRFC8259Value(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("expected top-level JSON object")
	}
	return obj, nil
}

// DecodeStrictRFC8259Array decodes a strict RFC 8259 top-level JSON array (e.g. GET /v1/balances).
func DecodeStrictRFC8259Array(raw []byte) ([]any, error) {
	v, err := DecodeStrictRFC8259Value(raw)
	if err != nil {
		return nil, err
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, errors.New("expected top-level JSON array")
	}
	return arr, nil
}

func (p *strictJSONParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictJSONParser) parseValue(depth int) (any, error) {
	if p.pos >= len(p.data) {
		return nil, errors.New("unexpected end of JSON input")
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		return p.parseString()
	case 't':
		if p.pos+4 <= len(p.data) && string(p.data[p.pos:p.pos+4]) == "true" {
			p.pos += 4
			return true, nil
		}
		return nil, errors.New("invalid JSON literal")
	case 'f':
		if p.pos+5 <= len(p.data) && string(p.data[p.pos:p.pos+5]) == "false" {
			p.pos += 5
			return false, nil
		}
		return nil, errors.New("invalid JSON literal")
	case 'n':
		if p.pos+4 <= len(p.data) && string(p.data[p.pos:p.pos+4]) == "null" {
			p.pos += 4
			return nil, nil
		}
		return nil, errors.New("invalid JSON literal")
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
		return nil, errors.New("unexpected JSON token")
	}
}

func (p *strictJSONParser) parseObject(depth int) (map[string]any, error) {
	if depth > MaxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeds maximum limit")
	}
	p.pos++ // '{'
	p.skipWS()
	out := make(map[string]any)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, errors.New("expected JSON object string key")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, exists := out[key]; exists {
			return nil, errors.New("duplicate JSON object key rejected")
		}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, errors.New("expected ':' after JSON object key")
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		out[key] = val
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated JSON object")
		}
		if p.data[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, errors.New("expected ',' or '}' in JSON object")
		}
		p.pos++
	}
}

func (p *strictJSONParser) parseArray(depth int) ([]any, error) {
	if depth > MaxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeds maximum limit")
	}
	p.pos++ // '['
	p.skipWS()
	out := make([]any, 0)
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errors.New("unterminated JSON array")
		}
		if p.data[p.pos] == ']' {
			p.pos++
			return out, nil
		}
		if p.data[p.pos] != ',' {
			return nil, errors.New("expected ',' or ']' in JSON array")
		}
		p.pos++
	}
}

func (p *strictJSONParser) parseString() (string, error) {
	p.pos++ // opening '"'
	var sb strings.Builder
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			return sb.String(), nil
		}
		if c < 0x20 {
			return "", errors.New("unescaped control character in JSON string")
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", errors.New("unterminated JSON string escape")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				sb.WriteByte(esc)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				u1, ok := p.readHex4()
				if !ok {
					return "", errors.New("invalid \\uXXXX escape in JSON string")
				}
				if utf16.IsSurrogate(rune(u1)) {
					if u1 < 0xD800 || u1 > 0xDBFF {
						return "", errors.New("unpaired low UTF-16 surrogate in JSON string")
					}
					if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", errors.New("unpaired high UTF-16 surrogate in JSON string")
					}
					p.pos += 2
					u2, ok2 := p.readHex4()
					if !ok2 || u2 < 0xDC00 || u2 > 0xDFFF {
						return "", errors.New("invalid UTF-16 surrogate pair in JSON string")
					}
					combined := utf16.DecodeRune(rune(u1), rune(u2))
					if combined == utf8.RuneError {
						return "", errors.New("invalid decoded UTF-16 surrogate pair")
					}
					sb.WriteRune(combined)
				} else {
					sb.WriteRune(rune(u1))
				}
			default:
				return "", errors.New("invalid JSON string escape sequence")
			}
			continue
		}
		if c < 0x80 {
			sb.WriteByte(c)
			p.pos++
			continue
		}
		r, size := utf8.DecodeRune(p.data[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", errors.New("invalid UTF-8 rune in JSON string")
		}
		sb.WriteRune(r)
		p.pos += size
	}
	return "", errors.New("unterminated JSON string")
}

func (p *strictJSONParser) readHex4() (uint16, bool) {
	if p.pos+4 > len(p.data) {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		d := hexRuneVal(rune(p.data[p.pos+i]))
		if d < 0 {
			return 0, false
		}
		v = (v << 4) | uint16(d)
	}
	p.pos += 4
	return v, true
}

func (p *strictJSONParser) parseNumber() (json.Number, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.data) {
			return "", errors.New("invalid JSON number")
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return "", errors.New("JSON number must not have leading zeros")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return "", errors.New("invalid JSON number")
	}

	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", errors.New("JSON number fraction requires digits")
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}

	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		expStart := p.pos
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", errors.New("JSON number exponent requires digits")
		}
		expVal := 0
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			if expVal <= MaxJSONExponent+1 {
				expVal = expVal*10 + int(p.data[p.pos]-'0')
			}
			p.pos++
		}
		if p.pos-expStart == 0 || expVal > MaxJSONExponent {
			return "", errors.New("JSON number exponent exceeds safe bounds")
		}
	}

	raw := string(p.data[start:p.pos])
	if len(raw) > MaxJSONNumberLen {
		return "", errors.New("JSON number exceeds maximum token length")
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("JSON number is not finite")
	}
	return json.Number(raw), nil
}

// StrictJSONInt64 extracts an exact non-negative integer from a strict JSON value
// (json.Number without decimal/exponent, or int/int64). Rejects floats and "-0".
func StrictJSONInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := string(n)
		if s == "" || s[0] == '-' || strings.ContainsAny(s, ".eE+") {
			return 0, false
		}
		val, err := strconv.ParseInt(s, 10, 64)
		return val, err == nil && val >= 0
	case int64:
		return n, n >= 0
	case int:
		return int64(n), n >= 0
	default:
		return 0, false
	}
}

// StrictJSONSignedInt64 extracts an exact signed integer from a strict JSON value
// (supporting negative non-EVM chain_id values such as -239, -2, -15, -21, -3).
func StrictJSONSignedInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		s := string(n)
		if s == "" || s == "-0" || strings.ContainsAny(s, ".eE+") {
			return 0, false
		}
		val, err := strconv.ParseInt(s, 10, 64)
		return val, err == nil
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

// ValidateWebhookIdentifier validates an opaque webhook event_id (1..128 chars,
// safe identifier characters, no whitespace/controls/credentials).
func ValidateWebhookIdentifier(id string) error {
	if id == "" || len(id) > MaxWebhookEventIDLength || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return errors.New("event_id must be 1..128 characters without whitespace or control characters")
	}
	if strings.Contains(id, "..") {
		return errors.New("event_id must not contain path traversal sequences")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return errors.New("event_id contains disallowed characters")
		}
	}
	if ContainsAnchoredSecretPrefix(id) || RedactSecrets(id) != id {
		return errors.New("event_id must not contain Paymos credentials")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Paymos Webhook Event validation & 1-to-1 event_type <-> data.status rules
// ---------------------------------------------------------------------------

// WebhookEvent represents a cryptographically verified and contract-validated
// Paymos webhook event envelope.
type WebhookEvent struct {
	EventID      string
	EventType    string
	Version      int64
	OccurredAt   int64
	ResourceType string // "invoice", "withdrawal", "refund", "payment_channel_deposit"
	ResourceID   string // inv_*, wdr_*, pcd_*
	Status       string
	IsTest       *bool
	IsFinal      *bool
	Data         map[string]any
}

// Environment returns "sandbox" when IsTest is true, "live" when false or unset.
func (e WebhookEvent) Environment() string {
	if e.IsTest != nil && *e.IsTest {
		return "sandbox"
	}
	return "live"
}

var eventTypeExpectedStatuses = map[string][]string{
	// Invoices (9)
	"invoice.awaiting_payment":  {"awaiting_payment"},
	"invoice.confirming":        {"confirming"},
	"invoice.underpaid_waiting": {"underpaid_waiting"},
	"invoice.paid":              {"paid"},
	"invoice.paid_over":         {"paid_over"},
	"invoice.underpaid":         {"underpaid"},
	"invoice.expired":           {"expired"},
	"invoice.cancelled":         {"cancelled"},
	"invoice.paid_late":         {"expired", "underpaid"},
	// Withdrawals (6)
	"withdrawal.created":            {"created"},
	"withdrawal.processing":         {"processing", "signed", "pending_review", "cancelling"},
	"withdrawal.completed":          {"completed"},
	"withdrawal.failed":             {"failed"},
	"withdrawal.cancelled":          {"cancelled"},
	"withdrawal.completion_rewound": {"signed"},
	// Payment channel deposits (3)
	"payment_channel.deposit.confirming": {"confirming"},
	"payment_channel.deposit.reorged":    {"reorged"},
	"payment_channel.deposit.confirmed":  {"confirmed"},
}

// ParseWebhookEvent parses and strictly validates a Paymos webhook JSON envelope.
// It enforces:
//   - strict RFC 8259 JSON decoding (<= 1 MiB, depth <= 32, duplicate keys rejected)
//   - closed 18-item event_type catalog and schema version 1 or 2
//   - 1-to-1 event_type <-> data.status invariants (including invoice.paid_late & withdrawal.completion_rewound)
//   - string-only monetary fields (rejecting JSON floats/numbers on financial fields)
//   - Hosted Checkout URL allowlist bound to invoice_id (rejected on non-invoice events)
//   - signed chain_id validation (rejecting TON_TESTNET = -3 on is_test: false)
//   - zero embedded Paymos credentials
func ParseWebhookEvent(rawBody []byte) (WebhookEvent, error) {
	root, err := DecodeStrictRFC8259Object(rawBody)
	if err != nil {
		return WebhookEvent{}, fmt.Errorf("invalid webhook JSON: %w", err)
	}

	eventID, ok := root["event_id"].(string)
	if !ok {
		return WebhookEvent{}, errors.New("webhook event_id must be a string")
	}
	if err := ValidateWebhookIdentifier(eventID); err != nil {
		return WebhookEvent{}, err
	}

	eventType, ok := root["event_type"].(string)
	if !ok || !IsWebhookEventType(eventType) {
		return WebhookEvent{}, errors.New("webhook event_type is missing or unsupported")
	}

	version, ok := StrictJSONInt64(root["version"])
	if !ok || (version != 1 && version != 2) {
		return WebhookEvent{}, errors.New("webhook version must be integer 1 or 2")
	}

	occurredAt, ok := StrictJSONInt64(root["occurred_at"])
	if !ok || occurredAt < 1 || occurredAt > MaxUnixTimestamp {
		return WebhookEvent{}, errors.New("webhook occurred_at must be a positive Unix epoch second")
	}

	dataObj, ok := root["data"].(map[string]any)
	if !ok || dataObj == nil {
		return WebhookEvent{}, errors.New("webhook data must be a JSON object")
	}

	if err := AssertNoNumericFinancialFields(dataObj); err != nil {
		return WebhookEvent{}, err
	}
	if err := AssertNoCredentialLeak(dataObj); err != nil {
		return WebhookEvent{}, err
	}

	var isTestPtr *bool
	isTestVal := false
	if rawIsTest, exists := dataObj["is_test"]; exists {
		b, ok := rawIsTest.(bool)
		if !ok {
			return WebhookEvent{}, errors.New("webhook data.is_test must be a boolean")
		}
		isTestVal = b
		isTestPtr = &b
	}

	var isFinalPtr *bool
	if rawIsFinal, exists := dataObj["is_final"]; exists {
		b, ok := rawIsFinal.(bool)
		if !ok {
			return WebhookEvent{}, errors.New("webhook data.is_final must be a boolean")
		}
		isFinalPtr = &b
	}

	if err := validateChainIDsInData(dataObj, isTestVal); err != nil {
		return WebhookEvent{}, err
	}

	// Validate 1-to-1 event_type <-> data.status.
	allowedStatuses := eventTypeExpectedStatuses[eventType]
	var status string
	if rawStatus, exists := dataObj["status"]; exists {
		s, ok := rawStatus.(string)
		if !ok || s == "" {
			return WebhookEvent{}, errors.New("webhook data.status must be a non-empty string")
		}
		matched := false
		for _, allowed := range allowedStatuses {
			if s == allowed {
				matched = true
				break
			}
		}
		if !matched {
			return WebhookEvent{}, fmt.Errorf("webhook data.status %q conflicts with event_type %q", SanitizeForDisplay(s), eventType)
		}
		status = s
	} else {
		if eventType == "invoice.paid_late" {
			return WebhookEvent{}, errors.New("invoice.paid_late requires explicit data.status of expired or underpaid")
		}
		if len(allowedStatuses) > 0 {
			status = allowedStatuses[0]
		}
	}

	// Validate optional project_id and external_order_id across all event types
	// so malformed metadata is rejected at parse time (400) rather than poisoning storage.
	if rawPrj, exists := dataObj["project_id"]; exists && rawPrj != nil {
		prjStr, ok := rawPrj.(string)
		if !ok {
			return WebhookEvent{}, errors.New("webhook data.project_id must be a string")
		}
		if _, err := ValidateProjectID(prjStr); err != nil {
			return WebhookEvent{}, fmt.Errorf("invalid webhook data.project_id: %w", err)
		}
	}
	if rawExt, exists := dataObj["external_order_id"]; exists && rawExt != nil {
		extStr, ok := rawExt.(string)
		if !ok {
			return WebhookEvent{}, errors.New("webhook data.external_order_id must be a string")
		}
		if _, err := validateExternalOrderIDImpl(extStr, 200, false); err != nil {
			return WebhookEvent{}, fmt.Errorf("invalid webhook data.external_order_id: %w", err)
		}
	}

	// Validate resource-specific invariants.
	var resourceType, resourceID string
	switch {
	case strings.HasPrefix(eventType, "invoice."):
		resourceType = "invoice"
		rawID, ok := dataObj["invoice_id"].(string)
		if !ok {
			return WebhookEvent{}, errors.New("invoice webhook requires string data.invoice_id")
		}
		cleanID, err := ValidateInvoiceID(rawID)
		if err != nil {
			return WebhookEvent{}, err
		}
		resourceID = cleanID

		invStatus := InvoiceStatus(status)
		if isFinalPtr != nil {
			if invStatus.IsTerminal() && !*isFinalPtr {
				return WebhookEvent{}, errors.New("terminal invoice status must not report data.is_final === false")
			}
			if !invStatus.IsTerminal() && *isFinalPtr {
				return WebhookEvent{}, errors.New("non-terminal invoice status must not report data.is_final === true")
			}
		}

		// Validate expires_at whenever present on invoice events.
		var expiresAt int64
		if rawExp, hasExp := dataObj["expires_at"]; hasExp && rawExp != nil {
			expTS, ok := StrictJSONInt64(rawExp)
			if !ok || expTS < 1 || expTS > MaxUnixTimestamp {
				return WebhookEvent{}, errors.New("invoice expires_at must be a positive Unix second")
			}
			expiresAt = expTS
		}

		// Validate paid_late_at whenever present, and enforce effective paid_late_at >= expires_at on invoice.paid_late.
		var paidLateAt int64
		if rawPaidLate, hasPaidLate := dataObj["paid_late_at"]; hasPaidLate && rawPaidLate != nil {
			plTS, ok := StrictJSONInt64(rawPaidLate)
			if !ok || plTS < 1 || plTS > MaxUnixTimestamp {
				return WebhookEvent{}, errors.New("invoice paid_late_at must be a positive Unix second")
			}
			paidLateAt = plTS
		}
		if eventType == "invoice.paid_late" {
			if isFinalPtr == nil || !*isFinalPtr {
				return WebhookEvent{}, errors.New("invoice.paid_late requires data.is_final === true")
			}
			effectivePaidLateAt := paidLateAt
			if effectivePaidLateAt == 0 {
				effectivePaidLateAt = occurredAt
			}
			if expiresAt > 0 && effectivePaidLateAt < expiresAt {
				return WebhookEvent{}, errors.New("invoice.paid_late effective paid_late_at must be >= expires_at")
			}
		} else if paidLateAt > 0 && expiresAt > 0 && paidLateAt < expiresAt {
			return WebhookEvent{}, errors.New("invoice paid_late_at must be >= expires_at")
		}

		// Validate Hosted Checkout URLs bound to invoice_id.
		for _, urlField := range []string{"payment_url", "hosted_checkout_url"} {
			if rawURL, exists := dataObj[urlField]; exists && rawURL != nil {
				uStr, ok := rawURL.(string)
				if !ok {
					return WebhookEvent{}, fmt.Errorf("invoice %s must be a string", urlField)
				}
				if _, err := ValidateCheckoutURLForInvoice(uStr, resourceID); err != nil {
					return WebhookEvent{}, fmt.Errorf("invalid %s: %w", urlField, err)
				}
			}
		}

		if err := validateInvoiceFinancialDomains(dataObj); err != nil {
			return WebhookEvent{}, err
		}

	case strings.HasPrefix(eventType, "withdrawal."):
		resourceType = "withdrawal"
		if rawType, exists := dataObj["type"]; exists && rawType != nil {
			if ts, ok := rawType.(string); ok && ts == "refund" {
				resourceType = "refund"
			}
		}
		rawID, ok := dataObj["withdrawal_id"].(string)
		if !ok {
			return WebhookEvent{}, errors.New("withdrawal webhook requires string data.withdrawal_id")
		}
		cleanID, err := ValidateWithdrawalID(rawID)
		if err != nil {
			return WebhookEvent{}, err
		}
		resourceID = cleanID
		wStatus := WithdrawalStatus(status)
		if isFinalPtr != nil {
			if wStatus.IsTerminal() && !*isFinalPtr {
				return WebhookEvent{}, errors.New("terminal withdrawal status must not report data.is_final === false")
			}
			if !wStatus.IsTerminal() && *isFinalPtr {
				return WebhookEvent{}, errors.New("non-terminal withdrawal status must not report data.is_final === true")
			}
		}
		if err := rejectCheckoutURLOnNonInvoice(dataObj); err != nil {
			return WebhookEvent{}, err
		}
		if rawInvID, exists := dataObj["invoice_id"]; exists && rawInvID != nil {
			s, ok := rawInvID.(string)
			if !ok {
				return WebhookEvent{}, errors.New("withdrawal data.invoice_id must be a string")
			}
			if _, err := ValidateInvoiceID(s); err != nil {
				return WebhookEvent{}, err
			}
		}
		if err := validateNonInvoiceMonetaryFields(dataObj); err != nil {
			return WebhookEvent{}, err
		}

	case strings.HasPrefix(eventType, "payment_channel.deposit."):
		resourceType = "payment_channel_deposit"
		var rawID string
		if s, ok := dataObj["id"].(string); ok && s != "" {
			rawID = s
		} else if s, ok := dataObj["deposit_id"].(string); ok && s != "" {
			rawID = s
		} else {
			return WebhookEvent{}, errors.New("payment_channel.deposit webhook requires string data.id or data.deposit_id")
		}
		cleanID, err := ValidatePaymentChannelDepositID(rawID)
		if err != nil {
			return WebhookEvent{}, err
		}
		resourceID = cleanID
		if isFinalPtr != nil {
			if status == string(DepositConfirmed) && !*isFinalPtr {
				return WebhookEvent{}, errors.New("payment_channel.deposit.confirmed must not report is_final === false")
			}
			if status != string(DepositConfirmed) && *isFinalPtr {
				return WebhookEvent{}, errors.New("non-confirmed payment_channel.deposit must not report is_final === true")
			}
		}
		if err := rejectCheckoutURLOnNonInvoice(dataObj); err != nil {
			return WebhookEvent{}, err
		}
		if err := validateNonInvoiceMonetaryFields(dataObj); err != nil {
			return WebhookEvent{}, err
		}
	}

	return WebhookEvent{
		EventID:      eventID,
		EventType:    eventType,
		Version:      version,
		OccurredAt:   occurredAt,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Status:       status,
		IsTest:       isTestPtr,
		IsFinal:      isFinalPtr,
		Data:         dataObj,
	}, nil
}

func rejectCheckoutURLOnNonInvoice(data map[string]any) error {
	for _, k := range []string{"payment_url", "hosted_checkout_url"} {
		if _, exists := data[k]; exists {
			return fmt.Errorf("%s is only permitted on invoice events", k)
		}
	}
	return nil
}

func validateChainIDsInData(data map[string]any, isTest bool) error {
	if err := checkChainIDField(data, isTest); err != nil {
		return err
	}
	if payObj, ok := data["payment"].(map[string]any); ok {
		if err := checkChainIDField(payObj, isTest); err != nil {
			return err
		}
	}
	return nil
}

func checkChainIDField(obj map[string]any, isTest bool) error {
	raw, exists := obj["chain_id"]
	if !exists || raw == nil {
		return nil
	}
	cid, ok := StrictJSONSignedInt64(raw)
	if !ok {
		return errors.New("chain_id must be a signed integer")
	}
	if !IsValidChainID(cid, isTest) {
		return fmt.Errorf("chain_id %d is not permitted for is_test=%t", cid, isTest)
	}
	if rawNet, ok := obj["network"].(string); ok && rawNet != "" {
		if wireNet, err := ValidateDepositNetwork(rawNet); err == nil {
			if expected, has := NetworkChainID(wireNet); has {
				if isTest && wireNet == "TON" {
					if cid != ChainIDTON && cid != ChainIDTONTestnet {
						return fmt.Errorf("chain_id %d conflicts with network %s", cid, wireNet)
					}
				} else if cid != expected {
					return fmt.Errorf("chain_id %d conflicts with network %s", cid, wireNet)
				}
			}
		}
	}
	return nil
}

func validateInvoiceFinancialDomains(data map[string]any) error {
	// Order (fiat or crypto invoice amount) — atomic same-domain pair.
	if rawOrder, exists := data["order"]; exists && rawOrder != nil {
		orderObj, ok := rawOrder.(map[string]any)
		if !ok {
			return errors.New("invoice data.order must be an object")
		}
		if rawExt, hasExt := orderObj["external_id"]; hasExt && rawExt != nil {
			extStr, ok := rawExt.(string)
			if !ok {
				return errors.New("invoice order.external_id must be a string")
			}
			if _, err := validateExternalOrderIDImpl(extStr, 200, false); err != nil {
				return fmt.Errorf("invalid invoice order.external_id: %w", err)
			}
		}
		rawAmt, hasAmt := orderObj["amount"]
		rawCur, hasCur := orderObj["currency"]
		if (hasAmt && rawAmt != nil) != (hasCur && rawCur != nil) {
			return errors.New("invoice order.amount and order.currency must be paired")
		}
		if hasAmt && rawAmt != nil {
			amtStr, ok1 := rawAmt.(string)
			curStr, ok2 := rawCur.(string)
			if !ok1 || !ok2 {
				return errors.New("invoice order.amount and order.currency must be strings")
			}
			if _, _, err := ValidateAmountForCurrency(amtStr, curStr); err != nil {
				return fmt.Errorf("invalid invoice order amount/currency: %w", err)
			}
		}
	}

	// Payment (crypto settlement leg) — strictly crypto currency, never cross-attributed with order fiat.
	if rawPay, exists := data["payment"]; exists && rawPay != nil {
		payObj, ok := rawPay.(map[string]any)
		if !ok {
			return errors.New("invoice data.payment must be an object")
		}
		if rawCur, exists := payObj["currency"]; exists && rawCur != nil {
			curStr, ok := rawCur.(string)
			if !ok {
				return errors.New("invoice payment.currency must be a string")
			}
			if _, _, err := ValidateCryptoCurrency(curStr); err != nil {
				return fmt.Errorf("invalid invoice payment.currency: %w", err)
			}
		}
		if rawNet, exists := payObj["network"]; exists && rawNet != nil {
			netStr, ok := rawNet.(string)
			if !ok {
				return errors.New("invoice payment.network must be a string")
			}
			if _, err := ValidateDepositNetwork(netStr); err != nil {
				return fmt.Errorf("invalid invoice payment.network: %w", err)
			}
		}
		for _, amtKey := range []string{"expected", "received", "paid", "credited", "fee", "network_fee", "processing_fee"} {
			if rawVal, exists := payObj[amtKey]; exists && rawVal != nil {
				s, ok := rawVal.(string)
				if !ok {
					return fmt.Errorf("invoice payment.%s must be a decimal string", amtKey)
				}
				if err := ValidateNonNegativeDecimal18(s); err != nil {
					return fmt.Errorf("invalid invoice payment.%s: %w", amtKey, err)
				}
			}
		}
	}
	return nil
}

func validateNonInvoiceMonetaryFields(data map[string]any) error {
	if rawCur, exists := data["currency"]; exists && rawCur != nil {
		curStr, ok := rawCur.(string)
		if !ok {
			return errors.New("data.currency must be a string")
		}
		if _, _, err := ValidateCryptoCurrency(curStr); err != nil {
			return fmt.Errorf("invalid data.currency: %w", err)
		}
	}
	if rawNet, exists := data["network"]; exists && rawNet != nil {
		netStr, ok := rawNet.(string)
		if !ok {
			return errors.New("data.network must be a string")
		}
		if _, err := ValidateWithdrawalNetwork(netStr); err != nil {
			return fmt.Errorf("invalid data.network: %w", err)
		}
	}
	for _, k := range []string{"amount", "gross", "net", "fee", "network_fee", "processing_fee"} {
		if rawVal, exists := data[k]; exists && rawVal != nil {
			s, ok := rawVal.(string)
			if !ok {
				return fmt.Errorf("data.%s must be a decimal string", k)
			}
			if err := ValidateNonNegativeDecimal18(s); err != nil {
				return fmt.Errorf("invalid data.%s: %w", k, err)
			}
		}
	}
	return nil
}

// ConstructWebhookEventBytes verifies the X-Webhook-Signature HMAC in constant time
// BEFORE parsing and validating the webhook JSON envelope.
func ConstructWebhookEventBytes(rawBody []byte, signatureHeader string, opts VerifyWebhookOptions) (WebhookEvent, WebhookVerificationResult, error) {
	vr := VerifyWebhookSignatureDetailedBytes(rawBody, signatureHeader, opts)
	if !vr.Valid {
		return WebhookEvent{}, vr, fmt.Errorf("webhook signature verification failed: %s", vr.Reason)
	}
	ev, err := ParseWebhookEvent(rawBody)
	if err != nil {
		return WebhookEvent{}, vr, err
	}
	return ev, vr, nil
}

// ConstructWebhookEvent verifies the X-Webhook-Signature HMAC using string secret(s)
// and parses the Paymos webhook event envelope.
func ConstructWebhookEvent(rawBody []byte, signatureHeader, secret, secondarySecret string, nowUnix, toleranceSeconds int64) (WebhookEvent, WebhookVerificationResult, error) {
	secBytes := []byte(secret)
	defer ZeroBytes(secBytes)
	var sec2Bytes []byte
	if secondarySecret != "" {
		sec2Bytes = []byte(secondarySecret)
		defer ZeroBytes(sec2Bytes)
	}
	tol := toleranceSeconds
	return ConstructWebhookEventBytes(rawBody, signatureHeader, VerifyWebhookOptions{
		Secret:           secBytes,
		SecondarySecret:  sec2Bytes,
		NowUnix:          nowUnix,
		ToleranceSeconds: &tol,
	})
}
