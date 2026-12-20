package paymosjsonfeed

import (
	"encoding/json"
	"math/bits"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Redacted is the canonical secret redaction replacement marker.
	Redacted = "[REDACTED]"

	// DefaultEllipsis is the default truncation suffix for RedactAndTruncate.
	DefaultEllipsis = "..."

	// MinExplicitSecretLength is the minimum rune length for explicit caller
	// secrets passed to RedactSecrets to avoid corrupting short prose tokens.
	MinExplicitSecretLength = 6

	// MaxCredentialLength is the maximum permitted byte length for API keys,
	// API secrets, and webhook signing secrets.
	MaxCredentialLength = 256

	// MaxDecodePasses is the maximum bounded number of escape-decoding passes
	// before failing closed on deeply nested escape evasion.
	MaxDecodePasses = 6

	maxNestedSGRDepth          = 65536
	maxChallengeParamLen       = 17 // len("error_description")
	maxChallengeValueLen       = 128
	maxUnquotedChallengeValLen = 64
	maxNFIntermediates         = 16
	maxAuthVisPrefix           = 64
	maxDerivedViewRunes        = 12_000_000
	maxScrubDepth              = 32
	maxScrubNodes              = 16384
)

var (
	credentialPrefixes = []string{
		"pk_live_", "pk_test_",
		"rk_live_", "rk_test_",
		"sk_live_", "sk_test_",
		"rs_live_", "rs_test_",
		"whsec_", "wgt_",
	}

	shortAnchoredPrefixes = []string{
		"pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_",
	}

	nonWidgetShortAnchoredPrefixes = []string{
		"pk_", "rk_", "sk_", "rs_", "whsec_",
	}

	authProseStopwords = map[string]struct{}{
		"authentication": {}, "authorization": {}, "basic": {}, "bearer": {},
		"credentials": {}, "credential": {}, "token": {}, "tokens": {},
		"header": {}, "headers": {}, "scheme": {}, "signature": {},
		"signing": {}, "secret": {}, "verification": {}, "digest": {},
		"oauth": {}, "validation": {}, "setup": {}, "mode": {}, "access": {},
		"auth": {}, "request": {}, "payload": {}, "mismatch": {},
		"missing": {}, "invalid": {}, "required": {}, "failed": {},
		"error": {}, "paymos": {}, "expired": {}, "expiration": {},
		"revoked": {}, "refreshed": {}, "format": {}, "type": {},
		"prefix": {}, "length": {}, "status": {}, "hello": {}, "world": {},
		"example": {}, "sample": {}, "test": {}, "ok": {},
	}

	challengeParamNames = map[string]struct{}{
		"realm":             {},
		"charset":           {},
		"error":             {},
		"error_description": {},
		"error_uri":         {},
		"scope":             {},
		"qop":               {},
		"nonce":             {},
		"stale":             {},
		"domain":            {},
		"opaque":            {},
		"userhash":          {},
		"algorithm":         {},
	}

	sensitiveKeyNames = map[string]struct{}{
		"authorization":            {},
		"proxy-authorization":      {},
		"proxy_authorization":      {},
		"cookie":                   {},
		"set-cookie":               {},
		"x-webhook-signature":      {},
		"api_key":                  {},
		"apikey":                   {},
		"api_secret":               {},
		"apisecret":                {},
		"payment_key":              {},
		"paymentkey":               {},
		"payment_secret":           {},
		"paymentsecret":            {},
		"payout_key":               {},
		"payoutkey":                {},
		"payout_secret":            {},
		"payoutsecret":             {},
		"webhook_secret":           {},
		"webhooksecret":            {},
		"secondary_webhook_secret": {},
		"previous_secret":          {},
		"secret":                   {},
		"password":                 {},
		"passwd":                   {},
		"private_key":              {},
		"access_token":             {},
		"refresh_token":            {},
		"signature":                {},
	}

	redactedRunes = []rune(Redacted)
	redactedUpper = strings.ToUpper(Redacted)
)

type mappedView struct {
	runes      []rune
	origStarts []int32
	origEnds   []int32
	bsLevel    []int8
}

type byteSpan struct {
	start int
	end   int
}

type ctrlStringWatermark struct {
	scanStart int
	nextTerm  int
	termEnd   int
	abortEnd  int
}

type csKind uint8

const (
	csKindNone csKind = 0
	csKindOSC  csKind = 1 << 0
	csKindDCS  csKind = 1 << 1
	csKindSOS  csKind = 1 << 2
	csKindPM   csKind = 1 << 3
	csKindAPC  csKind = 1 << 4
)

var allCSKinds = []csKind{csKindOSC, csKindDCS, csKindSOS, csKindPM, csKindAPC}

func isASCIIAlpha(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }
func isASCIILower(r rune) bool { return r >= 'a' && r <= 'z' }
func isASCIIUpper(r rune) bool { return r >= 'A' && r <= 'Z' }
func isASCIIDigit(r rune) bool { return r >= '0' && r <= '9' }
func isASCIIAlnum(r rune) bool { return isASCIIAlpha(r) || isASCIIDigit(r) }

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func hexRuneVal(r rune) int {
	switch {
	case r >= '0' && r <= '9':
		return int(r - '0')
	case r >= 'a' && r <= 'f':
		return int(r-'a') + 10
	case r >= 'A' && r <= 'F':
		return int(r-'A') + 10
	default:
		return -1
	}
}

func isPrintableASCIIOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func isDisallowedControlRune(r rune) bool {
	return r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029
}

// isVT500IgnoredControl reports whether r is a VT500 / ECMA-48 ignored C0 control
// (excluding CAN 0x18, SUB 0x1A, and ESC 0x1B) or DEL (0x7F).
func isVT500IgnoredControl(r rune) bool {
	return r == 0x7F || (r >= 0x00 && r <= 0x1F && r != 0x18 && r != 0x1A && r != 0x1B)
}

func isRFC9110Tchar(r rune) bool {
	if isASCIIAlnum(r) {
		return true
	}
	switch r {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func classify7BitCSKind(b byte) (kind csKind, allowBEL bool) {
	switch b {
	case ']':
		return csKindOSC, true
	case 'P':
		return csKindDCS, false
	case 'X':
		return csKindSOS, false
	case '^':
		return csKindPM, false
	case '_':
		return csKindAPC, false
	default:
		return csKindNone, false
	}
}

func classifyC1CSKind(r rune) (kind csKind, allowBEL bool) {
	switch r {
	case 0x9D:
		return csKindOSC, true
	case 0x90:
		return csKindDCS, false
	case 0x98:
		return csKindSOS, false
	case 0x9E:
		return csKindPM, false
	case 0x9F:
		return csKindAPC, false
	default:
		return csKindNone, false
	}
}

func is2ByteECMA48ESCByte(b byte) bool {
	if b < 0x30 || b > 0x7E {
		return false
	}
	switch b {
	case '[', ']', 'P', 'X', '^', '_':
		return false
	default:
		return true
	}
}

func isCredentialDelimiter(r rune) bool {
	switch r {
	case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&':
		return true
	default:
		return false
	}
}

func isCredentialBodyRune(r rune) bool {
	return r > 0x20 && r < 0x7F && !isCredentialDelimiter(r)
}

func isBasicTokenRune(r rune) bool {
	return isASCIIAlnum(r) || r == '+' || r == '/' || r == '=' || r == ':' || r == '-' || r == '_'
}

func isBasicTrailingDelimiter(r rune) bool {
	switch r {
	case '@', '?', '!', '#', '$', '*', '~', '|', '^':
		return true
	default:
		return false
	}
}

func isAuthSeparator(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' || r == '+'
}

func isV1Whitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
}

func isChallengeValueBadStart(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ':', '}', ']', ')', '"', '\'', '\\', '<', '>', '&':
		return true
	default:
		return false
	}
}

func isChallengeAfterCloseOK(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ',', ';', ')', ']', '}', '"', '\'', '<':
		return true
	default:
		return false
	}
}

func isStrictUnquotedChallengeValue(tok []rune) bool {
	if len(tok) == 0 || len(tok) > maxUnquotedChallengeValLen {
		return false
	}
	dots := 0
	for _, r := range tok {
		if r == '.' {
			dots++
			if dots >= 2 {
				return false
			}
			continue
		}
		if isASCIIAlnum(r) {
			continue
		}
		switch r {
		case '!', '#', '$', '%', '&', '\'', '*', '-', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func startsWithASCIICIRunes(runes []rune, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(runes) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := runes[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != rune(targetLower[k]) {
			return false
		}
	}
	return true
}

func startsWithASCIICIString(s string, offset int, targetLower string) bool {
	tLen := len(targetLower)
	if offset < 0 || offset+tLen > len(s) {
		return false
	}
	for k := 0; k < tLen; k++ {
		c := s[offset+k]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != targetLower[k] {
			return false
		}
	}
	return true
}

func startsWithRunes(runes []rune, offset int, target []rune) bool {
	if offset < 0 || offset+len(target) > len(runes) {
		return false
	}
	for k, tr := range target {
		if runes[offset+k] != tr {
			return false
		}
	}
	return true
}

func runesEqual(a, b []rune) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func runesToASCIILower(r []rune) string {
	b := make([]byte, len(r))
	for i, c := range r {
		if c >= 'A' && c <= 'Z' {
			b[i] = byte(c + 32)
		} else if c < 128 {
			b[i] = byte(c)
		} else {
			return strings.ToLower(string(r))
		}
	}
	return string(b)
}

// ContainsControlChar reports whether s contains C0 controls, DEL, C1 controls, or U+2028/U+2029.
func ContainsControlChar(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b := s[i]
			if b <= 0x1F || (b >= 0x7F && b <= 0x9F) {
				return true
			}
			i++
			continue
		}
		if isDisallowedControlRune(r) {
			return true
		}
		i += size
	}
	return false
}

// ContainsLoneSurrogate reports whether s contains invalid UTF-8 bytes.
func ContainsLoneSurrogate(s string) bool {
	return !utf8.ValidString(s)
}

// ContainsWhitespaceOrControl reports whether s contains whitespace or disallowed controls.
func ContainsWhitespaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || isDisallowedControlRune(r) {
			return true
		}
	}
	return false
}

// ContainsAnchoredSecretPrefix reports whether s contains a Paymos credential prefix
// (pk_, rk_, sk_, rs_, whsec_, wgt_) anchored at start-of-string or after a non-alnum separator.
func ContainsAnchoredSecretPrefix(s string) bool {
	return containsAnchoredPrefixList(s, shortAnchoredPrefixes)
}

// ContainsNonWidgetSecretPrefix reports whether s contains a server/API Paymos credential prefix
// (pk_, rk_, sk_, rs_, whsec_) while permitting widget identifiers (wgt_*).
func ContainsNonWidgetSecretPrefix(s string) bool {
	return containsAnchoredPrefixList(s, nonWidgetShortAnchoredPrefixes)
}

func containsAnchoredPrefixList(s string, prefixes []string) bool {
	if len(s) < 3 {
		return false
	}
	n := len(s)
	for i := 0; i <= n-3; i++ {
		if i > 0 && isASCIIAlnum(rune(s[i-1])) {
			continue
		}
		b := s[i]
		if b != 'p' && b != 'P' && b != 'r' && b != 'R' && b != 's' && b != 'S' && b != 'w' && b != 'W' {
			continue
		}
		for _, pref := range prefixes {
			if startsWithASCIICIString(s, i, pref) {
				return true
			}
		}
	}
	return false
}

func isStrictWidgetTokenBodyByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

// IsCleanAllowingWidgetToken reports whether s contains no secrets other than
// strictly well-formed widget-key tokens (wgt_* / WGT_*) with clean suffixes.
// Rejects encoded/escaped credential smuggling inside wgt_*/WGT_* tokens across
// all decoded variants (e.g. "wgt_foo%20sk_live_...", "WGT_\u0073k_live_...").
func IsCleanAllowingWidgetToken(s string) bool {
	if s == "" {
		return true
	}
	// Check raw + all escape-decoded variants for any non-widget secret prefix.
	variants, exceeded := DecodeEscapedVariants(s)
	if exceeded {
		return false
	}
	for _, v := range variants {
		if ContainsNonWidgetSecretPrefix(v) {
			return false
		}
	}
	// Quick clean path when no widget prefix exists anywhere.
	if !containsAnchoredPrefixList(s, []string{"wgt_"}) {
		return RedactSecrets(s) == s
	}
	// Reject percent/backslash escape obfuscation alongside any wgt_ token.
	if strings.ContainsAny(s, `%\`) || ContainsControlChar(s) {
		return false
	}

	// Replace only strictly valid [A-Za-z0-9._-] wgt_*/WGT_* tokens whose suffix
	// itself is clean, then verify the remaining string passes RedactSecrets unchanged.
	var sb strings.Builder
	sb.Grow(len(s))
	n := len(s)
	for i := 0; i < n; {
		if (i == 0 || !isASCIIAlnum(rune(s[i-1]))) && startsWithASCIICIString(s, i, "wgt_") {
			end := i + 4
			for end < n && isStrictWidgetTokenBodyByte(s[end]) {
				end++
			}
			// Must have non-empty body and end at a delimiter/end-of-string (not followed by %, \, etc.).
			if end > i+4 && (end == n || s[end] == ' ' || s[end] == '\t' || s[end] == ',' || s[end] == ';') {
				suffix := s[i+4 : end]
				if ContainsNonWidgetSecretPrefix(suffix) || RedactSecrets(suffix) != suffix {
					return false
				}
				sb.WriteString("wid")
				i = end
				continue
			}
			return false
		}
		sb.WriteByte(s[i])
		i++
	}
	replaced := sb.String()
	return RedactSecrets(replaced) == replaced
}

// ---------------------------------------------------------------------------
// Strictly O(N) stack-based nested SGR/CSI collapsing (depth 20,000+ in O(N))
// Handles embedded 2-byte ESC M, nested nF (ESC ( B), and re-fused ESC finals.
// ---------------------------------------------------------------------------

const (
	sgrFrameESC uint8 = 1
	sgrFrameCSI uint8 = 2
	sgrFrameNF  uint8 = 3
)

func collapseNestedSGRView(base mappedView) (view mappedView, changed bool, exceeded bool) {
	s := base.runes
	n := len(s)
	hasIntro := false
	for i := 0; i < n; i++ {
		if s[i] == 0x1B || s[i] == 0x9B {
			hasIntro = true
			break
		}
	}
	if !hasIntro {
		return base, false, false
	}

	outRunes := make([]rune, n)
	outStarts := make([]int32, n)
	outEnds := make([]int32, n)
	outLevels := make([]int8, n)
	outLen := 0

	frameOutStart := make([]int, 0, 16)
	frameState := make([]uint8, 0, 16)
	frameDigits := make([]int, 0, 16)

	writeOut := func(idx int) {
		outRunes[outLen] = s[idx]
		outStarts[outLen] = base.origStarts[idx]
		outEnds[outLen] = base.origEnds[idx]
		outLevels[outLen] = base.bsLevel[idx]
		outLen++
	}

	for i := 0; i < n; i++ {
		c := s[i]
		if c == 0x1B {
			if len(frameState) >= maxNestedSGRDepth {
				return mappedView{}, true, true
			}
			frameOutStart = append(frameOutStart, outLen)
			frameState = append(frameState, sgrFrameESC)
			frameDigits = append(frameDigits, 0)
			writeOut(i)
			continue
		}
		if c == 0x9B {
			if len(frameState) >= maxNestedSGRDepth {
				return mappedView{}, true, true
			}
			frameOutStart = append(frameOutStart, outLen)
			frameState = append(frameState, sgrFrameCSI)
			frameDigits = append(frameDigits, 0)
			writeOut(i)
			continue
		}
		if isVT500IgnoredControl(c) {
			writeOut(i)
			continue
		}
		topIdx := len(frameState) - 1
		if topIdx >= 0 {
			st := frameState[topIdx]
			if st == sgrFrameESC {
				if c == '[' && !startsWithRunes(s, i, redactedRunes) {
					frameState[topIdx] = sgrFrameCSI
					frameDigits[topIdx] = 0
					writeOut(i)
					continue
				}
				// Embedded 2-byte ESC (e.g. ESC M) nested inside an outer CSI/ESC frame:
				// pop the inner 2-byte ESC frame so the outer frame continues cleanly!
				if topIdx >= 1 && c < 0x80 && is2ByteECMA48ESCByte(byte(c)) {
					outLen = frameOutStart[topIdx]
					frameOutStart = frameOutStart[:topIdx]
					frameState = frameState[:topIdx]
					frameDigits = frameDigits[:topIdx]
					changed = true
					continue
				}
				// Embedded nF sequence (e.g. ESC ( B) nested inside an outer CSI/ESC frame:
				if topIdx >= 1 && c >= 0x20 && c <= 0x2F {
					frameState[topIdx] = sgrFrameNF
					frameDigits[topIdx] = 1
					writeOut(i)
					continue
				}
				frameOutStart = frameOutStart[:0]
				frameState = frameState[:0]
				frameDigits = frameDigits[:0]
				writeOut(i)
				continue
			}
			if st == sgrFrameNF {
				if c >= 0x20 && c <= 0x2F && frameDigits[topIdx] < maxNFIntermediates {
					frameDigits[topIdx]++
					writeOut(i)
					continue
				}
				if (c >= 0x30 && c <= 0x7E) || c == 0x18 || c == 0x1A {
					outLen = frameOutStart[topIdx]
					frameOutStart = frameOutStart[:topIdx]
					frameState = frameState[:topIdx]
					frameDigits = frameDigits[:topIdx]
					changed = true
					continue
				}
				frameOutStart = frameOutStart[:0]
				frameState = frameState[:0]
				frameDigits = frameDigits[:0]
				writeOut(i)
				continue
			}
			// sgrFrameCSI
			if c == 'm' {
				outLen = frameOutStart[topIdx]
				frameOutStart = frameOutStart[:topIdx]
				frameState = frameState[:topIdx]
				frameDigits = frameDigits[:topIdx]
				changed = true
				continue
			}
			if isASCIIDigit(c) {
				nextDigits := frameDigits[topIdx] + 1
				if nextDigits <= 4 {
					frameDigits[topIdx] = nextDigits
					writeOut(i)
					continue
				}
			} else if c == ';' || c == ':' {
				frameDigits[topIdx] = 0
				writeOut(i)
				continue
			}
			frameOutStart = frameOutStart[:0]
			frameState = frameState[:0]
			frameDigits = frameDigits[:0]
		}
		writeOut(i)
	}

	if !changed {
		return base, false, false
	}
	return mappedView{
		runes:      outRunes[:outLen],
		origStarts: outStarts[:outLen],
		origEnds:   outEnds[:outLen],
		bsLevel:    outLevels[:outLen],
	}, true, false
}

func collapseNestedSGRString(text string) (out string, changed bool, exceeded bool) {
	if strings.IndexByte(text, 0x1B) < 0 && strings.IndexByte(text, 0x9B) < 0 && !strings.ContainsRune(text, 0x9B) {
		return text, false, false
	}
	v := buildInitialView(text)
	collapsed, ch, exc := collapseNestedSGRView(v)
	if exc {
		return Redacted, true, true
	}
	if !ch {
		return text, false, false
	}
	return string(collapsed.runes), true, false
}

// ---------------------------------------------------------------------------
// Strictly O(N) VT500 control-string, unbounded ST bridge, and ANSI scrubber
// ---------------------------------------------------------------------------

func trySkipSGRCSIRunes(s []rune, start int) int {
	n := len(s)
	j := start
	runDigits := 0
	for j < n {
		c := s[j]
		if isVT500IgnoredControl(c) {
			j++
			continue
		}
		if isASCIIDigit(c) {
			runDigits++
			if runDigits > 4 {
				return -1
			}
			j++
			continue
		}
		if c == ';' || c == ':' {
			runDigits = 0
			j++
			continue
		}
		if c == 'm' {
			return j + 1
		}
		return -1
	}
	return -1
}

// skipVT500AndSGRRunes skips arbitrarily long runs of VT500 ignored controls (C0/DEL)
// and SGR CSI sequences in O(N) (no artificial bridge cap for unbounded ST bridges).
func skipVT500AndSGRRunes(s []rune, p int) int {
	n := len(s)
	for p < n {
		c := s[p]
		if isVT500IgnoredControl(c) {
			p++
			continue
		}
		if c == 0x1B && p+1 < n && s[p+1] == '[' {
			if end := trySkipSGRCSIRunes(s, p+2); end > 0 {
				p = end
				continue
			}
			break
		}
		if c == 0x9B {
			if end := trySkipSGRCSIRunes(s, p+1); end > 0 {
				p = end
				continue
			}
			break
		}
		break
	}
	return p
}

// scanControlStringRunes scans a control string (OSC/DCS/SOS/PM/APC) from bodyStart
// in amortized O(N) using monotonic watermarks, returning:
//   - termEnd >= 0 if cleanly terminated by ST (including unbounded ST bridge) or BEL (for OSC)
//   - abortEnd >= 0 if cleanly terminated OR aborted by VT500 CAN (0x18), SUB (0x1A), ESC, or C1.
func scanControlStringRunes(s []rune, bodyStart int, allowBEL bool, wm *ctrlStringWatermark) (termEnd int, abortEnd int) {
	n := len(s)
	if wm != nil && bodyStart >= wm.scanStart && bodyStart <= wm.nextTerm {
		if wm.termEnd >= 0 {
			return wm.termEnd, wm.termEnd
		}
		if bodyStart < wm.nextTerm {
			return -1, wm.abortEnd
		}
	}
	j := bodyStart
	foundNext := n
	foundTerm := -1
	foundAbort := -1
	for j < n {
		c := s[j]
		if (allowBEL && c == 0x07) || c == 0x9C {
			foundNext = j
			foundTerm = j + 1
			foundAbort = j + 1
			break
		}
		if c == 0x18 || c == 0x1A {
			// VT500 CAN / SUB aborts the control string and returns to ground.
			foundNext = j
			foundTerm = -1
			foundAbort = j + 1
			break
		}
		if c == 0x1B {
			afterEsc := skipVT500AndSGRRunes(s, j+1)
			if afterEsc < n && s[afterEsc] == '\\' {
				foundNext = j
				foundTerm = afterEsc + 1
				foundAbort = afterEsc + 1
				break
			}
			// VT500 ESC (including ESC [ ... m when not bridging to ST '\') aborts
			// the control string immediately before ESC so the following sequence executes.
			foundNext = j
			foundTerm = -1
			foundAbort = j
			break
		}
		if c == 0x9B {
			// C1 CSI aborts an active control string immediately before 0x9B.
			foundNext = j
			foundTerm = -1
			foundAbort = j
			break
		}
		if c == '\n' || c == '\r' {
			foundNext = j
			foundTerm = -1
			foundAbort = -1
			break
		}
		if c == 0x90 || c == 0x98 || c == 0x9D || c == 0x9E || c == 0x9F {
			foundNext = j
			foundTerm = -1
			foundAbort = j
			break
		}
		j++
	}
	if wm != nil && (foundNext > wm.nextTerm || (foundNext == wm.nextTerm && bodyStart < wm.scanStart)) {
		wm.scanStart = bodyStart
		wm.nextTerm = foundNext
		wm.termEnd = foundTerm
		wm.abortEnd = foundAbort
	}
	return foundTerm, foundAbort
}

func consumeCSITailRunes(s []rune, start, fallback int) int {
	n := len(s)
	j := start
	for j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVT500IgnoredControl(s[j])) {
		j++
	}
	for j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVT500IgnoredControl(s[j])) {
		j++
	}
	if j < n {
		if startsWithRunes(s, j, redactedRunes) {
			return j
		}
		if s[j] >= 0x40 && s[j] <= 0x7E {
			return j + 1
		}
		// VT500 abort: CAN (0x18) / SUB (0x1A) aborts CSI and is consumed;
		// ESC (0x1B) or C1 (0x80..0x9F) aborts CSI immediately before the aborting introducer.
		if s[j] == 0x18 || s[j] == 0x1A {
			return j + 1
		}
		if s[j] == 0x1B || (s[j] >= 0x80 && s[j] <= 0x9F) {
			return j
		}
	}
	return fallback
}

func consume7BitESCRunes(s []rune, i int, oscWM, stWM *ctrlStringWatermark, consumeAborted bool) int {
	n := len(s)
	if i+1 >= n {
		return i + 1
	}
	p := skipVT500AndSGRRunes(s, i+1)
	if p >= n {
		return p
	}
	if startsWithRunes(s, p, redactedRunes) {
		return p
	}
	next := s[p]
	if next == 0x18 || next == 0x1A {
		return p + 1
	}
	if next == 0x1B || (next >= 0x80 && next <= 0x9F) {
		return p
	}
	if next == '[' {
		return consumeCSITailRunes(s, p+1, p)
	}
	if next < 0x80 {
		if kind, allowBEL := classify7BitCSKind(byte(next)); kind != csKindNone {
			wm := stWM
			if allowBEL {
				wm = oscWM
			}
			termEnd, abortEnd := scanControlStringRunes(s, p+1, allowBEL, wm)
			if termEnd >= 0 {
				return termEnd
			}
			if consumeAborted && abortEnd >= 0 {
				return abortEnd
			}
			return p
		}
	}
	if next >= 0x20 && next <= 0x2F {
		j := p
		nonIgn := 0
		for j < n {
			c := s[j]
			if isVT500IgnoredControl(c) {
				j++
			} else if c >= 0x20 && c <= 0x2F && nonIgn < maxNFIntermediates {
				nonIgn++
				j++
			} else {
				break
			}
		}
		if nonIgn > 0 && j < n {
			if startsWithRunes(s, j, redactedRunes) {
				return j
			}
			if s[j] >= 0x30 && s[j] <= 0x7E {
				return j + 1
			}
			// VT500 abort of nF sequence by CAN/SUB or ESC/C1.
			if s[j] == 0x18 || s[j] == 0x1A {
				return j + 1
			}
			if s[j] == 0x1B || (s[j] >= 0x80 && s[j] <= 0x9F) {
				return j
			}
		}
		return p
	}
	if next < 0x80 && is2ByteECMA48ESCByte(byte(next)) {
		return p + 1
	}
	return i + 1
}

// ScrubControlChars strips arbitrarily nested SGR, ANSI CSI, OSC/DCS/SOS/PM/APC
// control strings (terminated or VT500-aborted), nF and re-fused 2-byte ESC
// sequences, invalid UTF-8, and C0/DEL/C1 controls in strict O(N) time while
// protecting "[REDACTED]" markers.
func ScrubControlChars(text string) string {
	if text == "" {
		return ""
	}
	collapsed, _, exceeded := collapseNestedSGRString(text)
	if exceeded {
		return Redacted
	}
	runes := []rune(collapsed)
	n := len(runes)
	var out strings.Builder
	out.Grow(len(collapsed))
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}

	for i := 0; i < n; {
		r := runes[i]
		if r == 0x1B {
			i = consume7BitESCRunes(runes, i, &oscWM, &stWM, true)
			continue
		}
		if r == 0x9B {
			i = consumeCSITailRunes(runes, i+1, i+1)
			continue
		}
		if kind, allowBEL := classifyC1CSKind(r); kind != csKindNone {
			wm := &stWM
			if allowBEL {
				wm = &oscWM
			}
			termEnd, abortEnd := scanControlStringRunes(runes, i+1, allowBEL, wm)
			if termEnd >= 0 {
				i = termEnd
			} else if abortEnd >= 0 {
				i = abortEnd
			} else {
				i++
			}
			continue
		}
		if r == '\r' && i+1 < n && runes[i+1] == '\n' {
			out.WriteByte(' ')
			i += 2
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029' {
			out.WriteByte(' ')
		} else if r != utf8.RuneError && !isDisallowedControlRune(r) {
			out.WriteRune(r)
		}
		i++
	}
	return out.String()
}

// MaskKey returns a log-safe masked representation of a Paymos key (e.g. "pk_test_****")
// or "****" for unrecognized non-empty strings.
func MaskKey(key string) string {
	if strings.TrimSpace(key) == "" {
		return "(not configured)"
	}
	if ContainsControlChar(key) || ContainsLoneSurrogate(key) {
		return "(invalid)"
	}
	scrubbed := strings.TrimSpace(ScrubControlChars(key))
	if scrubbed == "" {
		return "(not configured)"
	}
	for _, pref := range credentialPrefixes {
		if startsWithASCIICIString(scrubbed, 0, pref) {
			return scrubbed[:len(pref)] + "****"
		}
	}
	return "****"
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder & mapped-view builder
// ---------------------------------------------------------------------------

func isValidPercentRunes(r []rune, i int) bool {
	return i+2 < len(r) && r[i] == '%' && isHexRune(r[i+1]) && isHexRune(r[i+2])
}

func isNHexRunes(r []rune, start, count int) bool {
	if start+count > len(r) {
		return false
	}
	for k := start; k < start+count; k++ {
		if !isHexRune(r[k]) {
			return false
		}
	}
	return true
}

func parseBracedUnicode(r []rune, braceIdx int) (closeIdx int, cp rune, ok bool) {
	n := len(r)
	if braceIdx >= n || r[braceIdx] != '{' {
		return 0, 0, false
	}
	p := braceIdx + 1
	sawZero := false
	for p < n && r[p] == '0' {
		sawZero = true
		p++
	}
	sigStart := p
	sigDigits := 0
	for p < n && sigDigits < 6 && isHexRune(r[p]) {
		p++
		sigDigits++
	}
	if (!sawZero && sigDigits == 0) || p >= n || r[p] != '}' {
		return 0, 0, false
	}
	var val uint32
	for k := sigStart; k < p; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, 0, false
	}
	return p, rune(val), true
}

func parse8HexUnicode(r []rune, start int) (cp rune, ok bool) {
	if !isNHexRunes(r, start, 8) {
		return 0, false
	}
	var val uint32
	for k := start; k < start+8; k++ {
		val = (val << 4) | uint32(hexRuneVal(r[k]))
	}
	if val > 0x10FFFF {
		return 0, false
	}
	return rune(val), true
}

func jsonControlEscape(r rune) (rune, bool) {
	switch r {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	default:
		return 0, false
	}
}

func isNonQuoteBackslashEscapeTarget(r []rune, idx int) bool {
	if idx >= len(r) {
		return false
	}
	nxt := r[idx]
	if nxt == '/' {
		return true
	}
	if _, ok := jsonControlEscape(nxt); ok {
		return true
	}
	if (nxt == 'x' || nxt == 'X') && isNHexRunes(r, idx+1, 2) {
		return true
	}
	if nxt == 'U' {
		if _, ok := parse8HexUnicode(r, idx+1); ok {
			return true
		}
	}
	if nxt == 'u' || nxt == 'U' {
		if isNHexRunes(r, idx+1, 4) {
			return true
		}
		if _, _, ok := parseBracedUnicode(r, idx+1); ok {
			return true
		}
	}
	return false
}

func hasDecodableEscape(r []rune) bool {
	n := len(r)
	for i := 0; i < n; i++ {
		c := r[i]
		if c == '%' && isValidPercentRunes(r, i) {
			return true
		}
		if c == '\\' && i+1 < n {
			nxt := r[i+1]
			if nxt == '\\' || nxt == '"' || nxt == '\'' || isNonQuoteBackslashEscapeTarget(r, i+1) {
				return true
			}
		}
	}
	return false
}

func buildInitialView(text string) mappedView {
	n := len(text)
	runes := make([]rune, 0, n)
	starts := make([]int32, 0, n)
	ends := make([]int32, 0, n)
	levels := make([]int8, 0, n)
	for i := 0; i < n; {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			b := text[i]
			if b >= 0x80 && b <= 0x9F {
				r = rune(b)
			}
		}
		runes = append(runes, r)
		starts = append(starts, int32(i))
		ends = append(ends, int32(i+size))
		levels = append(levels, 0)
		i += size
	}
	return mappedView{runes: runes, origStarts: starts, origEnds: ends, bsLevel: levels}
}

func decodeOneMappedPass(v mappedView, pass int) (mappedView, bool) {
	s := v.runes
	os := v.origStarts
	oe := v.origEnds
	lvl := v.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false

	for i := 0; i < n; {
		c := s[i]
		if c == '%' && isValidPercentRunes(s, i) {
			var buf []byte
			seqStart := os[i]
			j := i
			for j < n && isValidPercentRunes(s, j) {
				hi := hexRuneVal(s[j+1])
				lo := hexRuneVal(s[j+2])
				buf = append(buf, byte((hi<<4)|lo))
				j += 3
			}
			seqEnd := oe[j-1]
			changed = true
			if utf8.Valid(buf) {
				for pos := 0; pos < len(buf); {
					decR, sz := utf8.DecodeRune(buf[pos:])
					outRunes = append(outRunes, decR)
					outStarts = append(outStarts, seqStart)
					outEnds = append(outEnds, seqEnd)
					outLevels = append(outLevels, 0)
					pos += sz
				}
			} else {
				for _, b := range buf {
					outRunes = append(outRunes, rune(b))
					outStarts = append(outStarts, seqStart)
					outEnds = append(outEnds, seqEnd)
					outLevels = append(outLevels, 0)
				}
			}
			i = j
			continue
		}

		if c == '\\' {
			bsStart := i
			for i < n && s[i] == '\\' {
				i++
			}
			k := i - bsStart
			if k >= 2 && (i >= n || s[i] != '"' && s[i] != '\'' && !isNonQuoteBackslashEscapeTarget(s, i)) {
				pairs := k / 2
				changed = true
				for p := 0; p < pairs; p++ {
					outRunes = append(outRunes, '\\')
					outStarts = append(outStarts, os[bsStart+p*2])
					outEnds = append(outEnds, oe[bsStart+p*2+1])
					outLevels = append(outLevels, 0)
				}
				if k%2 == 1 {
					outRunes = append(outRunes, '\\')
					outStarts = append(outStarts, os[i-1])
					outEnds = append(outEnds, oe[i-1])
					outLevels = append(outLevels, 0)
				}
				continue
			}

			if k >= 2 {
				pairs := k / 2
				changed = true
				for p := 0; p < pairs; p++ {
					outRunes = append(outRunes, '\\')
					outStarts = append(outStarts, os[bsStart+p*2])
					outEnds = append(outEnds, oe[bsStart+p*2+1])
					outLevels = append(outLevels, 0)
				}
				if k%2 == 0 {
					continue
				}
				bsStart = i - 1
			}

			if i < n {
				nxt := s[i]
				if nxt == '"' || nxt == '\'' {
					changed = true
					outRunes = append(outRunes, nxt)
					outStarts = append(outStarts, os[bsStart])
					outEnds = append(outEnds, oe[i])
					outLevels = append(outLevels, int8(pass))
					i++
					continue
				}
				if nxt == '/' {
					changed = true
					outRunes = append(outRunes, '/')
					outStarts = append(outStarts, os[bsStart])
					outEnds = append(outEnds, oe[i])
					outLevels = append(outLevels, 0)
					i++
					continue
				}
				if ctrl, ok := jsonControlEscape(nxt); ok {
					changed = true
					outRunes = append(outRunes, ctrl)
					outStarts = append(outStarts, os[bsStart])
					outEnds = append(outEnds, oe[i])
					outLevels = append(outLevels, 0)
					i++
					continue
				}
				if (nxt == 'x' || nxt == 'X') && isNHexRunes(s, i+1, 2) {
					val := (hexRuneVal(s[i+1]) << 4) | hexRuneVal(s[i+2])
					changed = true
					outRunes = append(outRunes, rune(val))
					outStarts = append(outStarts, os[bsStart])
					outEnds = append(outEnds, oe[i+2])
					outLevels = append(outLevels, 0)
					i += 3
					continue
				}
				if nxt == 'U' {
					if cp, ok := parse8HexUnicode(s, i+1); ok {
						changed = true
						outRunes = append(outRunes, cp)
						outStarts = append(outStarts, os[bsStart])
						outEnds = append(outEnds, oe[i+8])
						outLevels = append(outLevels, 0)
						i += 9
						continue
					}
				}
				if nxt == 'u' || nxt == 'U' {
					if isNHexRunes(s, i+1, 4) {
						val := uint32((hexRuneVal(s[i+1]) << 12) | (hexRuneVal(s[i+2]) << 8) | (hexRuneVal(s[i+3]) << 4) | hexRuneVal(s[i+4]))
						if val >= 0xD800 && val <= 0xDBFF && i+10 < n && s[i+5] == '\\' && (s[i+6] == 'u' || s[i+6] == 'U') && isNHexRunes(s, i+7, 4) {
							lo := uint32((hexRuneVal(s[i+7]) << 12) | (hexRuneVal(s[i+8]) << 8) | (hexRuneVal(s[i+9]) << 4) | hexRuneVal(s[i+10]))
							if lo >= 0xDC00 && lo <= 0xDFFF {
								cp := rune(0x10000 + ((val - 0xD800) << 10) + (lo - 0xDC00))
								changed = true
								outRunes = append(outRunes, cp)
								outStarts = append(outStarts, os[bsStart])
								outEnds = append(outEnds, oe[i+10])
								outLevels = append(outLevels, 0)
								i += 11
								continue
							}
						}
						changed = true
						outRunes = append(outRunes, rune(val))
						outStarts = append(outStarts, os[bsStart])
						outEnds = append(outEnds, oe[i+4])
						outLevels = append(outLevels, 0)
						i += 5
						continue
					}
					if closeIdx, cp, ok := parseBracedUnicode(s, i+1); ok {
						changed = true
						outRunes = append(outRunes, cp)
						outStarts = append(outStarts, os[bsStart])
						outEnds = append(outEnds, oe[closeIdx])
						outLevels = append(outLevels, 0)
						i = closeIdx + 1
						continue
					}
				}
			}

			outRunes = append(outRunes, '\\')
			outStarts = append(outStarts, os[bsStart])
			outEnds = append(outEnds, oe[bsStart])
			outLevels = append(outLevels, lvl[bsStart])
			continue
		}

		outRunes = append(outRunes, c)
		outStarts = append(outStarts, os[i])
		outEnds = append(outEnds, oe[i])
		outLevels = append(outLevels, lvl[i])
		i++
	}

	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func inspectViewEscapes(v mappedView) (csMask csKind, hasESCOrCtrl bool) {
	s := v.runes
	n := len(s)
	for i := 0; i < n; i++ {
		r := s[i]
		if r == 0x1B {
			hasESCOrCtrl = true
			p := skipVT500AndSGRRunes(s, i+1)
			if p < n && s[p] < 0x80 {
				if k, _ := classify7BitCSKind(byte(s[p])); k != csKindNone {
					csMask |= k
				}
			}
		} else if r == 0x9B {
			hasESCOrCtrl = true
		} else if k, _ := classifyC1CSKind(r); k != csKindNone {
			hasESCOrCtrl = true
			csMask |= k
		} else if r == 0x7F || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') || (r >= 0x80 && r <= 0x9F) {
			hasESCOrCtrl = true
		}
	}
	return csMask, hasESCOrCtrl
}

func stripControlStringsView(v mappedView, targetKind csKind, stripAborted bool) (mappedView, bool) {
	s := v.runes
	os := v.origStarts
	oe := v.origEnds
	lvl := v.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}
	changed := false

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B && i+1 < n {
			p := skipVT500AndSGRRunes(s, i+1)
			if p < n && s[p] < 0x80 {
				if k, allowBEL := classify7BitCSKind(byte(s[p])); k != csKindNone && (targetKind == csKindNone || k == targetKind) {
					wm := &stWM
					if allowBEL {
						wm = &oscWM
					}
					termEnd, abortEnd := scanControlStringRunes(s, p+1, allowBEL, wm)
					if termEnd >= 0 {
						changed = true
						i = termEnd
						continue
					}
					if stripAborted && abortEnd >= 0 {
						changed = true
						i = abortEnd
						continue
					}
				}
			}
		} else if k, allowBEL := classifyC1CSKind(r); k != csKindNone && (targetKind == csKindNone || k == targetKind) {
			wm := &stWM
			if allowBEL {
				wm = &oscWM
			}
			termEnd, abortEnd := scanControlStringRunes(s, i+1, allowBEL, wm)
			if termEnd >= 0 {
				changed = true
				i = termEnd
				continue
			}
			if stripAborted && abortEnd >= 0 {
				changed = true
				i = abortEnd
				continue
			}
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, os[i])
		outEnds = append(outEnds, oe[i])
		outLevels = append(outLevels, lvl[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

// buildANSIStrippedView strips CSI, re-fused 2-byte ESC, nF ESC, control strings,
// and splice controls in O(N) while preserving exact original byte offsets.
func buildANSIStrippedView(v mappedView, stripAborted bool) (mappedView, bool) {
	s := v.runes
	os := v.origStarts
	oe := v.origEnds
	lvl := v.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	oscWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}
	stWM := ctrlStringWatermark{nextTerm: -1, termEnd: -1, abortEnd: -1}
	changed := false

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B {
			changed = true
			i = consume7BitESCRunes(s, i, &oscWM, &stWM, stripAborted)
			continue
		}
		if r == 0x9B {
			changed = true
			i = consumeCSITailRunes(s, i+1, i+1)
			continue
		}
		if k, allowBEL := classifyC1CSKind(r); k != csKindNone {
			changed = true
			wm := &stWM
			if allowBEL {
				wm = &oscWM
			}
			termEnd, abortEnd := scanControlStringRunes(s, i+1, allowBEL, wm)
			if termEnd >= 0 {
				i = termEnd
			} else if stripAborted && abortEnd >= 0 {
				i = abortEnd
			} else {
				i++
			}
			continue
		}
		if r == utf8.RuneError || r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			changed = true
			i++
			continue
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, os[i])
		outEnds = append(outEnds, oe[i])
		outLevels = append(outLevels, lvl[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

// buildCSIUnwrappedView strips CSI/ESC/DCS/SOS/PM/APC/OSC introducers and C0/C1 controls
// while keeping literal payload bytes separated so secrets hidden INSIDE control-string
// bodies (e.g. ESC P sk_live_INNER ESC \, ESC X sk_live_INNER CAN) are always caught!
func buildCSIUnwrappedView(v mappedView) (mappedView, bool) {
	s := v.runes
	os := v.origStarts
	oe := v.origEnds
	lvl := v.bsLevel
	n := len(s)

	outRunes := make([]rune, 0, n)
	outStarts := make([]int32, 0, n)
	outEnds := make([]int32, 0, n)
	outLevels := make([]int8, 0, n)
	changed := false

	emitSep := func(idx int) {
		if len(outRunes) > 0 && outRunes[len(outRunes)-1] != ' ' {
			outRunes = append(outRunes, ' ')
			outStarts = append(outStarts, os[idx])
			outEnds = append(outEnds, oe[idx])
			outLevels = append(outLevels, lvl[idx])
		}
	}

	for i := 0; i < n; {
		r := s[i]
		if r == 0x1B {
			changed = true
			p := i + 1
			for p < n && isVT500IgnoredControl(s[p]) {
				p++
			}
			if p < n {
				switch s[p] {
				case '[', ']', '\\', 'P', 'X', '^', '_':
					emitSep(i)
					i = p + 1
					continue
				}
			}
			emitSep(i)
			i++
			continue
		}
		if r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
			changed = true
			if r == 0x18 || r == 0x1A || r == 0x07 || r == 0x90 || r == 0x98 || r == 0x9B || r == 0x9C || r == 0x9D || r == 0x9E || r == 0x9F {
				emitSep(i)
			}
			i++
			continue
		}
		outRunes = append(outRunes, r)
		outStarts = append(outStarts, os[i])
		outEnds = append(outEnds, oe[i])
		outLevels = append(outLevels, lvl[i])
		i++
	}
	return mappedView{runes: outRunes, origStarts: outStarts, origEnds: outEnds, bsLevel: outLevels}, changed
}

func buildMappedViews(text string, includeControlViews bool) ([]mappedView, bool) {
	if len(text) > maxDerivedViewRunes {
		return nil, true
	}
	initial := buildInitialView(text)
	views := make([]mappedView, 0, MaxDecodePasses+8)
	views = append(views, initial)
	totalRunes := len(initial.runes)

	addView := func(v mappedView) bool {
		if len(v.runes) == 0 {
			return false
		}
		totalRunes += len(v.runes)
		if totalRunes > maxDerivedViewRunes {
			return true
		}
		views = append(views, v)
		return false
	}

	appendDecodes := func(start mappedView, startPass int) bool {
		cur := start
		for pass := startPass + 1; pass <= MaxDecodePasses; pass++ {
			if !hasDecodableEscape(cur.runes) {
				return false
			}
			nxt, changed := decodeOneMappedPass(cur, pass)
			if !changed || runesEqual(nxt.runes, cur.runes) {
				return false
			}
			if addView(nxt) {
				return true
			}
			cur = nxt
			if pass == MaxDecodePasses && hasDecodableEscape(cur.runes) {
				probe, probeChanged := decodeOneMappedPass(cur, pass+1)
				if probeChanged && !runesEqual(probe.runes, cur.runes) {
					return true
				}
			}
		}
		return false
	}

	if strings.IndexByte(text, '\\') >= 0 || strings.IndexByte(text, '%') >= 0 {
		if appendDecodes(initial, 0) {
			return views, true
		}
	}

	if !includeControlViews {
		return views, false
	}

	baseCount := len(views)
	for idx := 0; idx < baseCount; idx++ {
		base := views[idx]
		csMask, hasCtrl := inspectViewEscapes(base)
		if !hasCtrl {
			continue
		}

		// 1. Single-pass stack-based nested SGR + embedded 2-byte ESC collapse (depth 20,000+ in O(N)).
		collapsed, colChanged, colExceeded := collapseNestedSGRView(base)
		if colExceeded {
			return views, true
		}
		work := base
		if colChanged {
			if addView(collapsed) {
				return views, true
			}
			work = collapsed
			if hasDecodableEscape(work.runes) {
				if appendDecodes(work, idx) {
					return views, true
				}
			}
		}

		// 2. Full ANSI/VT500 stripped view (handles re-fused 2-byte ESC finals, CSI, VT500-aborted CS, unbounded ST).
		// When both SGR and control strings exist, also strip directly from base before SGR collapse so
		// an ESC[0m aborting a VT500 control string (e.g. ESC_...ESC[0m) is preserved as an abort boundary.
		if colChanged && csMask != csKindNone {
			if baseStripped, ch := buildANSIStrippedView(base, true); ch {
				if addView(baseStripped) {
					return views, true
				}
				if hasDecodableEscape(baseStripped.runes) {
					if appendDecodes(baseStripped, idx) {
						return views, true
					}
				}
			}
		}
		if stripped, ch := buildANSIStrippedView(work, true); ch {
			if addView(stripped) {
				return views, true
			}
			if hasDecodableEscape(stripped.runes) {
				if appendDecodes(stripped, idx) {
					return views, true
				}
			}
		}

		// 3. Control-only unwrapped view (finds secrets placed INSIDE OSC/DCS/CSI payloads).
		if unwrapped, ch := buildCSIUnwrappedView(work); ch {
			if addView(unwrapped) {
				return views, true
			}
		}

		// 4. Terminated + VT500-aborted control-string stripped views (all + per-kind when >= 2 kinds).
		if csMask != csKindNone {
			if csStripped, ch := stripControlStringsView(work, csKindNone, true); ch {
				if addView(csStripped) {
					return views, true
				}
				if ansiAfterCS, ch2 := buildANSIStrippedView(csStripped, true); ch2 {
					if addView(ansiAfterCS) {
						return views, true
					}
				}
			}
			if bits.OnesCount8(uint8(csMask)) >= 2 {
				for _, targetKind := range allCSKinds {
					if csMask&targetKind == 0 {
						continue
					}
					if perKind, ch := stripControlStringsView(work, targetKind, true); ch {
						if addView(perKind) {
							return views, true
						}
					}
				}
			}
		}
	}

	return views, false
}

// ---------------------------------------------------------------------------
// Single-pass O(N) Optional-CSI Shift-Or bitmask NFA + Forward Auth Tracker
// ---------------------------------------------------------------------------

type patKind uint8

const (
	patCred patKind = iota
	patAuth
	patV1
)

type shiftOrPattern struct {
	text      string
	kind      patKind
	scheme    string
	length    int
	acceptBit uint16
	charMask  [128]uint16
}

const numShiftOrPatterns = 17

var (
	shiftOrPatterns  [numShiftOrPatterns]shiftOrPattern
	shiftOrStartMask [128]uint32
)

func init() {
	defs := [numShiftOrPatterns]struct {
		text   string
		kind   patKind
		scheme string
	}{
		{"pk_live_", patCred, ""},
		{"pk_test_", patCred, ""},
		{"rk_live_", patCred, ""},
		{"rk_test_", patCred, ""},
		{"sk_live_", patCred, ""},
		{"sk_test_", patCred, ""},
		{"rs_live_", patCred, ""},
		{"rs_test_", patCred, ""},
		{"whsec_", patCred, ""},
		{"wgt_", patCred, ""},
		{"hmac-sha256", patAuth, "hmac"},
		{"bearer", patAuth, "bearer"},
		{"basic", patAuth, "basic"},
		{"token", patAuth, "token"},
		{"digest", patAuth, "digest"},
		{"oauth", patAuth, "oauth"},
		{"v1", patV1, ""},
	}
	for idx, d := range defs {
		p := shiftOrPattern{
			text:      d.text,
			kind:      d.kind,
			scheme:    d.scheme,
			length:    len(d.text),
			acceptBit: uint16(1) << (len(d.text) - 1),
		}
		for pos := 0; pos < len(d.text); pos++ {
			ch := d.text[pos]
			p.charMask[ch] |= uint16(1) << pos
		}
		shiftOrPatterns[idx] = p
		shiftOrStartMask[d.text[0]] |= uint32(1) << idx
	}
}

type tokKind uint8

const (
	tokNormal tokKind = iota
	tokSkip
	tokOptional
)

type nfaToken struct {
	kind          tokKind
	emitRune      rune
	spanStart     int
	spanEnd       int
	nextI         int
	prevQuoteHint rune
	hasSpaceInter bool
	allHexCSILen  int
}

func isStandardSGRCSIRunes(s []rune, pStart, intStart, finIdx int, fin rune) bool {
	if fin != 'm' || intStart != finIdx {
		return false
	}
	for k := pStart; k < intStart; k++ {
		if !isASCIIDigit(s[k]) && s[k] != ';' && s[k] != ':' && !isVT500IgnoredControl(s[k]) {
			return false
		}
	}
	return true
}

func isAllHexNonSGRCSI(s []rune, pStart, intStart, finIdx int, fin rune) (int, bool) {
	if intStart != finIdx || !isHexRune(fin) {
		return 0, false
	}
	for k := pStart; k < intStart; k++ {
		if !isHexRune(s[k]) {
			return 0, false
		}
	}
	return (finIdx - pStart) + 1, true
}

func nextNFAToken(view mappedView, i int) nfaToken {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	n := len(s)
	r := s[i]

	if r == 0x1B {
		if i+1 >= n {
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		p := i + 1
		for p < n && isVT500IgnoredControl(s[p]) {
			p++
		}
		if p >= n || startsWithRunes(s, p, redactedRunes) {
			return nfaToken{kind: tokSkip, nextI: p}
		}
		nxt := s[p]
		if nxt == '[' {
			pStart := p + 1
			j := pStart
			for j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVT500IgnoredControl(s[j])) {
				j++
			}
			intStart := j
			var interQuote rune
			hasSpace := false
			for j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVT500IgnoredControl(s[j])) {
				if s[j] == '"' || s[j] == '\'' {
					interQuote = s[j]
				}
				if s[j] == ' ' {
					hasSpace = true
				}
				j++
			}
			if j < n {
				if startsWithRunes(s, j, redactedRunes) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
				if s[j] >= 0x40 && s[j] <= 0x7E {
					fin := s[j]
					if isStandardSGRCSIRunes(s, pStart, intStart, j, fin) {
						return nfaToken{kind: tokSkip, nextI: j + 1}
					}
					hexLen, _ := isAllHexNonSGRCSI(s, pStart, intStart, j, fin)
					return nfaToken{
						kind:          tokOptional,
						emitRune:      fin,
						spanStart:     int(os[i]),
						spanEnd:       int(oe[j]),
						nextI:         j + 1,
						prevQuoteHint: interQuote,
						hasSpaceInter: hasSpace,
						allHexCSILen:  hexLen,
					}
				}
				if s[j] == 0x18 || s[j] == 0x1A {
					return nfaToken{kind: tokSkip, nextI: j + 1}
				}
				if s[j] == 0x1B || (s[j] >= 0x80 && s[j] <= 0x9F) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
			}
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		if nxt >= 0x20 && nxt <= 0x2F {
			j := p
			var interQuote rune
			hasSpace := false
			nonIgn := 0
			for j < n {
				c := s[j]
				if isVT500IgnoredControl(c) {
					j++
					continue
				}
				if c >= 0x20 && c <= 0x2F && nonIgn < maxNFIntermediates {
					if c == '"' || c == '\'' {
						interQuote = c
					}
					if c == ' ' {
						hasSpace = true
					}
					nonIgn++
					j++
					continue
				}
				break
			}
			if j < n {
				if startsWithRunes(s, j, redactedRunes) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
				if s[j] >= 0x30 && s[j] <= 0x7E {
					return nfaToken{
						kind:          tokOptional,
						emitRune:      s[j],
						spanStart:     int(os[i]),
						spanEnd:       int(oe[j]),
						nextI:         j + 1,
						prevQuoteHint: interQuote,
						hasSpaceInter: hasSpace,
					}
				}
				if s[j] == 0x18 || s[j] == 0x1A {
					return nfaToken{kind: tokSkip, nextI: j + 1}
				}
				if s[j] == 0x1B || (s[j] >= 0x80 && s[j] <= 0x9F) {
					return nfaToken{kind: tokSkip, nextI: j}
				}
			}
			return nfaToken{kind: tokSkip, nextI: i + 1}
		}
		if nxt == 0x18 || nxt == 0x1A {
			return nfaToken{kind: tokSkip, nextI: p + 1}
		}
		if nxt == 0x1B || (nxt >= 0x80 && nxt <= 0x9F) {
			return nfaToken{kind: tokSkip, nextI: p}
		}
		if nxt < 0x80 && is2ByteECMA48ESCByte(byte(nxt)) {
			return nfaToken{
				kind:      tokOptional,
				emitRune:  nxt,
				spanStart: int(os[i]),
				spanEnd:   int(oe[p]),
				nextI:     p + 1,
			}
		}
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	if r == 0x9B {
		pStart := i + 1
		j := pStart
		for j < n && ((s[j] >= 0x30 && s[j] <= 0x3F) || isVT500IgnoredControl(s[j])) {
			j++
		}
		intStart := j
		var interQuote rune
		hasSpace := false
		for j < n && ((s[j] >= 0x20 && s[j] <= 0x2F) || isVT500IgnoredControl(s[j])) {
			if s[j] == '"' || s[j] == '\'' {
				interQuote = s[j]
			}
			if s[j] == ' ' {
				hasSpace = true
			}
			j++
		}
		if j < n {
			if startsWithRunes(s, j, redactedRunes) {
				return nfaToken{kind: tokSkip, nextI: j}
			}
			if s[j] >= 0x40 && s[j] <= 0x7E {
				fin := s[j]
				if isStandardSGRCSIRunes(s, pStart, intStart, j, fin) {
					return nfaToken{kind: tokSkip, nextI: j + 1}
				}
				hexLen, _ := isAllHexNonSGRCSI(s, pStart, intStart, j, fin)
				return nfaToken{
					kind:          tokOptional,
					emitRune:      fin,
					spanStart:     int(os[i]),
					spanEnd:       int(oe[j]),
					nextI:         j + 1,
					prevQuoteHint: interQuote,
					hasSpaceInter: hasSpace,
					allHexCSILen:  hexLen,
				}
			}
			if s[j] == 0x18 || s[j] == 0x1A {
				return nfaToken{kind: tokSkip, nextI: j + 1}
			}
			if s[j] == 0x1B || (s[j] >= 0x80 && s[j] <= 0x9F) {
				return nfaToken{kind: tokSkip, nextI: j}
			}
		}
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	if r == 0x7F || (r >= 0x80 && r <= 0x9F) || (r <= 0x1F && r != '\n' && r != '\r' && r != '\t') {
		return nfaToken{kind: tokSkip, nextI: i + 1}
	}

	return nfaToken{
		kind:      tokNormal,
		emitRune:  r,
		spanStart: int(os[i]),
		spanEnd:   int(oe[i]),
		nextI:     i + 1,
	}
}

// ---------------------------------------------------------------------------
// Strictly O(N) forward Authorization:/Proxy-Authorization: multi-scheme tracker
// Supports 250+ spaces, HTTP obs-fold (\r\n[ \t] / \n[ \t]), JSON-quoted keys,
// and Zero-FP on WWW-Authenticate:.
// ---------------------------------------------------------------------------

type authHeaderForwardTracker struct {
	view                  mappedView
	pos                   int
	qt                    *quoteTracker
	braceDepth            int
	bracketDepth          int
	initBraces            int
	initBrackets          int
	innerBraces           int
	innerBrackets         int
	wordStart             int
	wordEligible          bool
	wordOpenQuote         rune
	wordOpenQuoteLvl      int8
	wordOpenQuoteOrigLen  int32
	pendingAuthName       bool
	pendingKeyQuote       rune
	pendingKeyQuoteLvl    int8
	pendingKeyQuoteOrig   int32
	pendingKeyClosedQuote bool
	active                bool
	expectingJSONValQuote bool
	inJSONValQuote        bool
	valQuote              rune
	valQuoteLvl           int8
	valQuoteOrigLen       int32
}

func newAuthHeaderForwardTracker(v mappedView) *authHeaderForwardTracker {
	return &authHeaderForwardTracker{
		view:      v,
		qt:        newQuoteTracker(v),
		wordStart: -1,
	}
}

func (t *authHeaderForwardTracker) isActiveAt(targetIdx int) bool {
	s := t.view.runes
	os := t.view.origStarts
	oe := t.view.origEnds
	lvl := t.view.bsLevel
	limit := targetIdx
	if limit > len(s) {
		limit = len(s)
	}
	for t.pos < limit {
		c := s[t.pos]
		// While active inside an Authorization:/Proxy-Authorization: value, stay active
		// across arbitrary custom scheme tokens, values, commas, and HTTP obs-fold until
		// an un-folded newline, closing enclosing quote, or matching pre-existing container!
		if t.active {
			if t.expectingJSONValQuote {
				if c == ' ' || c == '\t' {
					t.pos++
					continue
				}
				if c == '\r' || c == '\n' {
					nextPos := t.pos + 1
					if c == '\r' && nextPos < len(s) && s[nextPos] == '\n' {
						nextPos++
					}
					if nextPos < len(s) && (s[nextPos] == ' ' || s[nextPos] == '\t') {
						t.pos = nextPos + 1
						continue
					}
					t.active = false
					t.expectingJSONValQuote = false
					t.braceDepth = 0
					t.bracketDepth = 0
					t.pos++
					continue
				}
				if c == t.pendingKeyQuote && lvl[t.pos] == t.pendingKeyQuoteLvl {
					t.inJSONValQuote = true
					t.valQuote = c
					t.valQuoteLvl = lvl[t.pos]
					t.valQuoteOrigLen = oe[t.pos] - os[t.pos]
					t.expectingJSONValQuote = false
					t.pos++
					continue
				}
				t.expectingJSONValQuote = false
			}

			if t.inJSONValQuote {
				if c == '\r' || c == '\n' {
					t.active = false
					t.inJSONValQuote = false
					t.braceDepth = 0
					t.bracketDepth = 0
					t.pos++
					continue
				}
				if c == '\\' && t.valQuoteLvl == 0 && t.valQuoteOrigLen == 1 && t.pos+1 < len(s) {
					t.pos += 2
					continue
				}
				if c == t.valQuote && lvl[t.pos] == t.valQuoteLvl && (t.valQuoteLvl > 0 || (oe[t.pos]-os[t.pos]) == t.valQuoteOrigLen) {
					t.active = false
					t.inJSONValQuote = false
					t.pos++
					continue
				}
				t.pos++
				continue
			}

			// Plain (non-quoted) Authorization:/Proxy-Authorization: header value.
			if startsWithRunes(s, t.pos, redactedRunes) {
				t.pos += len(redactedRunes)
				continue
			}
			if c == '\r' || c == '\n' {
				nextPos := t.pos + 1
				if c == '\r' && nextPos < len(s) && s[nextPos] == '\n' {
					nextPos++
				}
				if nextPos < len(s) && (s[nextPos] == ' ' || s[nextPos] == '\t') {
					t.pos = nextPos + 1
					continue
				}
				t.active = false
				t.braceDepth = 0
				t.bracketDepth = 0
				t.pos++
				continue
			}
			// [R2-C1]: Only terminate on '}' or ']' if closing an unquoted container opened BEFORE the header!
			switch c {
			case '{':
				t.innerBraces++
			case '[':
				t.innerBrackets++
			case '}':
				if t.innerBraces > 0 {
					t.innerBraces--
				} else if t.initBraces > 0 {
					t.active = false
					if t.braceDepth > 0 {
						t.braceDepth--
					}
					t.pos++
					continue
				}
			case ']':
				if t.innerBrackets > 0 {
					t.innerBrackets--
				} else if t.initBrackets > 0 {
					t.active = false
					if t.bracketDepth > 0 {
						t.bracketDepth--
					}
					t.pos++
					continue
				}
			}
			t.pos++
			continue
		}

		// Inactive state: track unquoted container nesting and scan for Authorization / Proxy-Authorization.
		t.qt.advanceTo(t.pos)
		inAnyQuote := t.qt.hasEnclosingQuote()

		if isASCIIAlpha(c) || c == '-' || c == '_' {
			if t.wordStart == -1 {
				t.wordStart = t.pos
				t.wordEligible = t.pos == 0 || !isASCIIAlnum(s[t.pos-1])
				t.wordOpenQuote = 0
				if t.pos > 0 && (s[t.pos-1] == '"' || s[t.pos-1] == '\'') {
					t.wordOpenQuote = s[t.pos-1]
					t.wordOpenQuoteLvl = lvl[t.pos-1]
					t.wordOpenQuoteOrigLen = oe[t.pos-1] - os[t.pos-1]
				}
			}
			t.pendingAuthName = false
			t.pendingKeyClosedQuote = false
			t.pos++
			continue
		}

		if t.wordStart != -1 {
			wordLen := t.pos - t.wordStart
			if t.wordEligible &&
				((wordLen == 13 && startsWithASCIICIRunes(s, t.wordStart, "authorization")) ||
					(wordLen == 19 && (startsWithASCIICIRunes(s, t.wordStart, "proxy-authorization") ||
						startsWithASCIICIRunes(s, t.wordStart, "proxy_authorization")))) {
				t.pendingAuthName = true
				t.pendingKeyQuote = t.wordOpenQuote
				t.pendingKeyQuoteLvl = t.wordOpenQuoteLvl
				t.pendingKeyQuoteOrig = t.wordOpenQuoteOrigLen
				t.pendingKeyClosedQuote = false
			} else {
				t.pendingAuthName = false
				t.pendingKeyQuote = 0
				t.pendingKeyClosedQuote = false
			}
			t.wordStart = -1
			t.wordEligible = false
			t.wordOpenQuote = 0
		}

		if !inAnyQuote {
			switch c {
			case '{':
				t.braceDepth++
			case '}':
				if t.braceDepth > 0 {
					t.braceDepth--
				}
			case '[':
				t.bracketDepth++
			case ']':
				if t.bracketDepth > 0 {
					t.bracketDepth--
				}
			}
		}

		switch c {
		case ':', '=':
			if t.pendingAuthName {
				t.active = true
				t.pendingAuthName = false
				t.innerBraces = 0
				t.innerBrackets = 0
				if t.pendingKeyClosedQuote && t.pendingKeyQuote != 0 {
					t.expectingJSONValQuote = true
					t.inJSONValQuote = false
				} else if q, qLvl, qOrig, ok := t.qt.enclosingQuote(); ok {
					// [R2-H1]: Authorization: inside an already-open quoted string!
					t.expectingJSONValQuote = false
					t.inJSONValQuote = true
					t.valQuote = q
					t.valQuoteLvl = qLvl
					t.valQuoteOrigLen = qOrig
				} else {
					t.expectingJSONValQuote = false
					t.inJSONValQuote = false
					t.initBraces = t.braceDepth
					t.initBrackets = t.bracketDepth
				}
				t.pendingKeyClosedQuote = false
			} else {
				t.pendingAuthName = false
				t.pendingKeyQuote = 0
				t.pendingKeyClosedQuote = false
			}
		case '"', '\'':
			if t.pendingAuthName && t.pendingKeyQuote == c && lvl[t.pos] == t.pendingKeyQuoteLvl {
				t.pendingKeyClosedQuote = true
			}
		case ' ', '\t', '\\':
			// Preserve pendingAuthName across OWS and JSON escapes.
		case '\r', '\n':
			nextPos := t.pos + 1
			if c == '\r' && nextPos < len(s) && s[nextPos] == '\n' {
				nextPos++
			}
			if t.pendingAuthName && nextPos < len(s) && (s[nextPos] == ' ' || s[nextPos] == '\t') {
				t.pos = nextPos + 1
				continue
			}
			t.pendingAuthName = false
			t.pendingKeyQuote = 0
			t.pendingKeyClosedQuote = false
			t.braceDepth = 0
			t.bracketDepth = 0
		default:
			t.pendingAuthName = false
			t.pendingKeyQuote = 0
			t.pendingKeyClosedQuote = false
		}
		t.pos++
	}
	return t.active
}

// ---------------------------------------------------------------------------
// Quote tracking (O(N) monotonic) for JSON sibling Zero-FP and escaped quotes
// ---------------------------------------------------------------------------

type quoteTracker struct {
	view          mappedView
	pos           int
	rawDoubleOpen bool
	rawSingleOpen bool
	decDoubleOpen [MaxDecodePasses + 2]bool
	decSingleOpen [MaxDecodePasses + 2]bool
}

func newQuoteTracker(v mappedView) *quoteTracker {
	return &quoteTracker{view: v}
}

func (qt *quoteTracker) advanceTo(target int) {
	s := qt.view.runes
	os := qt.view.origStarts
	oe := qt.view.origEnds
	lvl := qt.view.bsLevel
	if target > len(s) {
		target = len(s)
	}
	for qt.pos < target {
		c := s[qt.pos]
		if c == '\n' || c == '\r' {
			qt.rawDoubleOpen = false
			qt.rawSingleOpen = false
			clear(qt.decDoubleOpen[:])
			clear(qt.decSingleOpen[:])
			qt.pos++
			continue
		}
		if c == '\\' && lvl[qt.pos] == 0 && qt.pos+1 < len(s) {
			qt.pos += 2
			continue
		}
		if c == '"' {
			dl := int(lvl[qt.pos])
			if dl == 0 && oe[qt.pos]-os[qt.pos] == 1 {
				qt.rawDoubleOpen = !qt.rawDoubleOpen
			} else if dl > 0 && dl < len(qt.decDoubleOpen) {
				qt.decDoubleOpen[dl] = !qt.decDoubleOpen[dl]
			}
		} else if c == '\'' {
			dl := int(lvl[qt.pos])
			if dl == 0 && oe[qt.pos]-os[qt.pos] == 1 {
				qt.rawSingleOpen = !qt.rawSingleOpen
			} else if dl > 0 && dl < len(qt.decSingleOpen) {
				qt.decSingleOpen[dl] = !qt.decSingleOpen[dl]
			}
		}
		qt.pos++
	}
}

func (qt *quoteTracker) isRawOpen(q rune) bool {
	if q == '"' {
		return qt.rawDoubleOpen
	}
	return qt.rawSingleOpen
}

func (qt *quoteTracker) isDecodedOpen(q rune, dl int) bool {
	if dl <= 0 || dl >= len(qt.decDoubleOpen) {
		return false
	}
	if q == '"' {
		return qt.decDoubleOpen[dl]
	}
	return qt.decSingleOpen[dl]
}

func (qt *quoteTracker) hasEnclosingQuote() bool {
	if qt.rawDoubleOpen || qt.rawSingleOpen {
		return true
	}
	for dl := 1; dl < len(qt.decDoubleOpen); dl++ {
		if qt.decDoubleOpen[dl] || qt.decSingleOpen[dl] {
			return true
		}
	}
	return false
}

// enclosingQuote returns the active enclosing quote (preferring raw level 0, then
// lowest active decoded level) so embedded headers inside JSON strings stop before
// the outer closing quote without corrupting JSON siblings.
func (qt *quoteTracker) enclosingQuote() (quote rune, bsLvl int8, origLen int32, ok bool) {
	if qt.rawDoubleOpen {
		return '"', 0, 1, true
	}
	if qt.rawSingleOpen {
		return '\'', 0, 1, true
	}
	for dl := 1; dl < len(qt.decDoubleOpen); dl++ {
		if qt.decDoubleOpen[dl] {
			return '"', int8(dl), 0, true
		}
		if qt.decSingleOpen[dl] {
			return '\'', int8(dl), 0, true
		}
	}
	return 0, 0, 0, false
}

// ---------------------------------------------------------------------------
// Shift-Or Scanner + Auth / Credential / v1 / URL-userinfo matching
// ---------------------------------------------------------------------------

type shiftOrScanner struct {
	rawView          mappedView
	view             mappedView
	viewQT           *quoteTracker
	authTracker      *authHeaderForwardTracker
	v1WsRunStart     int
	v1WsRunEnd       int
	lastSpanStart    int
	lastSpanEnd      int
	authScannedUntil int
}

func (sc *shiftOrScanner) emitSpan(out *[]byteSpan, start, end int) {
	if start < 0 || end <= start {
		return
	}
	if sc.lastSpanStart >= 0 && start >= sc.lastSpanStart && end <= sc.lastSpanEnd {
		return
	}
	*out = append(*out, byteSpan{start: start, end: end})
	if end > sc.lastSpanEnd {
		sc.lastSpanStart = start
		sc.lastSpanEnd = end
	}
}

func (sc *shiftOrScanner) isEnclosingRawQuote(idx int, q rune) bool {
	sc.viewQT.advanceTo(idx)
	return sc.viewQT.isRawOpen(q)
}

func (sc *shiftOrScanner) scanCredBody(startByte, afterPrefix int, out *[]byteSpan) {
	s := sc.view.runes
	oe := sc.view.origEnds
	n := len(s)
	p := afterPrefix
	endByte := -1
	bodyCount := 0
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if isCredentialBodyRune(tok.emitRune) {
			endByte = tok.spanEnd
			bodyCount++
			p = tok.nextI
			continue
		}
		break
	}
	if bodyCount > 0 && endByte > startByte {
		// Trim trailing sentence period if immediately followed by whitespace or EOF.
		for endByte > startByte && p > afterPrefix && s[p-1] == '.' && (p >= n || s[p] == ' ' || s[p] == '\t' || s[p] == '\n' || s[p] == '\r') {
			p--
			endByte = int(oe[p-1])
		}
		sc.emitSpan(out, startByte, endByte)
	}
}

func (sc *shiftOrScanner) skipV1WSAndControls(p int) int {
	n := len(sc.view.runes)
	if sc.v1WsRunStart <= p && p < sc.v1WsRunEnd {
		return sc.v1WsRunEnd
	}
	start := p
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			if tok.emitRune == '=' || tok.emitRune == ':' || tok.emitRune == '"' || tok.emitRune == '\'' || isHexRune(tok.emitRune) {
				break
			}
			p = tok.nextI
			continue
		}
		if isV1Whitespace(tok.emitRune) {
			p = tok.nextI
			continue
		}
		break
	}
	if p-start >= 4 && p > sc.v1WsRunEnd {
		sc.v1WsRunStart = start
		sc.v1WsRunEnd = p
	}
	return p
}

func (sc *shiftOrScanner) scanV1Value(afterV1 int, leadQuote rune, out *[]byteSpan) {
	s := sc.view.runes
	os := sc.view.origStarts
	n := len(s)
	p := afterV1
	matchedQuote := false
	if leadQuote != 0 {
		qScan := p
		for qScan < n {
			tok := nextNFAToken(sc.view, qScan)
			if tok.kind == tokSkip {
				qScan = tok.nextI
				continue
			}
			if (tok.kind == tokNormal || tok.kind == tokOptional) && tok.emitRune == leadQuote {
				matchedQuote = true
				p = tok.nextI
			}
			break
		}
	}

	p = sc.skipV1WSAndControls(p)
	if p >= n {
		return
	}
	sepTok := nextNFAToken(sc.view, p)
	if (sepTok.kind == tokNormal || sepTok.kind == tokOptional) && sepTok.emitRune == '=' {
		p = sepTok.nextI
	} else if (sepTok.kind == tokNormal || sepTok.kind == tokOptional) && sepTok.emitRune == ':' && matchedQuote {
		p = sepTok.nextI
	} else {
		return
	}

	p = sc.skipV1WSAndControls(p)
	if p >= n {
		return
	}
	qTok := nextNFAToken(sc.view, p)
	if (qTok.kind == tokNormal || qTok.kind == tokOptional) && (qTok.emitRune == '"' || qTok.emitRune == '\'') {
		p = sc.skipV1WSAndControls(qTok.nextI)
	}
	if p >= n {
		return
	}

	hexStartByte := -1
	lastHexEndByte := -1
	hexCount := 0
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional {
			if tok.allHexCSILen > 0 {
				if hexStartByte < 0 {
					hexStartByte = tok.spanStart
				}
				hexCount += tok.allHexCSILen
				lastHexEndByte = tok.spanEnd
			} else if isHexRune(tok.emitRune) {
				if hexStartByte < 0 {
					hexStartByte = tok.spanStart
				}
				hexCount++
				lastHexEndByte = tok.spanEnd
			}
			p = tok.nextI
			continue
		}
		if isHexRune(tok.emitRune) {
			if hexStartByte < 0 {
				hexStartByte = int(os[p])
			}
			hexCount++
			lastHexEndByte = tok.spanEnd
			p = tok.nextI
			continue
		}
		break
	}
	if hexStartByte < 0 || lastHexEndByte <= hexStartByte {
		return
	}
	rightOK := p >= n || !isASCIIAlnum(s[p])
	if hexCount >= 64 || (hexCount >= 16 && rightOK) {
		sc.emitSpan(out, hexStartByte, lastHexEndByte)
	}
}

func consumeAuthParamValue(view mappedView, startPos int, isEnclosingRawQuote func(rune) bool) int {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	lvl := view.bsLevel
	n := len(s)
	p := startPos
	for p < n && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p >= n {
		return startPos
	}
	ch := s[p]
	if ch == '"' || ch == '\'' {
		q := ch
		qLvl := lvl[p]
		qOrigLen := oe[p] - os[p]
		if qLvl == 0 && qOrigLen == 1 && isEnclosingRawQuote != nil && isEnclosingRawQuote(q) {
			return startPos
		}
		cur := p + 1
		for cur < n {
			c := s[cur]
			if c == '\n' || c == '\r' {
				break
			}
			if qLvl == 0 && qOrigLen == 1 && c == '\\' && cur+1 < n {
				cur += 2
				continue
			}
			if c == q {
				curLvl := lvl[cur]
				curOrigLen := oe[cur] - os[cur]
				if qLvl == 0 && qOrigLen == 1 {
					if curLvl == 0 && curOrigLen == 1 {
						return cur + 1
					}
					cur++
					continue
				}
				if qLvl > 0 {
					if curLvl == qLvl {
						return cur + 1
					}
					if curLvl < qLvl {
						return cur
					}
					cur++
					continue
				}
				if curLvl == 0 && curOrigLen == qOrigLen {
					return cur + 1
				}
			}
			cur++
		}
		return cur
	}
	if ch == '\\' {
		bsEnd := p
		for bsEnd < n && s[bsEnd] == '\\' {
			bsEnd++
		}
		k := bsEnd - p
		if k%2 == 1 && bsEnd < n && (s[bsEnd] == '"' || s[bsEnd] == '\'') {
			q := s[bsEnd]
			cur := bsEnd + 1
			for cur < n {
				c := s[cur]
				if c == '\n' || c == '\r' || c == q {
					return cur
				}
				if c == '\\' {
					cBsEnd := cur
					for cBsEnd < n && s[cBsEnd] == '\\' {
						cBsEnd++
					}
					ck := cBsEnd - cur
					if cBsEnd < n && s[cBsEnd] == q && ck%2 == 1 {
						if ck == k {
							return cBsEnd + 1
						}
						if ck < k {
							return cur
						}
						cur = cBsEnd + 1
						continue
					}
					cur = cBsEnd
					if ck%2 == 1 && cur < n {
						cur++
					}
					continue
				}
				cur++
			}
			return cur
		}
	}
	if isCredentialBodyRune(ch) {
		cur := p
		for cur < n && isCredentialBodyRune(s[cur]) {
			cur++
		}
		return cur
	}
	return startPos
}

func isJSONSiblingKeyAt(view mappedView, startPos int) bool {
	s := view.runes
	n := len(s)
	if startPos >= n {
		return false
	}
	ch := s[startPos]
	if ch != '"' && ch != '\'' && ch != '\\' {
		return false
	}
	valEnd := consumeAuthParamValue(view, startPos, nil)
	if valEnd <= startPos {
		return false
	}
	p := valEnd
	for p < n && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	return p < n && s[p] == ':'
}

func hasAuthParamAt(view mappedView, start int) bool {
	s := view.runes
	n := len(s)
	p := start
	for p < n && isRFC9110Tchar(s[p]) {
		p++
	}
	if p == start {
		return false
	}
	for p < n && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p >= n || s[p] != '=' {
		return false
	}
	for p < n && (s[p] == '=' || s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p >= n {
		return false
	}
	return consumeAuthParamValue(view, p, nil) > p
}

func isChallengeParamName(s []rune, start, end int) bool {
	if end <= start || end-start > maxChallengeParamLen {
		return false
	}
	_, ok := challengeParamNames[runesToASCIILower(s[start:end])]
	return ok
}

func scanChallengeParamEnd(view mappedView, tokStart, coreEnd int) int {
	s := view.runes
	n := len(s)
	limit := coreEnd
	if limit > tokStart+maxChallengeParamLen+1 {
		limit = tokStart + maxChallengeParamLen + 1
	}
	eqIdx := -1
	for k := tokStart; k < limit; k++ {
		if s[k] == '=' {
			eqIdx = k
			break
		}
	}
	if eqIdx == -1 {
		if !isChallengeParamName(s, tokStart, coreEnd) {
			return -1
		}
		p := coreEnd
		for p < n && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p >= n || s[p] != '=' {
			return -1
		}
		eqIdx = p
	} else {
		if eqIdx <= tokStart || !isChallengeParamName(s, tokStart, eqIdx) {
			return -1
		}
	}
	if eqIdx+1 < n && s[eqIdx+1] == '=' {
		return -1
	}
	if eqIdx+1 < coreEnd {
		if !isStrictUnquotedChallengeValue(s[eqIdx+1 : coreEnd]) {
			return -1
		}
		return coreEnd
	}
	valPos := eqIdx + 1
	for valPos < n && (s[valPos] == ' ' || s[valPos] == '\t') {
		valPos++
	}
	if valPos >= n || s[valPos] == '=' {
		return -1
	}
	ch := s[valPos]
	if ch == '"' || ch == '\'' {
		q := ch
		qLvl := view.bsLevel[valPos]
		valStart := valPos + 1
		if valStart < n && s[valStart] == q && view.bsLevel[valStart] == qLvl {
			after := valStart + 1
			if after == n || isChallengeAfterCloseOK(s[after]) {
				return after
			}
			return -1
		}
		if valStart >= n || isChallengeValueBadStart(s[valStart]) {
			return -1
		}
		scanLimit := valStart + maxChallengeValueLen
		if scanLimit > n {
			scanLimit = n
		}
		for p := valStart; p < scanLimit; p++ {
			c := s[p]
			if c <= 0x1F || c >= 0x7F || c == '{' || c == '}' || c == '[' || c == ']' {
				return -1
			}
			if c == '\\' && qLvl == 0 {
				p++
				continue
			}
			if c == q && view.bsLevel[p] == qLvl {
				after := p + 1
				if after == n || isChallengeAfterCloseOK(s[after]) {
					return after
				}
				return -1
			}
		}
		return -1
	}
	// Unquoted challenge value after BWS (e.g. `realm = Paymos`)
	uEnd := valPos
	for uEnd < n && isCredentialBodyRune(s[uEnd]) {
		uEnd++
	}
	if uEnd > valPos && isStrictUnquotedChallengeValue(s[valPos:uEnd]) && (uEnd == n || isChallengeAfterCloseOK(s[uEnd])) {
		return uEnd
	}
	return -1
}

func extendAuthHeaderParamsEnd(view mappedView, innerStart, coreEnd int, allowBareAfterComma bool, isEnclosingRawQuote func(rune) bool) int {
	s := view.runes
	n := len(s)
	pos := coreEnd
	hasParamValue := false

	if allowBareAfterComma && coreEnd == innerStart && innerStart < n &&
		(s[innerStart] == ',' || s[innerStart] == ';' || s[innerStart] == ' ' || s[innerStart] == '\t') {
		pos = innerStart
		hasParamValue = true
	}

	keyEnd := innerStart
	if !hasParamValue {
		for keyEnd < n && isRFC9110Tchar(s[keyEnd]) {
			keyEnd++
		}
	}
	if keyEnd > innerStart {
		p := keyEnd
		for p < n && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p < n && s[p] == '=' {
			for p < n && (s[p] == '=' || s[p] == ' ' || s[p] == '\t') {
				p++
			}
			valEnd := consumeAuthParamValue(view, p, isEnclosingRawQuote)
			if valEnd > p {
				pos = valEnd
				hasParamValue = true
			}
		}
	}

	if !hasParamValue && coreEnd < n {
		sepPeek := coreEnd
		for sepPeek < n && (s[sepPeek] == ' ' || s[sepPeek] == '\t') {
			sepPeek++
		}
		if sepPeek < n && ((allowBareAfterComma && (s[sepPeek] == ',' || s[sepPeek] == ';')) || hasAuthParamAt(view, sepPeek)) {
			pos = coreEnd
			hasParamValue = true
		}
	}
	if !hasParamValue {
		return coreEnd
	}

	for pos < n {
		saved := pos
		sawWs := false
		sawSep := false
		for pos < n {
			c := s[pos]
			if c == ' ' || c == '\t' {
				sawWs = true
				pos++
			} else if c == ',' || c == ';' {
				sawSep = true
				pos++
			} else {
				break
			}
		}
		if (!sawSep && !sawWs) || pos >= n {
			pos = saved
			break
		}
		ch := s[pos]
		if ch == '\n' || ch == '\r' || ch == '}' || ch == ']' || ch == ')' {
			pos = saved
			break
		}

		scanPos := pos
		nextKeyStart := scanPos
		for scanPos < n && isRFC9110Tchar(s[scanPos]) {
			scanPos++
		}
		if scanPos > nextKeyStart {
			for scanPos < n && (s[scanPos] == ' ' || s[scanPos] == '\t') {
				scanPos++
			}
			if scanPos < n && s[scanPos] == '=' {
				for scanPos < n && (s[scanPos] == '=' || s[scanPos] == ' ' || s[scanPos] == '\t') {
					scanPos++
				}
				nextEnd := consumeAuthParamValue(view, scanPos, isEnclosingRawQuote)
				if nextEnd > scanPos {
					pos = nextEnd
					continue
				}
			}
		}

		// Zero-FP: never swallow a JSON sibling key (e.g. `"currency": "USD"`).
		if isJSONSiblingKeyAt(view, pos) {
			pos = saved
			break
		}

		if sawSep && allowBareAfterComma {
			bareEnd := consumeAuthParamValue(view, pos, isEnclosingRawQuote)
			if bareEnd > pos {
				pos = bareEnd
				continue
			}
		}
		pos = saved
		break
	}
	return pos
}

func looksLikeCredentialToken(tok []rune) bool {
	if len(tok) < 4 {
		return false
	}
	lower := runesToASCIILower(tok)
	if lower == "[redacted]" {
		return false
	}
	if _, isStop := authProseStopwords[lower]; isStop {
		return false
	}
	hasUpper, hasLower, hasDigit, hasSym := false, false, false, false
	for _, r := range tok {
		switch {
		case isASCIIUpper(r):
			hasUpper = true
		case isASCIILower(r):
			hasLower = true
		case isASCIIDigit(r):
			hasDigit = true
		case r == '_' || r == '-' || r == '.' || r == ':' || r == '/' || r == '+' || r == '=':
			hasSym = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	if len(tok) >= 16 && classes >= 2 {
		return true
	}
	if hasDigit && (hasUpper || hasLower || hasSym) {
		return true
	}
	if hasSym && (hasUpper || hasLower) && len(tok) >= 6 {
		return true
	}
	if hasUpper && hasLower && len(tok) >= 8 {
		return true
	}
	return false
}

func quotedContainsSecretToken(tok []rune) bool {
	if len(tok) == 0 {
		return false
	}
	// Check whole token and whitespace-delimited sub-tokens (catches `Basic "ok SECRET2"`).
	start := 0
	for i := 0; i <= len(tok); i++ {
		if i == len(tok) || tok[i] == ' ' || tok[i] == '\t' {
			if i > start && looksLikeCredentialToken(tok[start:i]) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

func looksLikeBasicToken(tok []rune) bool {
	if len(tok) < 4 {
		return false
	}
	for _, r := range tok {
		if !isBasicTokenRune(r) {
			return false
		}
	}
	return looksLikeCredentialToken(tok)
}

func (sc *shiftOrScanner) advanceAuthHighWater(endPos int) {
	if endPos > sc.authScannedUntil {
		sc.authScannedUntil = endPos
	}
}

func (sc *shiftOrScanner) scanAuthValue(scheme string, schemeStartIdx, afterScheme int, out *[]byteSpan) {
	s := sc.view.runes
	os := sc.view.origStarts
	oe := sc.view.origEnds
	lvl := sc.view.bsLevel
	n := len(s)

	if afterScheme < sc.authScannedUntil {
		return
	}

	p := afterScheme
	// Optional matching closing quote/paren right after scheme (e.g. `"Basic": "..."`)
	if schemeStartIdx > 0 && p < n {
		prev := s[schemeStartIdx-1]
		if (prev == '"' || prev == '\'') && s[p] == prev {
			p++
		} else if prev == '(' && s[p] == ')' {
			p++
		}
	}

	sepCount := 0
	for p < n {
		tok := nextNFAToken(sc.view, p)
		if tok.kind == tokSkip {
			p = tok.nextI
			continue
		}
		if tok.kind == tokNormal && (isAuthSeparator(tok.emitRune) || tok.emitRune == ':' || tok.emitRune == '=') {
			sepCount++
			p = tok.nextI
			continue
		}
		if tok.kind == tokOptional && (isAuthSeparator(tok.emitRune) || tok.emitRune == ':' || tok.emitRune == '=') {
			sepCount++
			p = tok.nextI
			continue
		}
		break
	}
	if sepCount == 0 || p >= n {
		return
	}

	precededByAuthHeader := sc.authTracker.isActiveAt(schemeStartIdx)
	isEnclosing := func(q rune) bool { return sc.isEnclosingRawQuote(schemeStartIdx, q) }

	// Handle leading `,`/`;` empty slots (e.g. `Authorization: Basic , , secret` or `Basic , , SECRET99`)
	if s[p] == ',' || s[p] == ';' {
		extEnd := extendAuthHeaderParamsEnd(sc.view, p, p, true, isEnclosing)
		sc.advanceAuthHighWater(extEnd)
		if extEnd > p {
			startIdx := p
			if !precededByAuthHeader {
				for startIdx < extEnd && (s[startIdx] == ',' || s[startIdx] == ';' || s[startIdx] == ' ' || s[startIdx] == '\t') {
					startIdx++
				}
			}
			if startIdx < extEnd && !isJSONSiblingKeyAt(sc.view, startIdx) {
				sc.emitSpan(out, int(os[startIdx]), int(oe[extEnd-1]))
			}
		}
		return
	}

	// Check quoted first token (raw `"`/`'` OR JSON-escaped `\"`/`\'` decoded on pass >= 1, OR raw `\"` on pass 0).
	quoted := false
	quoteOpenIdx := p
	var quoteChar rune
	var quoteLvl int8
	var quoteOrigLen int32
	isRawEscapedQuote := false

	if s[p] == '"' || s[p] == '\'' {
		q := s[p]
		dl := lvl[p]
		ol := oe[p] - os[p]
		sc.viewQT.advanceTo(schemeStartIdx)
		if !(dl == 0 && ol == 1 && sc.viewQT.isRawOpen(q)) && (dl == 0 || !sc.viewQT.isDecodedOpen(q, int(dl))) {
			quoted = true
			quoteChar = q
			quoteLvl = dl
			quoteOrigLen = ol
			p++
		}
	} else if s[p] == '\\' && p+1 < n && (s[p+1] == '"' || s[p+1] == '\'') {
		quoted = true
		isRawEscapedQuote = true
		quoteChar = s[p+1]
		p += 2
	}

	if quoted {
		innerStart := p
		tokEnd := innerStart
		for tokEnd < n {
			c := s[tokEnd]
			if c == '\n' || c == '\r' || c <= 0x1F || c == 0x7F {
				break
			}
			if isRawEscapedQuote {
				if c == '\\' && tokEnd+1 < n && s[tokEnd+1] == quoteChar {
					break
				}
				if c == quoteChar {
					break
				}
				tokEnd++
				continue
			}
			if c == quoteChar {
				curLvl := lvl[tokEnd]
				curOrigLen := oe[tokEnd] - os[tokEnd]
				isUnescRaw := curLvl == 0 && curOrigLen == 1
				if isUnescRaw || (quoteLvl > 0 && curLvl == quoteLvl) || (quoteLvl == 0 && quoteOrigLen > 1 && curLvl == 0 && curOrigLen == quoteOrigLen) {
					break
				}
				tokEnd++
				continue
			}
			if c == '\\' && tokEnd+1 < n && (s[tokEnd+1] == '"' || s[tokEnd+1] == '\'' || s[tokEnd+1] == '\\' || s[tokEnd+1] == '/') {
				tokEnd += 2
				continue
			}
			tokEnd++
		}

		// [H8]: ONLY advance afterClose past tokEnd when s[tokEnd] matches quoteChar at the
		// SAME escape level as the opening quote! An unclosed inner JSON quote stops cleanly
		// BEFORE the outer closing JSON '"' so surrounding JSON stays valid!
		afterClose := tokEnd
		matchedClosingQuote := false
		if isRawEscapedQuote {
			if tokEnd+1 < n && s[tokEnd] == '\\' && s[tokEnd+1] == quoteChar {
				afterClose = tokEnd + 2
				matchedClosingQuote = true
			}
		} else if tokEnd < n && s[tokEnd] == quoteChar {
			curLvl := lvl[tokEnd]
			curOrigLen := oe[tokEnd] - os[tokEnd]
			sameLevel := curLvl == quoteLvl && (quoteLvl > 0 || curOrigLen == quoteOrigLen)
			if sameLevel {
				afterClose = tokEnd + 1
				matchedClosingQuote = true
			}
		}

		// Only extend across trailing params when the inner quote was properly closed
		// (never jump past an outer closing JSON quote into sibling keys!).
		extEnd := afterClose
		if matchedClosingQuote && afterClose < n && (s[afterClose] == ',' || s[afterClose] == ';' || s[afterClose] == ' ' || s[afterClose] == '\t') {
			extEnd = extendAuthHeaderParamsEnd(sc.view, afterClose, afterClose, true, isEnclosing)
		}

		if precededByAuthHeader {
			// Skip already-redacted `"[REDACTED]"` when no unredacted trailing params follow.
			if runesEqual(s[innerStart:tokEnd], redactedRunes) && extEnd == afterClose {
				sc.advanceAuthHighWater(extEnd)
				return
			}
			// Under Authorization: / Proxy-Authorization:, ALWAYS redact quoted first token + all params!
			if extEnd > quoteOpenIdx {
				sc.emitSpan(out, int(os[quoteOpenIdx]), int(oe[extEnd-1]))
				sc.advanceAuthHighWater(extEnd)
			}
			return
		}

		// Without Authorization: header:
		// 1. Redact quoted first token if it contains a credential/secret (e.g. `Basic "ok SECRET2"`, `HMAC-SHA256 "ok"`).
		firstIsSecret := (scheme == "hmac" && tokEnd > innerStart) || quotedContainsSecretToken(s[innerStart:tokEnd])
		if firstIsSecret && extEnd > innerStart {
			endIdx := tokEnd - 1
			if extEnd > afterClose {
				endIdx = extEnd - 1
			}
			if endIdx >= innerStart {
				sc.emitSpan(out, int(os[innerStart]), int(oe[endIdx]))
				sc.advanceAuthHighWater(endIdx + 1)
			}
			return
		}

		// 2. If quoted first token is benign/short/empty (`Basic "ok", id="SECRET99"`, `Basic "", id="SECRET99"`),
		//    redact any trailing non-challenge RFC 9110 params while keeping JSON siblings Zero-FP!
		if extEnd > afterClose {
			paramStart := afterClose
			for paramStart < extEnd && (s[paramStart] == ',' || s[paramStart] == ';' || s[paramStart] == ' ' || s[paramStart] == '\t') {
				paramStart++
			}
			if paramStart < extEnd && !isJSONSiblingKeyAt(sc.view, paramStart) {
				sc.emitSpan(out, int(os[paramStart]), int(oe[extEnd-1]))
				sc.advanceAuthHighWater(extEnd)
			}
		}
		return
	}

	// Unquoted first token.
	innerStart := p
	tokEnd := innerStart
	for tokEnd < n {
		if startsWithRunes(s, tokEnd, redactedRunes) {
			tokEnd += len(redactedRunes)
			continue
		}
		if isCredentialBodyRune(s[tokEnd]) {
			tokEnd++
			continue
		}
		break
	}
	coreEnd := tokEnd
	for coreEnd > innerStart && s[coreEnd-1] == '.' {
		coreEnd--
	}

	// Under WWW-Authenticate / unprefixed challenge params (`Basic realm="Paymos", charset="UTF-8"`):
	// keep safe challenge params Zero-FP while redacting any non-challenge param (`id="SECRET99"`).
	if !precededByAuthHeader && (scheme == "basic" || scheme == "bearer" || scheme == "token" || scheme == "digest") && coreEnd > innerStart {
		if chalEnd := scanChallengeParamEnd(sc.view, innerStart, coreEnd); chalEnd > innerStart {
			scanPos := chalEnd
			for scanPos < n {
				sepPos := scanPos
				sawSep, sawWs := false, false
				for sepPos < n {
					c := s[sepPos]
					if c == ' ' || c == '\t' {
						sawWs = true
						sepPos++
					} else if c == ',' || c == ';' {
						sawSep = true
						sepPos++
					} else {
						break
					}
				}
				if (!sawSep && !sawWs) || sepPos >= n {
					break
				}
				nc := s[sepPos]
				if nc == '\n' || nc == '\r' || nc == '}' || nc == ']' || nc == ')' || isJSONSiblingKeyAt(sc.view, sepPos) {
					break
				}
				nextCore := sepPos
				for nextCore < n && isCredentialBodyRune(s[nextCore]) {
					nextCore++
				}
				if nextCore > sepPos {
					if nextChal := scanChallengeParamEnd(sc.view, sepPos, nextCore); nextChal > sepPos {
						scanPos = nextChal
						continue
					}
				}
				if hasAuthParamAt(sc.view, sepPos) {
					extEnd := extendAuthHeaderParamsEnd(sc.view, sepPos, nextCore, true, isEnclosing)
					if extEnd > sepPos {
						sc.emitSpan(out, int(os[sepPos]), int(oe[extEnd-1]))
						sc.advanceAuthHighWater(extEnd)
					}
					return
				}
				if sawSep {
					bareEnd := consumeAuthParamValue(sc.view, sepPos, isEnclosing)
					if bareEnd > sepPos {
						extEnd := extendAuthHeaderParamsEnd(sc.view, sepPos, bareEnd, true, isEnclosing)
						sc.emitSpan(out, int(os[sepPos]), int(oe[extEnd-1]))
						sc.advanceAuthHighWater(extEnd)
					}
					return
				}
				break
			}
			sc.advanceAuthHighWater(scanPos)
			return
		}
	}

	// Leading tchar auth-param (e.g. `Basic $b="SECRET99"` or `Basic id="SECRET99"`).
	if hasAuthParamAt(sc.view, innerStart) {
		extEnd := extendAuthHeaderParamsEnd(sc.view, innerStart, coreEnd, true, isEnclosing)
		sc.advanceAuthHighWater(extEnd)
		if extEnd > innerStart {
			sc.emitSpan(out, int(os[innerStart]), int(oe[extEnd-1]))
		}
		return
	}

	if coreEnd <= innerStart {
		return
	}

	// Check for trailing auth params after unquoted first token (e.g. `Basic ok id="SECRET99"`, `HMAC-SHA256 ok, id="SECRET99"`).
	extEnd := extendAuthHeaderParamsEnd(sc.view, innerStart, coreEnd, precededByAuthHeader || scheme == "hmac", isEnclosing)
	if !precededByAuthHeader && extEnd == coreEnd && coreEnd < n {
		// Also check space/comma/semicolon followed by non-challenge auth-param (e.g. `Basic ok id="SECRET99"`, `Basic ok, id="SECRET99"`).
		sepPos := coreEnd
		for sepPos < n && (s[sepPos] == ' ' || s[sepPos] == '\t' || s[sepPos] == ',' || s[sepPos] == ';') {
			sepPos++
		}
		if sepPos > coreEnd && sepPos < n && !isJSONSiblingKeyAt(sc.view, sepPos) && hasAuthParamAt(sc.view, sepPos) {
			nextCore := sepPos
			for nextCore < n && isCredentialBodyRune(s[nextCore]) {
				nextCore++
			}
			paramExt := extendAuthHeaderParamsEnd(sc.view, sepPos, nextCore, true, isEnclosing)
			if paramExt > sepPos {
				if scheme == "hmac" || looksLikeCredentialToken(s[innerStart:coreEnd]) {
					sc.emitSpan(out, int(os[innerStart]), int(oe[paramExt-1]))
				} else {
					sc.emitSpan(out, int(os[sepPos]), int(oe[paramExt-1]))
				}
				sc.advanceAuthHighWater(paramExt)
				return
			}
		}
	}

	if precededByAuthHeader {
		if runesEqual(s[innerStart:coreEnd], redactedRunes) {
			if extEnd > coreEnd {
				paramStart := coreEnd
				for paramStart < extEnd && (s[paramStart] == ' ' || s[paramStart] == '\t' || s[paramStart] == ',' || s[paramStart] == ';') {
					paramStart++
				}
				if paramStart < extEnd && !runesEqual(s[paramStart:extEnd], redactedRunes) {
					sc.emitSpan(out, int(os[paramStart]), int(oe[extEnd-1]))
				}
			}
			sc.advanceAuthHighWater(extEnd)
			return
		}
		sc.emitSpan(out, int(os[innerStart]), int(oe[extEnd-1]))
		sc.advanceAuthHighWater(extEnd)
		return
	}

	tok := s[innerStart:coreEnd]
	switch scheme {
	case "hmac":
		lower := runesToASCIILower(tok)
		if _, isStop := authProseStopwords[lower]; !isStop || extEnd > coreEnd {
			sc.emitSpan(out, int(os[innerStart]), int(oe[extEnd-1]))
			sc.advanceAuthHighWater(extEnd)
		}
	case "basic":
		if looksLikeBasicToken(tok) || extEnd > coreEnd {
			startIdx := innerStart
			if !looksLikeBasicToken(tok) && extEnd > coreEnd {
				startIdx = coreEnd
				for startIdx < extEnd && (s[startIdx] == ' ' || s[startIdx] == '\t' || s[startIdx] == ',' || s[startIdx] == ';') {
					startIdx++
				}
			}
			if startIdx < extEnd {
				sc.emitSpan(out, int(os[startIdx]), int(oe[extEnd-1]))
				sc.advanceAuthHighWater(extEnd)
			}
		}
	default:
		if looksLikeCredentialToken(tok) || extEnd > coreEnd {
			startIdx := innerStart
			if !looksLikeCredentialToken(tok) && extEnd > coreEnd {
				startIdx = coreEnd
				for startIdx < extEnd && (s[startIdx] == ' ' || s[startIdx] == '\t' || s[startIdx] == ',' || s[startIdx] == ';') {
					startIdx++
				}
			}
			if startIdx < extEnd {
				sc.emitSpan(out, int(os[startIdx]), int(oe[extEnd-1]))
				sc.advanceAuthHighWater(extEnd)
			}
		}
	}
}

var authHeaderProseOnlyWords = map[string]struct{}{
	"header": {}, "headers": {}, "is": {}, "was": {}, "are": {}, "must": {},
	"required": {}, "missing": {}, "failed": {}, "error": {}, "invalid": {},
	"expected": {}, "present": {}, "absent": {}, "empty": {},
}

func isKnownAuthSchemeLower(schemeLower string) bool {
	switch schemeLower {
	case "basic", "bearer", "token", "digest", "hmac-sha256":
		return true
	default:
		return false
	}
}

func isAuthHeaderBoundaryBefore(s []rune, idx int) bool {
	p := idx - 1
	for p >= 0 && (s[p] == ' ' || s[p] == '\t') {
		p--
	}
	if p < 0 {
		return true
	}
	switch s[p] {
	case '\n', '\r', ';', ',', '{', '[', '(', '"', '\'':
		return true
	default:
		return false
	}
}

// scanAuthorizationHeaders performs a strictly O(N) forward scan for
// Authorization: / Proxy-Authorization: header values (including custom schemes,
// multi-scheme comma lists, 250+ spaces, HTTP obs-fold, literal '}'/']' inside
// raw headers, and headers embedded inside JSON string values) while keeping
// WWW-Authenticate:, mid-sentence prose, and JSON siblings 100% Zero-FP.
func scanAuthorizationHeaders(view mappedView, out *[]byteSpan) {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	lvl := view.bsLevel
	n := len(s)

	qt := newQuoteTracker(view)
	braceDepth := 0
	bracketDepth := 0
	depthPos := 0

	advanceContainerState := func(target int) {
		if target > n {
			target = n
		}
		for depthPos < target {
			qt.advanceTo(depthPos)
			ch := s[depthPos]
			if !qt.hasEnclosingQuote() {
				switch ch {
				case '\r', '\n':
					braceDepth = 0
					bracketDepth = 0
				case '{':
					braceDepth++
				case '}':
					if braceDepth > 0 {
						braceDepth--
					}
				case '[':
					bracketDepth++
				case ']':
					if bracketDepth > 0 {
						bracketDepth--
					}
				}
			}
			depthPos++
		}
		qt.advanceTo(target)
	}

	skipOWS := func(idx int) int {
		for idx < n {
			c := s[idx]
			if c == ' ' || c == '\t' {
				idx++
				continue
			}
			if c == '\r' || c == '\n' {
				nxt := idx + 1
				if c == '\r' && nxt < n && s[nxt] == '\n' {
					nxt++
				}
				if nxt < n && (s[nxt] == ' ' || s[nxt] == '\t') {
					idx = nxt + 1
					continue
				}
			}
			break
		}
		return idx
	}

	for i := 0; i < n; i++ {
		c := s[i]
		if c != 'a' && c != 'A' && c != 'p' && c != 'P' {
			continue
		}
		if i > 0 && (isASCIIAlnum(s[i-1]) || s[i-1] == '-' || s[i-1] == '_') {
			continue
		}
		wordLen := 0
		isProxyAuth := false
		if startsWithASCIICIRunes(s, i, "authorization") {
			wordLen = 13
		} else if startsWithASCIICIRunes(s, i, "proxy-authorization") || startsWithASCIICIRunes(s, i, "proxy_authorization") {
			wordLen = 19
			isProxyAuth = true
		} else {
			continue
		}
		endWord := i + wordLen
		if endWord < n && (isASCIIAlnum(s[endWord]) || s[endWord] == '-' || s[endWord] == '_') {
			continue
		}

		advanceContainerState(i)
		enclQuote, enclLvl, enclOrigLen, inEnclosingQuote := qt.enclosingQuote()

		var keyQuote rune
		var keyQuoteLvl int8
		var keyQuoteOrigLen int32
		if i > 0 && (s[i-1] == '"' || s[i-1] == '\'') {
			keyQuote = s[i-1]
			keyQuoteLvl = lvl[i-1]
			keyQuoteOrigLen = oe[i-1] - os[i-1]
		}

		p := endWord
		isJSONKey := false
		if keyQuote != 0 && p < n && s[p] == keyQuote && lvl[p] == keyQuoteLvl {
			p++
			isJSONKey = true
		}
		p = skipOWS(p)
		if p >= n || (s[p] != ':' && s[p] != '=') {
			continue
		}
		p++
		p = skipOWS(p)
		if p >= n {
			break
		}

		inJSONVal := false
		var valQuote rune
		var valQuoteLvl int8
		var valQuoteOrigLen int32
		if isJSONKey && s[p] == keyQuote && lvl[p] == keyQuoteLvl && (keyQuoteLvl > 0 || (oe[p]-os[p]) == keyQuoteOrigLen) {
			inJSONVal = true
			valQuote = s[p]
			valQuoteLvl = lvl[p]
			valQuoteOrigLen = oe[p] - os[p]
			p++
		} else if !isJSONKey && inEnclosingQuote {
			// [R2-H1]: Authorization: inside an enclosing JSON/quoted string value!
			inJSONVal = true
			valQuote = enclQuote
			valQuoteLvl = enclLvl
			valQuoteOrigLen = enclOrigLen
		}

		atHeaderBoundary := isProxyAuth || isJSONKey || isAuthHeaderBoundaryBefore(s, i)

		// [R3-C1 / R3-H1]: Inspect ONLY the first token BEFORE scanning valEnd to EOL/EOF
		// so mid-sentence prose (e.g. "The authorization: check ...") stays strictly O(N)
		// and prose headers (e.g. "Authorization: header failed; Authorization: ...") never
		// swallow a subsequent real Authorization header on the same line.
		firstStart := p
		if inJSONVal {
			for firstStart < n && (s[firstStart] == ' ' || s[firstStart] == '\t') {
				firstStart++
			}
		} else {
			firstStart = skipOWS(p)
		}
		firstEnd := firstStart
		for firstEnd < n && isRFC9110Tchar(s[firstEnd]) {
			if inJSONVal && s[firstEnd] == valQuote && lvl[firstEnd] == valQuoteLvl && (valQuoteLvl > 0 || (oe[firstEnd]-os[firstEnd]) == valQuoteOrigLen) {
				break
			}
			firstEnd++
		}
		if firstEnd > firstStart {
			schemeLower := runesToASCIILower(s[firstStart:firstEnd])
			if _, isProse := authHeaderProseOnlyWords[schemeLower]; isProse || (!atHeaderBoundary && !isKnownAuthSchemeLower(schemeLower)) {
				i = firstEnd - 1
				continue
			}
		} else if !atHeaderBoundary {
			if firstStart > i {
				i = firstStart - 1
			}
			continue
		}

		valStart := firstStart
		valEnd := firstEnd
		if inJSONVal {
			for valEnd < n {
				ch := s[valEnd]
				if ch == '\r' || ch == '\n' {
					break
				}
				if ch == '\\' && valQuoteLvl == 0 && valQuoteOrigLen == 1 && valEnd+1 < n {
					valEnd += 2
					continue
				}
				if ch == valQuote && lvl[valEnd] == valQuoteLvl && (valQuoteLvl > 0 || (oe[valEnd]-os[valEnd]) == valQuoteOrigLen) {
					break
				}
				valEnd++
			}
		} else {
			initBraces := braceDepth
			initBrackets := bracketDepth
			innerBraces := 0
			innerBrackets := 0
			for valEnd < n {
				if startsWithRunes(s, valEnd, redactedRunes) {
					valEnd += len(redactedRunes)
					continue
				}
				ch := s[valEnd]
				if ch == '\r' || ch == '\n' {
					nxt := valEnd + 1
					if ch == '\r' && nxt < n && s[nxt] == '\n' {
						nxt++
					}
					if nxt < n && (s[nxt] == ' ' || s[nxt] == '\t') {
						valEnd = nxt + 1
						continue
					}
					break
				}
				// [R2-C1]: Only stop on '}' / ']' when closing a pre-existing unquoted container!
				if ch == '{' {
					innerBraces++
				} else if ch == '[' {
					innerBrackets++
				} else if ch == '}' {
					if innerBraces > 0 {
						innerBraces--
					} else if initBraces > 0 {
						break
					}
				} else if ch == ']' {
					if innerBrackets > 0 {
						innerBrackets--
					} else if initBrackets > 0 {
						break
					}
				}
				valEnd++
			}
		}

		trimStart := valStart
		trimEnd := valEnd
		for trimEnd > trimStart && (s[trimEnd-1] == ' ' || s[trimEnd-1] == '\t') {
			trimEnd--
		}

		if trimStart < trimEnd && !runesEqual(s[trimStart:trimEnd], redactedRunes) {
			tokEnd := firstEnd
			if tokEnd > trimEnd {
				tokEnd = trimEnd
			}
			if tokEnd > trimStart {
				credStart := skipOWS(tokEnd)
				if inJSONVal {
					credStart = tokEnd
					for credStart < trimEnd && (s[credStart] == ' ' || s[credStart] == '\t') {
						credStart++
					}
				}
				if credStart < trimEnd {
					// `<scheme> <credentials...>` — redact entire credential payload (including multi-scheme continuations).
					if !runesEqual(s[credStart:trimEnd], redactedRunes) {
						*out = append(*out, byteSpan{start: int(os[credStart]), end: int(oe[trimEnd-1])})
					}
				} else if tokEnd == trimEnd && looksLikeCredentialToken(s[trimStart:tokEnd]) {
					// Single raw token without scheme (e.g. `Authorization: my_raw_secret_123`).
					*out = append(*out, byteSpan{start: int(os[trimStart]), end: int(oe[tokEnd-1])})
				}
			} else if atHeaderBoundary && !startsWithRunes(s, trimStart, redactedRunes) {
				// Leading punctuation/quote/comma credential value right after Authorization:
				*out = append(*out, byteSpan{start: int(os[trimStart]), end: int(oe[trimEnd-1])})
			}
		}

		if valEnd > i {
			i = valEnd - 1
		}
	}
}

// scanURLUserinfo scans `scheme://user:pass@host` in strict O(N) without regex.
func scanURLUserinfo(view mappedView, out *[]byteSpan) {
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	n := len(s)
	for i := 0; i+4 < n; i++ {
		if s[i] != ':' || s[i+1] != '/' || s[i+2] != '/' {
			continue
		}
		if i == 0 || !isASCIIAlpha(s[i-1]) {
			continue
		}
		authStart := i + 3
		j := authStart
		atPos := -1
		colonPos := -1
		for j < n {
			c := s[j]
			if c == '/' || c == '?' || c == '#' || c <= 0x20 || c == '"' || c == '\'' || c == '>' || c == '<' {
				break
			}
			if c == ':' && colonPos < 0 {
				colonPos = j
			}
			if c == '@' {
				atPos = j
				break
			}
			j++
		}
		if atPos > authStart && colonPos > authStart && colonPos < atPos {
			*out = append(*out, byteSpan{start: int(os[authStart]), end: int(oe[atPos-1])})
		}
		i = j
	}
}

func scanViewShiftOr(rawView, view mappedView, outSpans *[]byteSpan) {
	n := len(view.runes)
	if n == 0 {
		return
	}
	scanURLUserinfo(view, outSpans)
	scanAuthorizationHeaders(view, outSpans)

	sc := &shiftOrScanner{
		rawView:          rawView,
		view:             view,
		viewQT:           newQuoteTracker(view),
		authTracker:      newAuthHeaderForwardTracker(view),
		v1WsRunStart:     -1,
		v1WsRunEnd:       -1,
		lastSpanStart:    -1,
		lastSpanEnd:      -1,
		authScannedUntil: 0,
	}

	var masks [numShiftOrPatterns]uint16
	var activeMask uint32
	var starts [numShiftOrPatterns][12]int
	var startIdxs [numShiftOrPatterns][12]int
	var leadQuotes [numShiftOrPatterns][12]rune

	viewRunes := view.runes
	viewStarts := view.origStarts
	viewEnds := view.origEnds

	sawSkipGap := false
	prevNormalRune := rune(0)
	prevNormalWasAlnum := false
	prevNormalWasWord := false
	prevJustCompletedAuth := false

	for i := 0; i < n; {
		var tok nfaToken
		r := viewRunes[i]
		if r >= 0x20 && r < 0x7F {
			tok = nfaToken{
				kind:      tokNormal,
				emitRune:  r,
				spanStart: int(viewStarts[i]),
				spanEnd:   int(viewEnds[i]),
				nextI:     i + 1,
			}
		} else {
			tok = nextNFAToken(view, i)
			if tok.kind == tokSkip {
				sawSkipGap = true
				i = tok.nextI
				continue
			}
		}

		lc := tok.emitRune
		if lc >= 'A' && lc <= 'Z' {
			lc += 32
		}

		completedAuthHere := false

		if tok.kind == tokNormal {
			if lc >= 128 {
				for activeMask != 0 {
					p := bits.TrailingZeros32(activeMask)
					activeMask &= activeMask - 1
					masks[p] = 0
				}
			} else if cand := activeMask | shiftOrStartMask[lc]; cand != 0 {
				allowCredOrV1 := sawSkipGap || !prevNormalWasAlnum
				allowAuth := sawSkipGap || !prevNormalWasWord || prevJustCompletedAuth

				for cand != 0 {
					p := bits.TrailingZeros32(cand)
					cand &= cand - 1
					pBit := uint32(1) << p
					pat := &shiftOrPatterns[p]
					cm := pat.charMask[lc]
					if cm == 0 {
						masks[p] = 0
						activeMask &^= pBit
						continue
					}
					oldMask := masks[p]
					shifted := (oldMask << 1) & cm
					if shifted != 0 {
						for k := pat.length - 1; k >= 1; k-- {
							if shifted&(uint16(1)<<k) != 0 {
								starts[p][k] = starts[p][k-1]
								startIdxs[p][k] = startIdxs[p][k-1]
								if pat.kind == patV1 {
									leadQuotes[p][k] = leadQuotes[p][k-1]
								}
							}
						}
					}
					if cm&1 != 0 {
						allow0 := allowCredOrV1
						if pat.kind == patAuth {
							allow0 = allowAuth
						}
						if allow0 {
							shifted |= 1
							starts[p][0] = tok.spanStart
							startIdxs[p][0] = i
							if pat.kind == patV1 {
								if !sawSkipGap && (prevNormalRune == '"' || prevNormalRune == '\'') {
									leadQuotes[p][0] = prevNormalRune
								} else {
									leadQuotes[p][0] = 0
								}
							}
						}
					}
					masks[p] = shifted
					if shifted != 0 {
						activeMask |= pBit
					} else {
						activeMask &^= pBit
					}
					if shifted&pat.acceptBit != 0 {
						lastBit := pat.length - 1
						switch pat.kind {
						case patCred:
							sc.scanCredBody(starts[p][lastBit], tok.nextI, outSpans)
						case patAuth:
							completedAuthHere = true
							sc.scanAuthValue(pat.scheme, startIdxs[p][lastBit], tok.nextI, outSpans)
						case patV1:
							sc.scanV1Value(tok.nextI, leadQuotes[p][lastBit], outSpans)
						}
					}
				}
			}

			sawSkipGap = false
			prevNormalRune = tok.emitRune
			prevNormalWasAlnum = isASCIIAlnum(tok.emitRune)
			prevNormalWasWord = isASCIIAlnum(tok.emitRune) || tok.emitRune == '_'
			prevJustCompletedAuth = completedAuthHere
			i = tok.nextI
			continue
		}

		// tokOptional: union of skip branch (keep oldMask) and emit branch (advance by lc).
		if lc < 128 {
			for cand := activeMask | shiftOrStartMask[lc]; cand != 0; {
				p := bits.TrailingZeros32(cand)
				cand &= cand - 1
				pBit := uint32(1) << p
				pat := &shiftOrPatterns[p]
				cm := pat.charMask[lc]
				if cm == 0 {
					continue
				}
				oldMask := masks[p]
				keepMask := (oldMask << 1) & cm
				var keepStarts [12]int
				var keepStartIdxs [12]int
				var keepQuotes [12]rune
				if keepMask != 0 {
					for k := pat.length - 1; k >= 1; k-- {
						if keepMask&(uint16(1)<<k) != 0 {
							keepStarts[k] = starts[p][k-1]
							keepStartIdxs[k] = startIdxs[p][k-1]
							if pat.kind == patV1 {
								keepQuotes[k] = leadQuotes[p][k-1]
							}
						}
					}
				}
				if cm&1 != 0 {
					keepMask |= 1
					keepStarts[0] = tok.spanStart
					keepStartIdxs[0] = i
					if pat.kind == patV1 {
						if tok.prevQuoteHint != 0 {
							keepQuotes[0] = tok.prevQuoteHint
						} else if !sawSkipGap && (prevNormalRune == '"' || prevNormalRune == '\'') {
							keepQuotes[0] = prevNormalRune
						}
					}
				}
				newMask := oldMask | keepMask
				for k := 0; k < pat.length; k++ {
					bit := uint16(1) << k
					inOld := oldMask&bit != 0
					inKeep := keepMask&bit != 0
					if inKeep && !inOld {
						starts[p][k] = keepStarts[k]
						startIdxs[p][k] = keepStartIdxs[k]
						if pat.kind == patV1 {
							leadQuotes[p][k] = keepQuotes[k]
						}
					} else if inKeep && inOld {
						if keepStarts[k] < starts[p][k] {
							starts[p][k] = keepStarts[k]
							startIdxs[p][k] = keepStartIdxs[k]
						}
						if pat.kind == patV1 && leadQuotes[p][k] == 0 && keepQuotes[k] != 0 {
							leadQuotes[p][k] = keepQuotes[k]
						}
					}
				}
				masks[p] = newMask
				if newMask != 0 {
					activeMask |= pBit
				}
				if keepMask&pat.acceptBit != 0 {
					lastBit := pat.length - 1
					switch pat.kind {
					case patCred:
						sc.scanCredBody(keepStarts[lastBit], tok.nextI, outSpans)
					case patAuth:
						completedAuthHere = true
						sc.scanAuthValue(pat.scheme, keepStartIdxs[lastBit], tok.nextI, outSpans)
					case patV1:
						sc.scanV1Value(tok.nextI, keepQuotes[lastBit], outSpans)
					}
				}
			}
		}

		sawSkipGap = true
		prevNormalWasAlnum = false
		prevNormalWasWord = false
		prevJustCompletedAuth = completedAuthHere
		i = tok.nextI
	}
}

// ---------------------------------------------------------------------------
// Aho-Corasick O(N + sum|P| + matches) explicit-secret matcher
// ---------------------------------------------------------------------------

type acNode struct {
	next       map[rune]int
	fail       int
	outLen     []int
	isTerminal bool
}

type ahoCorasick struct {
	nodes []acNode
}

func buildAhoCorasick(patterns [][]rune) *ahoCorasick {
	if len(patterns) == 0 {
		return nil
	}
	ac := &ahoCorasick{nodes: []acNode{{}}}
	for _, pat := range patterns {
		if len(pat) == 0 {
			continue
		}
		cur := 0
		for _, r := range pat {
			if ac.nodes[cur].next == nil {
				ac.nodes[cur].next = make(map[rune]int, 2)
			}
			nxt, ok := ac.nodes[cur].next[r]
			if !ok {
				nxt = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{})
				ac.nodes[cur].next[r] = nxt
			}
			cur = nxt
		}
		ac.nodes[cur].outLen = append(ac.nodes[cur].outLen, len(pat))
		ac.nodes[cur].isTerminal = true
	}

	queue := make([]int, 0, len(ac.nodes))
	for _, child := range ac.nodes[0].next {
		ac.nodes[child].fail = 0
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for r, v := range ac.nodes[u].next {
			f := ac.nodes[u].fail
			for f != 0 {
				if _, ok := ac.nodes[f].next[r]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if nxt, ok := ac.nodes[f].next[r]; ok && nxt != v {
				ac.nodes[v].fail = nxt
			} else {
				ac.nodes[v].fail = 0
			}
			failOut := ac.nodes[ac.nodes[v].fail].outLen
			if len(failOut) > 0 {
				ac.nodes[v].outLen = append(ac.nodes[v].outLen, failOut...)
			}
			queue = append(queue, v)
		}
	}
	return ac
}

func (ac *ahoCorasick) collectSpans(view mappedView, outSpans *[]byteSpan) {
	if ac == nil || len(view.runes) == 0 {
		return
	}
	s := view.runes
	os := view.origStarts
	oe := view.origEnds
	state := 0
	for i, r := range s {
		for state != 0 {
			if _, ok := ac.nodes[state].next[r]; ok {
				break
			}
			state = ac.nodes[state].fail
		}
		if nxt, ok := ac.nodes[state].next[r]; ok {
			state = nxt
		}
		if outs := ac.nodes[state].outLen; len(outs) > 0 {
			for _, pLen := range outs {
				startIdx := i - pLen + 1
				if startIdx >= 0 {
					*outSpans = append(*outSpans, byteSpan{start: int(os[startIdx]), end: int(oe[i])})
				}
			}
		}
	}
}

type acActiveState struct {
	node      int
	startByte int32
}

func (ac *ahoCorasick) collectSpansOptionalCSI(view mappedView, outSpans *[]byteSpan) {
	if ac == nil || len(view.runes) == 0 || len(ac.nodes) <= 1 {
		return
	}
	nodes := ac.nodes
	rootNext := nodes[0].next
	if len(rootNext) == 0 {
		return
	}
	runes := view.runes
	starts := view.origStarts
	ends := view.origEnds
	n := len(runes)

	active := make([]acActiveState, 0, 16)
	nextActive := make([]acActiveState, 0, 16)
	seenGen := make([]uint32, len(nodes))
	posInNext := make([]int, len(nodes))
	var gen uint32

	addNext := func(node int, startByte int32) {
		if seenGen[node] == gen {
			idx := posInNext[node]
			if startByte < nextActive[idx].startByte {
				nextActive[idx].startByte = startByte
			}
			return
		}
		seenGen[node] = gen
		posInNext[node] = len(nextActive)
		nextActive = append(nextActive, acActiveState{node: node, startByte: startByte})
	}

	for i := 0; i < n; {
		var tok nfaToken
		r := runes[i]
		if r >= 0x20 && r < 0x7F {
			tok = nfaToken{
				kind:      tokNormal,
				emitRune:  r,
				spanStart: int(starts[i]),
				spanEnd:   int(ends[i]),
				nextI:     i + 1,
			}
		} else {
			tok = nextNFAToken(view, i)
			if tok.kind == tokSkip {
				i = tok.nextI
				continue
			}
		}

		if len(active) == 0 {
			if _, ok := rootNext[tok.emitRune]; !ok {
				i = tok.nextI
				continue
			}
		}

		gen++
		if gen == 0 {
			clear(seenGen)
			gen = 1
		}
		nextActive = nextActive[:0]

		if tok.kind == tokOptional {
			for _, st := range active {
				addNext(st.node, st.startByte)
			}
		}
		er := tok.emitRune
		for _, st := range active {
			if v, ok := nodes[st.node].next[er]; ok {
				addNext(v, st.startByte)
				if nodes[v].isTerminal {
					*outSpans = append(*outSpans, byteSpan{start: int(st.startByte), end: tok.spanEnd})
				}
			}
		}
		if v, ok := rootNext[er]; ok {
			addNext(v, int32(tok.spanStart))
			if nodes[v].isTerminal {
				*outSpans = append(*outSpans, byteSpan{start: tok.spanStart, end: tok.spanEnd})
			}
		}
		active, nextActive = nextActive, active
		i = tok.nextI
	}
}

func expandExplicitSecrets(secrets []string) [][]rune {
	if len(secrets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(secrets)*8)
	add := func(cand string) {
		if utf8.RuneCountInString(cand) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(cand)) {
			return
		}
		seen[cand] = struct{}{}
	}
	expandOne := func(base string) {
		if utf8.RuneCountInString(base) < MinExplicitSecretLength {
			return
		}
		if strings.Contains(redactedUpper, strings.ToUpper(base)) {
			return
		}
		add(base)
		if b, err := json.Marshal(base); err == nil && len(b) >= 2 {
			jStr := string(b[1 : len(b)-1])
			add(jStr)
			if strings.ContainsRune(jStr, '/') {
				add(strings.ReplaceAll(jStr, "/", `\/`))
			}
		}
		if strings.ContainsRune(base, '/') {
			add(strings.ReplaceAll(base, "/", `\/`))
		}
		pctUpper := rfc3986EncodeBytes([]byte(base), true)
		pctLower := rfc3986EncodeBytes([]byte(base), false)
		add(pctUpper)
		add(pctLower)
		add(rfc3986EncodeBytes([]byte(pctUpper), true))
	}

	for _, s := range secrets {
		if s == "" {
			continue
		}
		expandOne(s)
		if trimmed := strings.TrimSpace(s); trimmed != s {
			expandOne(trimmed)
		}
		if ContainsControlChar(s) || ContainsLoneSurrogate(s) {
			if scrubbed := ScrubControlChars(s); scrubbed != s {
				expandOne(scrubbed)
			}
		}
	}
	list := make([]string, 0, len(seen))
	for k := range seen {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	out := make([][]rune, len(list))
	for i, s := range list {
		out[i] = []rune(s)
	}
	return out
}

func mergeSpans(spans []byteSpan, textLen int) []byteSpan {
	valid := make([]byteSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.start >= 0 && sp.start < sp.end && sp.end <= textLen {
			valid = append(valid, sp)
		}
	}
	if len(valid) <= 1 {
		return valid
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].start != valid[j].start {
			return valid[i].start < valid[j].start
		}
		return valid[i].end < valid[j].end
	})
	merged := []byteSpan{valid[0]}
	for _, sp := range valid[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
		} else {
			merged = append(merged, sp)
		}
	}
	return merged
}

func applySpans(text string, spans []byteSpan) string {
	merged := mergeSpans(spans, len(text))
	if len(merged) == 0 {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for _, sp := range merged {
		if sp.start > cursor {
			out.WriteString(text[cursor:sp.start])
		}
		out.WriteString(Redacted)
		cursor = sp.end
	}
	if cursor < len(text) {
		out.WriteString(text[cursor:])
	}
	return out.String()
}

func collectAllSpansAcrossViews(views []mappedView, ac *ahoCorasick) []byteSpan {
	if len(views) == 0 {
		return nil
	}
	rawView := views[0]
	var spans []byteSpan
	for _, v := range views {
		if ac != nil {
			ac.collectSpans(v, &spans)
			ac.collectSpansOptionalCSI(v, &spans)
		}
		scanViewShiftOr(rawView, v, &spans)
	}
	return spans
}

// DecodeEscapedVariants returns the raw and up-to-6-pass escape-decoded text
// variants, plus exceeded=true if nested escapes exceed MaxDecodePasses.
func DecodeEscapedVariants(text string) (variants []string, exceeded bool) {
	if text == "" {
		return nil, false
	}
	views, exc := buildMappedViews(text, false)
	out := make([]string, len(views))
	for i, v := range views {
		out[i] = string(v.runes)
	}
	return out, exc
}

// RedactSecrets redacts Paymos credentials, Authorization / Proxy-Authorization
// multi-scheme tokens, v1= hex webhook signatures, URL userinfo, nested SGR/CSI,
// VT500-aborted control strings, unbounded ST bridges, re-fused 2-byte ESC finals,
// multi-pass escaped credentials, and explicit caller secrets in strict O(N) time.
func RedactSecrets(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	ac := buildAhoCorasick(expandExplicitSecrets(extraSecrets))
	views, exceeded := buildMappedViews(text, true)
	if exceeded {
		return Redacted
	}

	spans := collectAllSpansAcrossViews(views, ac)
	if len(spans) == 0 {
		return text
	}
	result := applySpans(text, spans)

	checkViews, checkExceeded := buildMappedViews(result, true)
	if checkExceeded {
		return Redacted
	}
	if len(collectAllSpansAcrossViews(checkViews, ac)) > 0 {
		return Redacted
	}
	return result
}

// SanitizeForDisplay defeats ANSI/VT500/nested-SGR/C0/C1/prefix-gluing/surrogate
// attacks via RedactSecrets -> ScrubControlChars -> RedactSecrets.
func SanitizeForDisplay(text string, extraSecrets ...string) string {
	if text == "" {
		return ""
	}
	work := RedactSecrets(text, extraSecrets...)
	scrubbed := ScrubControlChars(work)
	return strings.TrimSpace(RedactSecrets(scrubbed, extraSecrets...))
}

// RedactAndTruncate redacts secrets, scrubs controls/surrogates, truncates to at
// most maxRunes without splitting "[REDACTED]", and verifies post-concatenation safety.
func RedactAndTruncate(text string, maxRunes int, ellipsis string, extraSecrets ...string) string {
	if maxRunes <= 0 || text == "" {
		return ""
	}
	sanitized := SanitizeForDisplay(text, extraSecrets...)
	runes := []rune(sanitized)
	if len(runes) <= maxRunes {
		return sanitized
	}

	safeEllipsis := []rune(SanitizeForDisplay(ellipsis, extraSecrets...))
	if len(safeEllipsis) > maxRunes {
		safeEllipsis = nil
	}
	cut := maxRunes - len(safeEllipsis)

	markerLen := len(redactedRunes)
	for pos := 0; pos+markerLen <= len(runes); pos++ {
		if startsWithRunes(runes, pos, redactedRunes) {
			if pos < cut && cut < pos+markerLen {
				cut = pos
				break
			}
			pos += markerLen - 1
		}
	}

	if len(safeEllipsis) > 0 {
		for cut > 0 && runes[cut-1] == ' ' {
			cut--
		}
	}

	out := string(runes[:cut]) + string(safeEllipsis)
	if ContainsControlChar(out) || RedactSecrets(out, extraSecrets...) != out {
		if maxRunes >= len(redactedRunes) {
			return Redacted
		}
		return ""
	}
	return out
}

// ---------------------------------------------------------------------------
// Recursive map, slice, and key scrubbing
// ---------------------------------------------------------------------------

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if _, ok := sensitiveKeyNames[lower]; ok {
		return true
	}
	if strings.HasPrefix(lower, "x-") &&
		(strings.Contains(lower, "secret") || strings.Contains(lower, "token") ||
			strings.Contains(lower, "key") || strings.Contains(lower, "signature")) {
		return true
	}
	return false
}

// ScrubValue recursively scrubs maps, slices, map keys, and string values,
// redacting any sensitive key values, returning "[Circular]" in O(1) on active
// cyclic ancestors, and failing closed on excessive depth/nodes.
func ScrubValue(v any, extraSecrets ...string) any {
	visited := 0
	active := make(map[uintptr]bool)
	return scrubValueRecursive(v, 0, &visited, active, extraSecrets...)
}

func scrubValueRecursive(v any, depth int, visited *int, active map[uintptr]bool, extraSecrets ...string) any {
	if v == nil {
		return nil
	}
	if depth > maxScrubDepth || *visited >= maxScrubNodes {
		return Redacted
	}
	*visited++

	switch val := v.(type) {
	case string:
		return RedactSecrets(val, extraSecrets...)
	case []byte:
		return RedactSecrets(string(val), extraSecrets...)
	case map[string]any:
		if val == nil {
			return nil
		}
		ptr := reflect.ValueOf(val).Pointer()
		if ptr != 0 {
			if active[ptr] {
				return "[Circular]"
			}
			active[ptr] = true
			defer delete(active, ptr)
		}
		out := make(map[string]any, len(val))
		for k, elem := range val {
			safeKey := SanitizeForDisplay(k, extraSecrets...)
			if isSensitiveKey(k) || isSensitiveKey(safeKey) {
				out[safeKey] = Redacted
			} else {
				out[safeKey] = scrubValueRecursive(elem, depth+1, visited, active, extraSecrets...)
			}
		}
		return out
	case map[string]string:
		if val == nil {
			return nil
		}
		ptr := reflect.ValueOf(val).Pointer()
		if ptr != 0 {
			if active[ptr] {
				return "[Circular]"
			}
			active[ptr] = true
			defer delete(active, ptr)
		}
		out := make(map[string]string, len(val))
		for k, elem := range val {
			safeKey := SanitizeForDisplay(k, extraSecrets...)
			if isSensitiveKey(k) || isSensitiveKey(safeKey) {
				out[safeKey] = Redacted
			} else {
				out[safeKey] = RedactSecrets(elem, extraSecrets...)
			}
		}
		return out
	case []any:
		if val == nil {
			return nil
		}
		ptr := reflect.ValueOf(val).Pointer()
		if ptr != 0 && len(val) > 0 {
			if active[ptr] {
				return "[Circular]"
			}
			active[ptr] = true
			defer delete(active, ptr)
		}
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = scrubValueRecursive(elem, depth+1, visited, active, extraSecrets...)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, elem := range val {
			out[i] = RedactSecrets(elem, extraSecrets...)
		}
		return out
	default:
		return v
	}
}

// ScrubMap recursively scrubs a map[string]any (keys and values).
func ScrubMap(m map[string]any, extraSecrets ...string) map[string]any {
	if m == nil {
		return nil
	}
	res, ok := ScrubValue(m, extraSecrets...).(map[string]any)
	if !ok {
		return map[string]any{"redacted": Redacted}
	}
	return res
}

// ScrubStringSlice scrubs every element of a string slice.
func ScrubStringSlice(items []string, extraSecrets ...string) []string {
	if items == nil {
		return nil
	}
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = RedactSecrets(s, extraSecrets...)
	}
	return out
}
