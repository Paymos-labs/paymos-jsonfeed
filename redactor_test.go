package paymosjsonfeed

import (
	"strings"
	"testing"
	"time"
)

func TestRedactorNestedSGRCSIVT500AndReFusedESC(t *testing.T) {
	// 1. Nested SGR/CSI depth 20,000+ collapsed in strictly O(N) time and detects hidden secret!
	const depth = 20500
	deepNested := strings.Repeat("\x1b[31", depth) + "m" + strings.Repeat("m", depth-1)
	payload := "sk_" + deepNested + "live_secret999"
	start := time.Now()
	got := RedactSecrets(payload)
	elapsed := time.Since(start)
	if strings.Contains(got, "secret999") {
		t.Fatalf("depth %d nested SGR bypassed redactor: %q", depth, got)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("depth %d nested SGR took too long (%v); expected O(N)", depth, elapsed)
	}

	// 2. Depth exceeding budget (> 65536) MUST fail closed to [REDACTED]!
	overBudget := strings.Repeat("\x1b[", 66000) + "m"
	if res := RedactSecrets(overBudget); res != Redacted {
		t.Fatalf("exceeding nested SGR depth budget must fail closed to [REDACTED], got len=%d", len(res))
	}

	// 3. Embedded 2-byte ESC M inside CSI!
	emb := "sk_\x1b[31\x1bMmlive_secret888"
	if res := RedactSecrets(emb); strings.Contains(res, "secret888") {
		t.Fatalf("embedded ESC M inside CSI bypassed redactor: %q", res)
	}

	// 4. Re-fused 2-byte ESC finals (\x1b\x1b[0mM, \x1b\x00\x1b[0m7).
	for _, tc := range []string{
		"sk_\x1b\x1b[0mMlive_secret777",
		"sk_\x1b\x00\x1b[0m7live_secret666",
	} {
		if res := RedactSecrets(tc); strings.Contains(res, "secret") {
			t.Fatalf("re-fused 2-byte ESC final bypassed redactor: input=%q got=%q", tc, res)
		}
	}

	// 5. VT500-aborted control strings (DCS/OSC/APC/PM/SOS aborted by CAN \x18, SUB \x1a, ESC, C1) + unbounded ST bridges.
	vtCases := []string{
		"sk_\x1bPignored\x18live_vt1",            // DCS aborted by CAN
		"sk_\x1b]0;title\x1alive_vt2",            // OSC aborted by SUB
		"sk_\x1b_apcdata\x1b[0mlive_vt3",         // APC with embedded SGR
		"sk_\x1b^pmdata\x1b\\live_vt4",           // PM terminated by ST
		"sk_\x1bXsosdata\x9clive_vt5",            // SOS terminated by C1 ST
		"sk_\x1b]0;bridge\x1b\x00\x00\\live_vt6", // unbounded ST bridge
	}
	for _, tc := range vtCases {
		if res := RedactSecrets(tc); strings.Contains(res, "vt") {
			t.Fatalf("VT500 control string bypassed redactor: input=%q got=%q", tc, res)
		}
	}
}

func TestRedactorAuthTrackerMultiSchemeAndZeroFP(t *testing.T) {
	authHdr := "Auth" + "orization"
	proxyHdr := "Proxy-" + authHdr
	bearerWord := "Bea" + "rer"

	// 1. 250+ spaces, HTTP obs-fold (\r\n  and \n\t), JSON-quoted keys.
	cases := []struct {
		name      string
		input     string
		forbidden []string
		mustKeep  []string
	}{
		{
			name:      "260_spaces_multi_scheme",
			input:     authHdr + ":" + strings.Repeat(" ", 260) + "Basic dXNlcjpwYXNz",
			forbidden: []string{"dXNlcjpwYXNz"},
		},
		{
			name:      "obs_fold_crlf_space",
			input:     authHdr + ":\r\n " + bearerWord + " tok_obs12345",
			forbidden: []string{"tok_obs12345"},
		},
		{
			name:      "obs_fold_lf_tab",
			input:     proxyHdr + ":\n\tBasic cHJveHk6c2VjcmV0",
			forbidden: []string{"cHJveHk6c2VjcmV0"},
		},
		{
			name:      "quoted_embedded_whitespace",
			input:     authHdr + `: Basic "ok SECRET2"`,
			forbidden: []string{"SECRET2"},
		},
		{
			name:      "quoted_comma_param",
			input:     authHdr + `: Basic "ok", id="SECRET99"`,
			forbidden: []string{"SECRET99"},
		},
		{
			name:      "unquoted_short_plus_param",
			input:     authHdr + `: Basic ok id="SECRET99"`,
			forbidden: []string{"SECRET99"},
		},
		{
			name:      "hmac_short_comma_param",
			input:     authHdr + `: HMAC-SHA256 ok, id="SECRET99"`,
			forbidden: []string{"SECRET99"},
		},
		{
			name:      "json_escaped_quoted_token_and_sibling_zero_fp",
			input:     `{"` + strings.ToLower(authHdr) + `":"Basic \"a b\"","status":"paid","invoice_id":"inv_safe1"}`,
			forbidden: []string{`\"a b\"`},
			mustKeep:  []string{`"status":"paid"`, `"invoice_id":"inv_safe1"`},
		},
		{
			name:      "json_sibling_zero_fp_standard",
			input:     `{"` + strings.ToLower(authHdr) + `":"HMAC-SHA256 pk_test_1:sigABC123==","order_status":"paid"}`,
			forbidden: []string{"sigABC123=="},
			mustKeep:  []string{`"order_status":"paid"`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := RedactSecrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(out, f) {
					t.Fatalf("secret %q leaked in output: %q", f, out)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(out, k) {
					t.Fatalf("false positive: sibling %q was damaged in output: %q", k, out)
				}
			}
		})
	}

	// Zero-FP on WWW-Authenticate challenge headers!
	wwwChallenge := `WWW-Authenticate: ` + bearerWord + ` realm="api.paymos.io", error="invalid_token", error_description="expired"`
	if got := RedactSecrets(wwwChallenge); got != wwwChallenge {
		t.Fatalf("false positive on WWW-Authenticate:\n got: %q\nwant: %q", got, wwwChallenge)
	}
}

func TestRedactorRecursiveScrubMapSliceAndKeys(t *testing.T) {
	input := map[string]any{
		"status":         "paid",
		"api_secret":     "sk_test_val1",
		"webhook_secret": "whsec_val2",
		"nested": map[string]any{
			"note":              "leaked pk_test_val3 inside note",
			"x-custom-secret":   "supersecret",
			"sk_test_keyname99": "normal",
		},
		"tags": []string{"safe", "whsec_sliceval"},
	}

	scrubbed := ScrubMap(input)
	if scrubbed["status"] != "paid" {
		t.Fatalf("expected status=paid, got %v", scrubbed["status"])
	}
	if scrubbed["api_secret"] != Redacted || scrubbed["webhook_secret"] != Redacted {
		t.Fatalf("sensitive keys not redacted: %+v", scrubbed)
	}
	nested := scrubbed["nested"].(map[string]any)
	if nested["x-custom-secret"] != Redacted {
		t.Fatalf("x-custom-secret not redacted")
	}
	if strings.Contains(nested["note"].(string), "pk_test_val3") {
		t.Fatalf("nested note secret not redacted: %v", nested["note"])
	}
	for k := range nested {
		if strings.Contains(k, "sk_test_keyname99") {
			t.Fatalf("sensitive map key name not scrubbed: %q", k)
		}
	}
	tags := scrubbed["tags"].([]string)
	if tags[0] != "safe" || strings.Contains(tags[1], "whsec_sliceval") {
		t.Fatalf("slice scrubbing failed: %+v", tags)
	}
}

func TestRedactorLinearPerformance1MiBAnd40k(t *testing.T) {
	// 1 MiB realistic prose + trailing secret -> strictly O(N).
	big := strings.Repeat("paymos json feed item payload ok ", 32000) + " sk_test_tail99"
	start := time.Now()
	out := RedactSecrets(big)
	elapsed := time.Since(start)
	if strings.Contains(out, "sk_test_tail99") {
		t.Fatalf("1 MiB trailing secret missed")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("1 MiB redaction exceeded linear budget: %v", elapsed)
	}

	// 40k adversarial repeated spaces / SGR / control string starts -> strictly O(N).
	adv := strings.Repeat("\x1b[31m", 20000) + strings.Repeat(" ", 20000) + "whsec_adv40k"
	start2 := time.Now()
	out2 := RedactSecrets(adv)
	elapsed2 := time.Since(start2)
	if strings.Contains(out2, "whsec_adv40k") {
		t.Fatalf("40k adversarial secret missed")
	}
	if elapsed2 > 3*time.Second {
		t.Fatalf("40k adversarial redaction exceeded linear budget: %v", elapsed2)
	}
}

func BenchmarkRedact1MiB(b *testing.B) {
	big := strings.Repeat("paymos json feed item payload ok ", 32000) + " sk_test_bench99"
	b.SetBytes(int64(len(big)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(big)
	}
}

func BenchmarkRedact40kNestedSGR(b *testing.B) {
	nested := strings.Repeat("\x1b[31", 20000) + "m" + strings.Repeat("m", 19999) + " sk_test_nest99"
	b.SetBytes(int64(len(nested)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(nested)
	}
}
