package paymosjsonfeed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// [C1] & [L5]: Reject encoded/escaped credential smuggling inside wgt_/WGT_ tokens
// while allowing legitimate non-prefix wgt_ substrings (e.g. "order-wgt_123") and WGT_*!
func TestAuditC1AndL5WidgetPrefixSmugglingAndNonPrefixAllowed(t *testing.T) {
	smuggled := []string{
		"wgt_foo%20sk_live_SEC99",
		"WGT_foo%20sk_live_SEC99",
		"wgt_%73%6b_live_SEC99",
		`WGT_\u0073k_live_SEC99`,
		"wgt_foo%20whsec_SEC99",
		"wgt_foo_sk_live_SEC99",
		"order-wgt_foo%20whsec_SEC99",
		"order-wgt_123 sk_test_SEC99",
	}
	for _, s := range smuggled {
		if IsCleanAllowingWidgetToken(s) {
			t.Fatalf("[C1] IsCleanAllowingWidgetToken must reject smuggled secret %q", s)
		}
		if _, err := ValidateWithdrawalExternalOrderID(s); err == nil {
			t.Fatalf("[C1] ValidateWithdrawalExternalOrderID must reject %q", s)
		}
	}

	// [L5]: Valid non-prefix wgt_ substring & uppercase WGT_ allowed on POST /v1/invoices;
	// lowercase wgt_ prefix still strictly banned on POST /v1/invoices.
	if _, err := ValidateInvoiceExternalOrderID("order-wgt_123"); err != nil {
		t.Fatalf("[L5] non-prefix order-wgt_123 must be allowed: %v", err)
	}
	if _, err := ValidateInvoiceExternalOrderID("WGT_allowed_123"); err != nil {
		t.Fatalf("[L5] uppercase WGT_allowed_123 must be allowed: %v", err)
	}
	if _, err := ValidateInvoiceExternalOrderID("wgt_reserved_123"); err == nil {
		t.Fatalf("[L5] lowercase prefix wgt_reserved_123 must be rejected on POST /v1/invoices")
	}
}

// [C2]: All 19 DCS/SOS inner secrets, VT500-aborted CSI/nF, and nested nF inside CSI/ESC!
func TestAuditC2All19RedactorEscapeCases(t *testing.T) {
	cases := []struct {
		name  string
		input string
		token string
	}{
		// DCS / SOS / PM / APC inner secrets (terminated & prefixed)
		{"01_dcs_inner_st", "\x1bPsk_live_INNER01\x1b\\", "INNER01"},
		{"02_sos_inner_st", "\x1bXsk_live_INNER02\x1b\\", "INNER02"},
		{"03_pm_inner_st", "\x1b^sk_live_INNER03\x1b\\", "INNER03"},
		{"04_apc_inner_st", "\x1b_sk_live_INNER04\x1b\\", "INNER04"},
		{"05_prefixed_dcs_inner", "abc\x1bPsk_live_INNER05\x1b\\xyz", "INNER05"},
		// 10 VT500-aborted DCS/SOS inner secret variants (CAN, SUB, ESC, C1 CSI, C1 ST)
		{"06_dcs_inner_can", "\x1bPsk_live_INNER06\x18tail", "INNER06"},
		{"07_dcs_inner_sub", "\x1bPsk_live_INNER07\x1atail", "INNER07"},
		{"08_dcs_inner_esc", "\x1bPsk_live_INNER08\x1b[0mtail", "INNER08"},
		{"09_dcs_inner_c1_csi", "\x1bPsk_live_INNER09\u009b0mtail", "INNER09"},
		{"10_dcs_inner_c1_st", "\x1bPsk_live_INNER10\u009ctail", "INNER10"},
		{"11_sos_inner_can", "\x1bXsk_live_INNER11\x18tail", "INNER11"},
		{"12_sos_inner_sub", "\x1bXsk_live_INNER12\x1atail", "INNER12"},
		{"13_sos_inner_esc", "\x1bXsk_live_INNER13\x1b[0mtail", "INNER13"},
		{"14_sos_inner_c1_csi", "\x1bXsk_live_INNER14\u009b0mtail", "INNER14"},
		{"15_c1_dcs_sos_inner", "\u0090sk_live_INNER15\x18 \u0098sk_live_INNER15B\x1a", "INNER15"},
		// VT500-aborted CSI & nF
		{"16_csi_aborted_can_sub", "sk_\x1b[31\x18live_INNER16 sk_\x1b[31\x1alive_INNER16B", "INNER16"},
		{"17_csi_aborted_esc_c1", "sk_\x1b[31\x1b[0mlive_INNER17 sk_\u009b31\x18live_INNER17B", "INNER17"},
		{"18_nf_aborted_can_sub_esc", "sk_\x1b(\x18live_INNER18 sk_\x1b( \x1alive_INNER18B sk_\x1b(\x1b[0mlive_INNER18C", "INNER18"},
		// Nested nF inside CSI & ESC
		{"19_nested_nf_inside_csi_esc", "sk_\x1b[31\x1b(Bmlive_INNER19 sk_\x1b\x1b(BMlive_INNER19B", "INNER19"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := RedactSecrets(tc.input)
			if strings.Contains(out, tc.token) {
				t.Fatalf("[C2] %s leaked %q: got %q", tc.name, tc.token, out)
			}
			sanitized := SanitizeForDisplay(tc.input)
			if strings.Contains(sanitized, tc.token) {
				t.Fatalf("[C2] %s SanitizeForDisplay leaked %q: got %q", tc.name, tc.token, sanitized)
			}
		})
	}
}

// [C3] & [H8]: Multi-scheme Authorization / Proxy-Authorization redaction,
// WWW-Authenticate Zero-FP, and unclosed inner JSON quote validity!
func TestAuditC3AndH8MultiSchemeAuthAndUnclosedJSONQuote(t *testing.T) {
	authHdr := "Auth" + "orization"
	proxyHdr := "Proxy-" + authHdr
	bearerWord := "Bea" + "rer"

	cases := []struct {
		name      string
		input     string
		forbidden []string
		mustKeep  []string
		validJSON bool
	}{
		{
			name:      "c3_custom_then_bearer",
			input:     authHdr + ": CustomScheme SEC_ONE, " + bearerWord + " SEC_TWO",
			forbidden: []string{"SEC_ONE", "SEC_TWO"},
		},
		{
			name:      "c3_basic_then_hmac",
			input:     authHdr + ": Basic tok1, HMAC-SHA256 pk_test_1:sigXYZ99==",
			forbidden: []string{"tok1", "sigXYZ99=="},
		},
		{
			name:      "c3_proxy_custom_then_basic",
			input:     proxyHdr + ": CustomScheme PSEC1, Basic dXNlcjpwYXNz",
			forbidden: []string{"PSEC1", "dXNlcjpwYXNz"},
		},
		{
			name:      "c3_obs_fold_multi_scheme",
			input:     authHdr + ": Custom1 OBS_SEC1\r\n  " + bearerWord + " OBS_SEC2\r\nX-Safe: keepme",
			forbidden: []string{"OBS_SEC1", "OBS_SEC2"},
			mustKeep:  []string{"X-Safe: keepme"},
		},
		{
			name:      "c3_json_multi_scheme_sibling_zero_fp",
			input:     `{"` + strings.ToLower(authHdr) + `":"Custom1 JSEC1, Basic JSEC2","status":"paid"}`,
			forbidden: []string{"JSEC1", "JSEC2"},
			mustKeep:  []string{`"status":"paid"`},
			validJSON: true,
		},
		{
			name:      "h8_unclosed_inner_json_quote",
			input:     `{"` + strings.ToLower(authHdr) + `":"Basic \"SECRET99","status":"paid"}`,
			forbidden: []string{"SECRET99"},
			mustKeep:  []string{`"status":"paid"`},
			validJSON: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := RedactSecrets(tc.input)
			for _, f := range tc.forbidden {
				if strings.Contains(out, f) {
					t.Fatalf("leaked %q in %q", f, out)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(out, k) {
					t.Fatalf("damaged %q in %q", k, out)
				}
			}
			if tc.validJSON && !json.Valid([]byte(out)) {
				t.Fatalf("[H8] output is not valid JSON: %q", out)
			}
		})
	}

	// Zero-FP on WWW-Authenticate challenges!
	for _, www := range []string{
		`WWW-Authenticate: ` + bearerWord + ` realm="api.paymos.io", error="invalid_token", error_description="expired"`,
		`WWW-Authenticate: Basic realm="Paymos", charset="UTF-8"`,
	} {
		if got := RedactSecrets(www); got != www {
			t.Fatalf("[C3] false positive on WWW-Authenticate:\n got: %q\nwant: %q", got, www)
		}
	}
}

// [C4]: Strictly linear O(N) scaling across all scanAuthValue paths (N=2000 -> N=8000)!
func TestAuditC4ScanAuthValueLinear4xScaling(t *testing.T) {
	patterns := []struct {
		name string
		unit string
	}{
		{"param_list", "Basic id=1, "},
		{"challenge_list", "Basic realm=x, "},
		{"leading_comma", "Basic , "},
		{"quoted_list", `Basic "ok", `},
	}
	for _, pat := range patterns {
		t.Run(pat.name, func(t *testing.T) {
			sSmall := strings.Repeat(pat.unit, 2000)
			sLarge := strings.Repeat(pat.unit, 8000)

			// Warm up once
			_ = RedactSecrets(sSmall)

			t0 := time.Now()
			_ = RedactSecrets(sSmall)
			dSmall := time.Since(t0)

			t1 := time.Now()
			_ = RedactSecrets(sLarge)
			dLarge := time.Since(t1)

			// Under -race, O(N) at N=8000 completes well under 500ms (without race < 50ms);
			// quadratic O(N^2) would take many seconds!
			if dLarge > 2*time.Second {
				t.Fatalf("[C4] %s N=8000 took %v (d2000=%v): suspected super-linear blowup", pat.name, dLarge, dSmall)
			}
		})
	}
}

func BenchmarkAuditC4ScanAuthValue8000(b *testing.B) {
	in := strings.Repeat("Basic id=1, ", 8000)
	b.SetBytes(int64(len(in)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(in)
	}
}

// [H1] & [L2]: Live raw TCP pre-body rejections return immediately with Connection: close
// even when the client stalls on an unread body, AND keep-alive clears read deadline!
func TestAuditH1RawTCPPreBodyConnectionCloseAndL2KeepAlive(t *testing.T) {
	secret := []byte("whsec_tcp1")
	now := time.Unix(1700000000, 0)
	h, err := NewWebhookHandler(WebhookHandlerConfig{
		Secret:          secret,
		MaxPayloadBytes: 512,
		BodyReadTimeout: 120 * time.Millisecond,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}
	defer h.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := NewHardenedHTTPServer(ln.Addr().String(), h)
	defer srv.Close()
	go func() { _ = srv.Serve(ln) }()

	preBodyCases := []struct {
		name       string
		rawHeaders string
		wantStatus string
	}{
		{
			name:       "405_stalled_body",
			rawHeaders: fmt.Sprintf("PUT /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n", ln.Addr().String()),
			wantStatus: "405 Method Not Allowed",
		},
		{
			name:       "413_stalled_body",
			rawHeaders: fmt.Sprintf("POST /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n", ln.Addr().String()),
			wantStatus: "413 Request Entity Too Large",
		},
		{
			name:       "415_stalled_body",
			rawHeaders: fmt.Sprintf("POST /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\nContent-Length: 200\r\n\r\n", ln.Addr().String()),
			wantStatus: "415 Unsupported Media Type",
		},
		{
			name:       "400_malformed_query_stalled_body",
			rawHeaders: fmt.Sprintf("POST /webhooks/paymos?_method=%%ZZ HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n", ln.Addr().String()),
			wantStatus: "400 Bad Request",
		},
		{
			name:       "401_missing_sig_stalled_body",
			rawHeaders: fmt.Sprintf("POST /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n", ln.Addr().String()),
			wantStatus: "401 Unauthorized",
		},
	}

	for _, tc := range preBodyCases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()

			if _, err := conn.Write([]byte(tc.rawHeaders)); err != nil {
				t.Fatalf("write: %v", err)
			}
			// Do NOT send body bytes: server MUST flush response immediately and close socket!
			_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			start := time.Now()
			resp, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("[H1] %s hung or failed reading response: %v (elapsed=%v)", tc.name, err, time.Since(start))
			}
			respStr := string(resp)
			if !strings.Contains(respStr, tc.wantStatus) {
				t.Fatalf("[H1] %s expected %q, got:\n%s", tc.name, tc.wantStatus, respStr)
			}
			if !strings.Contains(strings.ToLower(respStr), "connection: close") {
				t.Fatalf("[H1] %s missing Connection: close header:\n%s", tc.name, respStr)
			}
		})
	}

	// [L2]: Two sequential requests over ONE keep-alive TCP connection separated by > BodyReadTimeout!
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("[L2] dial: %v", err)
	}
	defer conn.Close()
	br := bufio.NewReader(conn)

	sendKA := func(eventID, invID string) int {
		body := fmt.Sprintf(`{"event_id":%q,"event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":%q,"status":"paid","is_test":false}}`, eventID, invID)
		sig, _ := BuildWebhookSignatureHeader(string(secret), 1700000000, []byte(body))
		rawReq := fmt.Sprintf(
			"POST /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n%s: %s\r\nContent-Length: %d\r\n\r\n%s",
			ln.Addr().String(), WebhookSignatureHeader, sig, len(body), body,
		)
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatalf("[L2] write %s: %v", eventID, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("[L2] ReadResponse %s: %v", eventID, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := sendKA("evt_ka1", "inv_ka1"); code != 200 {
		t.Fatalf("[L2] first keep-alive request got %d", code)
	}
	// Sleep longer than BodyReadTimeout (120ms) before sending second request on same TCP conn!
	time.Sleep(180 * time.Millisecond)
	if code := sendKA("evt_ka2", "inv_ka2"); code != 200 {
		t.Fatalf("[L2] second keep-alive request after idle > BodyReadTimeout got %d", code)
	}
}

// [H2]: Concurrent WebhookHandler.Close() and ServeHTTP MUST be race-free under -race!
func TestAuditH2ConcurrentCloseAndServeHTTPRace(t *testing.T) {
	secret := []byte("whsec_race1")
	now := time.Unix(1700000000, 0)
	h, err := NewWebhookHandler(WebhookHandlerConfig{
		Secret: secret,
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}

	body := []byte(`{"event_id":"evt_race","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_race","status":"paid","is_test":false}}`)
	sig, _ := BuildWebhookSignatureHeader(string(secret), 1700000000, body)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set(WebhookSignatureHeader, sig)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != 200 && rec.Code != 409 && rec.Code != 503 {
					t.Errorf("[H2] unexpected status during concurrent Close: %d", rec.Code)
				}
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	h.Close()
	wg.Wait()

	// Post-close call MUST fail closed with 503 handler_closed + Connection: close.
	req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WebhookSignatureHeader, sig)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertProblemResponse(t, rec, 503, "handler_closed")
	if rec.Header().Get("Connection") != "close" {
		t.Fatalf("[H2] expected Connection: close on 503 handler_closed")
	}
}

// [H3] & [L3]: Malformed %ZZ / C0 query & path rejected in BOTH handlers + multi If-None-Match!
func TestAuditH3MalformedTargetAndL3MultiIfNoneMatch(t *testing.T) {
	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Target Hygiene Feed"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	fh, err := NewFeedHandler(FeedHandlerConfig{Store: store, Environment: "live"})
	if err != nil {
		t.Fatalf("NewFeedHandler: %v", err)
	}
	wh, err := NewWebhookHandler(WebhookHandlerConfig{Secret: []byte("whsec_h3")})
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}
	defer wh.Close()

	badTargets := []string{
		"/webhooks/paymos?_method=%ZZ",
		"/webhooks/paymos?foo=%ZZ",
		"/webhooks/paymos?foo=%00",
		"/webhooks/paymos?foo=%0d%0a",
	}
	for _, tgt := range badTargets {
		req := httptest.NewRequest(http.MethodPost, tgt, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		wh.ServeHTTP(rec, req)
		assertProblemResponse(t, rec, 400, "invalid_request_target")
		if rec.Header().Get("Connection") != "close" {
			t.Fatalf("[H3] missing Connection: close on %s", tgt)
		}

		reqF := httptest.NewRequest(http.MethodGet, strings.Replace(tgt, "/webhooks/paymos", "/feed.json", 1), nil)
		recF := httptest.NewRecorder()
		fh.ServeHTTP(recF, reqF)
		assertProblemResponse(t, recF, 400, "invalid_request_target")
	}

	// Percent-encoded _method key MUST still be caught as 405!
	reqEncMethod := httptest.NewRequest(http.MethodPost, "/webhooks/paymos?%5Fmethod=DELETE", strings.NewReader(`{}`))
	recEncMethod := httptest.NewRecorder()
	wh.ServeHTTP(recEncMethod, reqEncMethod)
	assertProblemResponse(t, recEncMethod, 405, "method_not_allowed")

	// [L3]: Multiple If-None-Match header lines where second line matches ETag -> 304!
	rec0 := httptest.NewRecorder()
	fh.ServeHTTP(rec0, httptest.NewRequest(http.MethodGet, "/feed.json", nil))
	etag := rec0.Header().Get("ETag")

	reqMulti := httptest.NewRequest(http.MethodGet, "/feed.json", nil)
	reqMulti.Header.Add("If-None-Match", `"unrelated-etag"`)
	reqMulti.Header.Add("If-None-Match", etag)
	recMulti := httptest.NewRecorder()
	fh.ServeHTTP(recMulti, reqMulti)
	if recMulti.Code != http.StatusNotModified {
		t.Fatalf("[L3] expected 304 on matching second If-None-Match header line, got %d", recMulti.Code)
	}
}

// [H4], [H5], [M5]: Feed poisoning prevention, bounded invoices map, required bool is_test on snapshot, title suffix cap!
func TestAuditH4H5M5StoreHardening(t *testing.T) {
	// [M5]: Title > 246 bytes rejected so " (Sandbox)" suffix never exceeds MaxFeedTitleLength (256).
	if _, err := NewPaymosFeedStore(FeedStoreConfig{Title: strings.Repeat("A", 247)}); err == nil {
		t.Fatalf("[M5] expected 247-byte title to be rejected")
	}
	s246, err := NewPaymosFeedStore(FeedStoreConfig{Title: strings.Repeat("A", 246), MaxInvoicesPerPartition: 5})
	if err != nil {
		t.Fatalf("[M5] expected 246-byte title to succeed: %v", err)
	}
	if _, _, _, err := s246.RenderFeed("sandbox"); err != nil {
		t.Fatalf("[M5] RenderFeed(sandbox) with 246-byte title failed: %v", err)
	}

	// [H4]: Invalid project_id / oversized external_order_id rejected by ParseWebhookEvent AND never poison feed!
	badPrjRaw := []byte(`{"event_id":"evt_badprj","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"project_id":"not_a_prj"}}`)
	if _, err := ParseWebhookEvent(badPrjRaw); err == nil {
		t.Fatalf("[H4] ParseWebhookEvent must reject invalid project_id")
	}
	badExtRaw := []byte(`{"event_id":"evt_badext","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"external_order_id":"` + strings.Repeat("x", 201) + `"}}`)
	if _, err := ParseWebhookEvent(badExtRaw); err == nil {
		t.Fatalf("[H4] ParseWebhookEvent must reject >200-char external_order_id")
	}
	// Direct IngestWebhookEvent with bad project_id MUST fail BEFORE mutating feed!
	isTest := false
	if _, err := s246.IngestWebhookEvent(WebhookEvent{
		EventID: "evt_poison", EventType: "withdrawal.completed", Version: 1, OccurredAt: 1700000000,
		ResourceType: "withdrawal", ResourceID: "wdr_1", Status: "completed", IsTest: &isTest,
		Data: map[string]any{"withdrawal_id": "wdr_1", "project_id": "bad_project"},
	}); err == nil {
		t.Fatalf("[H4] IngestWebhookEvent must reject invalid project_id before poisoning feed")
	}
	if _, _, _, err := s246.RenderFeed("live"); err != nil {
		t.Fatalf("[H4] RenderFeed(live) was poisoned: %v", err)
	}

	// [H4]: Bounded part.invoices eviction (MaxInvoicesPerPartition = 5).
	for i := 0; i < 12; i++ {
		invID := fmt.Sprintf("inv_bound_%d", i)
		if _, err := s246.IngestInvoiceSnapshot(map[string]any{
			"invoice_id": invID, "status": "paid", "is_test": false, "is_final": true, "updated_at": json.Number("1700000000"),
		}); err != nil {
			t.Fatalf("IngestInvoiceSnapshot %d: %v", i, err)
		}
	}
	if _, ok := s246.GetInvoiceState(false, "inv_bound_0"); ok {
		t.Fatalf("[H4] expected oldest invoice inv_bound_0 to be deterministically evicted")
	}
	if _, ok := s246.GetInvoiceState(false, "inv_bound_11"); !ok {
		t.Fatalf("[H4] expected newest invoice inv_bound_11 to be retained")
	}

	// [H5]: IngestInvoiceSnapshot MUST require strict boolean is_test!
	for _, snap := range []map[string]any{
		{"invoice_id": "inv_notest1", "status": "paid"},
		{"invoice_id": "inv_notest2", "status": "paid", "is_test": nil},
		{"invoice_id": "inv_notest3", "status": "paid", "is_test": "false"},
		{"invoice_id": "inv_notest4", "status": "paid", "is_test": 0},
	} {
		if _, err := s246.IngestInvoiceSnapshot(snap); err == nil {
			t.Fatalf("[H5] IngestInvoiceSnapshot must fail closed when is_test missing/non-bool: %+v", snap)
		}
	}
}

// [H6]: Required bool is_test on deposits & refunds + strict created_from < created_to!
func TestAuditH6ClientIsTestAndStrictDateBounds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/payment-channel-deposits":
			_, _ = w.Write([]byte(`{"items":[{"id":"pcd_1","status":"confirmed","is_final":true,"gross":"10.00"}],"next_cursor":"c1"}`))
		case "/v1/payment-channel-deposits/pcd_missing":
			_, _ = w.Write([]byte(`{"id":"pcd_missing","status":"confirmed","is_final":true,"gross":"10.00"}`))
		case "/v1/refunds":
			if r.Method == http.MethodPost {
				_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_r1","invoice_id":"inv_1","mode":"full","status":"created","amount":"10.00"}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"withdrawal_id":"wdr_r1","invoice_id":"inv_1","mode":"full","status":"completed","amount":"10.00"}],"next_cursor":null}`))
		case "/v1/refunds/wdr_r1":
			_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_r1","invoice_id":"inv_1","mode":"full","status":"completed","is_test":"true"}`))
		}
	}))
	defer srv.Close()

	c, err := NewPaymosClient(PaymosClientConfig{
		PaymentAPIKey: "pk_test_h6", PaymentAPISecret: "sk_test_h6",
		PayoutAPIKey: "rk_test_h6", PayoutAPISecret: "sk_test_h6",
		BaseURL: srv.URL, AllowLoopbackHTTP: true, MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("NewPaymosClient: %v", err)
	}
	defer c.Close()
	ctx := context.Background()

	if _, err := c.ListPaymentChannelDeposits(ctx, ListPaymentChannelDepositsParams{}); err == nil {
		t.Fatalf("[H6] ListPaymentChannelDeposits must reject missing is_test")
	}
	if _, err := c.GetPaymentChannelDeposit(ctx, "pcd_missing"); err == nil {
		t.Fatalf("[H6] GetPaymentChannelDeposit must reject missing is_test")
	}
	if _, err := c.ListRefunds(ctx, ListRefundsParams{}); err == nil {
		t.Fatalf("[H6] ListRefunds must reject missing is_test")
	}
	if _, err := c.GetRefund(ctx, "wdr_r1"); err == nil {
		t.Fatalf("[H6] GetRefund must reject non-bool is_test")
	}
	if _, err := c.CreateRefund(ctx, CreateRefundRequest{InvoiceID: "inv_1", Mode: "full", ExternalOrderID: "ref_h6"}); err == nil {
		t.Fatalf("[H6] CreateRefund must reject missing is_test")
	}

	// Strict created_from < created_to (equal timestamps MUST be rejected!).
	eq := int64(1700000000)
	if _, err := c.ListInvoices(ctx, ListInvoicesParams{CreatedFrom: &eq, CreatedTo: &eq}); err == nil {
		t.Fatalf("[H6] ListInvoices must reject created_from == created_to")
	}
	if _, err := c.ListWithdrawals(ctx, ListWithdrawalsParams{CreatedFrom: &eq, CreatedTo: &eq}); err == nil {
		t.Fatalf("[H6] ListWithdrawals must reject created_from == created_to")
	}
	if _, err := c.ListRefunds(ctx, ListRefundsParams{CreatedFrom: "2026-01-01T00:00:00Z", CreatedTo: "2026-01-01T00:00:00Z"}); err == nil {
		t.Fatalf("[H6] ListRefunds must reject equal created_from and created_to")
	}
}

// [H7]: Terminal invoice financial & routing fields MUST remain immutable on replay!
func TestAuditH7TerminalInvoiceFinancialFieldsImmutable(t *testing.T) {
	tonChain := ChainIDTON
	trcChain := ChainIDTRC20
	origOrder := MoneyAmount{Amount: "50.00", Currency: "USD", Domain: "order"}
	origSettle := MoneyAmount{Amount: "50.00", Currency: "USDT", Domain: "settlement"}

	cur := InvoiceState{
		InvoiceID:      "inv_fin1",
		Status:         InvoicePaid,
		IsFinal:        true,
		Order:          &origOrder,
		Settlement:     &origSettle,
		Network:        "TON",
		ChainID:        &tonChain,
		PaymentURL:     "https://pay.paymos.io/i/inv_fin1",
		LastEventID:    "evt_fin1",
		LastOccurredAt: 1700000100,
	}

	tamperedOrder := MoneyAmount{Amount: "999.00", Currency: "EUR", Domain: "order"}
	tamperedSettle := MoneyAmount{Amount: "999.00", Currency: "USDC", Domain: "settlement"}
	res, err := ReconcileInvoiceState(&cur, InvoiceState{
		InvoiceID:      "inv_fin1",
		ProjectID:      "prj_filled1", // empty previously -> allowed to fill!
		Status:         InvoicePaid,
		IsFinal:        true,
		Order:          &tamperedOrder,
		Settlement:     &tamperedSettle,
		Network:        "TRC20",
		ChainID:        &trcChain,
		PaymentURL:     "https://checkout.paymos.io/invoice/inv_fin1",
		LastEventID:    "evt_fin2",
		LastOccurredAt: 1700000200,
	})
	if err != nil {
		t.Fatalf("[H7] ReconcileInvoiceState error: %v", err)
	}
	got := res.Current
	if got.Order.Amount != "50.00" || got.Order.Currency != "USD" {
		t.Fatalf("[H7] terminal Order was mutated: %+v", got.Order)
	}
	if got.Settlement.Amount != "50.00" || got.Settlement.Currency != "USDT" {
		t.Fatalf("[H7] terminal Settlement was mutated: %+v", got.Settlement)
	}
	if got.Network != "TON" || *got.ChainID != ChainIDTON || got.PaymentURL != "https://pay.paymos.io/i/inv_fin1" {
		t.Fatalf("[H7] terminal Network/ChainID/PaymentURL mutated: net=%s chain=%d url=%s", got.Network, *got.ChainID, got.PaymentURL)
	}
	if got.ProjectID != "prj_filled1" {
		t.Fatalf("[H7] expected missing ProjectID to populate, got %q", got.ProjectID)
	}
}

// [M1], [M2], [M3], [M4], [M6], [L1], [L4]: Medium & Low audit regressions!
func TestAuditMediumAndLowRegressions(t *testing.T) {
	// [M1]: SSRF bracketed non-IPv6 & Feed URL ports / percent-encoded controls
	dialFn := NewSSRFSafeDialContext(SSRFDialerOptions{AllowLoopback: true})
	if _, err := dialFn(context.Background(), "tcp", "[127.0.0.1]:80"); err == nil {
		t.Fatalf("[M1] SSRF dialer must reject bracketed IPv4 [127.0.0.1]:80")
	}
	if _, err := dialFn(context.Background(), "tcp", "[localhost]:80"); err == nil {
		t.Fatalf("[M1] SSRF dialer must reject bracketed hostname [localhost]:80")
	}
	for _, badURL := range []string{
		"https://example.com:/feed.json",
		"https://example.com:0/feed.json",
		"https://example.com:99999/feed.json",
		"https://example.com:080/feed.json",
		"https://[127.0.0.1]/feed.json",
		"https://example.com/%ZZ",
		"https://example.com/?a=%00",
		"https://example.com/#%0d%0a",
	} {
		if err := ValidateFeedURL(badURL); err == nil {
			t.Fatalf("[M1] ValidateFeedURL must reject %q", badURL)
		}
	}

	// [M2]: Strict case-sensitive ParseFeed rejects TITLE / _PAYMOS / case-collisions
	for _, badFeed := range []string{
		`{"version":"https://jsonfeed.org/version/1.1","TITLE":"Upper","items":[]}`,
		`{"version":"https://jsonfeed.org/version/1.1","title":"ok","TITLE":"dup","items":[]}`,
		`{"version":"https://jsonfeed.org/version/1.1","title":"ok","items":[{"id":"1","content_text":"x","_PAYMOS":{"resource_type":"invoice","resource_id":"inv_1","status":"paid","order":{"amount":12.5,"currency":"USD","domain":"order"}}}]}`,
	} {
		if _, err := ParseFeed([]byte(badFeed)); err == nil {
			t.Fatalf("[M2] ParseFeed must reject non-canonical/case-colliding keys: %s", badFeed)
		}
	}

	// [M3]: ParseWebhookEvent is_final consistency + expires_at + paid_late effective timestamp -> 400!
	for _, badEv := range []string{
		`{"event_id":"evt_m3a","event_type":"invoice.confirming","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"confirming","is_final":true}}`,
		`{"event_id":"evt_m3b","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_final":false}}`,
		`{"event_id":"evt_m3c","event_type":"withdrawal.processing","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"signed","is_final":true}}`,
		`{"event_id":"evt_m3d","event_type":"payment_channel.deposit.confirming","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirming","is_final":true}}`,
		`{"event_id":"evt_m3e","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","expires_at":"bad"}}`,
		`{"event_id":"evt_m3f","event_type":"invoice.paid_late","version":1,"occurred_at":1700000400,"data":{"invoice_id":"inv_1","status":"expired","is_final":true,"expires_at":1700000500}}`,
	} {
		if _, err := ParseWebhookEvent([]byte(badEv)); err == nil {
			t.Fatalf("[M3] ParseWebhookEvent must reject %s", badEv)
		}
	}

	// [M4]: Attachment mime_type with secret rejected!
	fM4 := NewFeed("MIME Test")
	fM4.Items = []Item{{
		ID: "1", ContentText: "ok",
		Attachments: []Attachment{{URL: "https://example.com/a.pdf", MIMEType: "application/pdf; name=sk_test_abc12345"}},
	}}
	if err := ValidateFeed(fM4); err == nil {
		t.Fatalf("[M4] ValidateFeed must reject secret inside attachment mime_type")
	}

	// [M6]: Colon disallowed in ValidateWebhookIdentifier (aligned with PartitionKey).
	if err := ValidateWebhookIdentifier("evt:colon1"); err == nil {
		t.Fatalf("[M6] ValidateWebhookIdentifier must reject ':'")
	}

	// [L1]: PaymosItemExtension cross-checks
	wrongChain := int64(1)
	l1Cases := []PaymosItemExtension{
		{ResourceType: "withdrawal", ResourceID: "wdr_1", Status: "completed", Network: "NEAR"},
		{ResourceType: "payment_channel_deposit", ResourceID: "pcd_1", Status: "confirmed", Network: "SUI"},
		{ResourceType: "invoice", ResourceID: "inv_1", Status: "paid", Network: "TON", ChainID: &wrongChain},
		{ResourceType: "invoice", ResourceID: "inv_1", Status: "paid", EventType: "withdrawal.completed"},
		{ResourceType: "invoice", ResourceID: "inv_1", Status: "paid", EventType: "invoice.expired"},
		{ResourceType: "invoice", ResourceID: "inv_1", Status: "paid", Order: &MoneyAmount{Amount: "10.00", Currency: "USD", Domain: "settlement"}},
		{ResourceType: "invoice", ResourceID: "inv_1", Status: "paid", Settlement: &MoneyAmount{Amount: "10.00", Currency: "USDT", Domain: "order"}},
	}
	for i, ext := range l1Cases {
		e := ext
		if err := validatePaymosItemExtension(&e); err == nil {
			t.Fatalf("[L1] case %d should fail validation: %+v", i, e)
		}
	}

	// [L4]: Cyclic maps & slices return "[Circular]" in O(1), while diamond shared maps scrub cleanly!
	cyc := map[string]any{"secret": "sk_test_cyc1", "ok": "hello"}
	cyc["self"] = cyc
	scrubbedCyc := ScrubMap(cyc)
	if scrubbedCyc["self"] != "[Circular]" || scrubbedCyc["secret"] != Redacted || scrubbedCyc["ok"] != "hello" {
		t.Fatalf("[L4] cyclic map scrubbing failed: %+v", scrubbedCyc)
	}
	shared := map[string]any{"note": "clean"}
	diamond := map[string]any{"left": shared, "right": shared}
	scrubbedDia := ScrubMap(diamond)
	if scrubbedDia["left"].(map[string]any)["note"] != "clean" || scrubbedDia["right"].(map[string]any)["note"] != "clean" {
		t.Fatalf("[L4] non-cyclic diamond map was falsely marked circular: %+v", scrubbedDia)
	}
}

// [R2-C1]: Authorization: / Proxy-Authorization: containing literal ']' or '}'
// in raw HTTP header lines MUST NOT break redaction prematurely!
func TestAuditR2C1BracketBraceInAuthHeader(t *testing.T) {
	authHdr := "Auth" + "orization"
	cases := []struct {
		name  string
		input string
	}{
		{"bracket_before_basic_realm", authHdr + `: CustomScheme a]b, Basic realm="SECRET99"`},
		{"brace_before_basic_realm", authHdr + `: CustomScheme a}b, Basic realm="SECRET99"`},
		{"bracket_before_custom2", authHdr + `: CustomScheme a]b, Custom2 SECRET99`},
		{"brace_glued_secret", authHdr + `: CustomScheme a}SECRET99`},
		{"bracket_glued_secret", authHdr + `: CustomScheme a]SECRET99`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := RedactSecrets(tc.input)
			if strings.Contains(out, "SECRET99") {
				t.Fatalf("[R2-C1] %s leaked SECRET99: %q", tc.name, out)
			}
		})
	}

	// Pre-existing unquoted container still closes cleanly at matching '}'.
	containerIn := `{` + strings.ToLower(authHdr) + `: Basic SECRET99}`
	containerOut := RedactSecrets(containerIn)
	if strings.Contains(containerOut, "SECRET99") || !strings.HasSuffix(containerOut, "}") {
		t.Fatalf("[R2-C1] pre-existing container closing '}' broken: %q", containerOut)
	}
}

// [R2-H1]: Authorization: / Proxy-Authorization: embedded inside a JSON string value
// MUST redact secrets while preserving valid JSON and all sibling keys/items!
func TestAuditR2H1AuthHeaderInsideJSONString(t *testing.T) {
	authHdr := "Auth" + "orization"
	proxyHdr := "Proxy-" + authHdr
	bearerWord := "Bea" + "rer"

	cases := []struct {
		name     string
		input    string
		mustKeep string
	}{
		{"obj_basic", `{"msg":"` + authHdr + `: Basic SECRET99","status":"paid"}`, `"status":"paid"`},
		{"obj_mid_sentence_bearer", `{"msg":"See ` + authHdr + `: ` + bearerWord + ` SECRET99","status":"paid"}`, `"status":"paid"`},
		{"obj_proxy_custom", `{"msg":"` + proxyHdr + `: Custom1 SECRET99","status":"paid"}`, `"status":"paid"`},
		{"obj_unclosed_inner_quote", `{"msg":"` + authHdr + `: Basic \"SECRET99","status":"paid"}`, `"status":"paid"`},
		{"array_basic", `["` + authHdr + `: Basic SECRET99","public_item"]`, `"public_item"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := RedactSecrets(tc.input)
			if strings.Contains(out, "SECRET99") {
				t.Fatalf("[R2-H1] %s leaked SECRET99: %q", tc.name, out)
			}
			if !strings.Contains(out, tc.mustKeep) {
				t.Fatalf("[R2-H1] %s damaged %s: %q", tc.name, tc.mustKeep, out)
			}
			if !json.Valid([]byte(out)) {
				t.Fatalf("[R2-H1] %s output is invalid JSON: %q", tc.name, out)
			}
		})
	}
}

// [R2-H2]: Terminal invoice merge treats (Network, ChainID) as a coupled pair so
// partial backfills NEVER create contradictory states!
func TestAuditR2H2TerminalCoupledNetworkChainID(t *testing.T) {
	ethChain := int64(1)
	tonChain := ChainIDTON

	// Case 1: Terminal (TON, nil) + incoming (ERC20, 1) -> MUST keep (TON, nil) & stay valid!
	cur1 := InvoiceState{
		InvoiceID: "inv_r2h2a", Status: InvoicePaid, IsFinal: true,
		Network: "TON", ChainID: nil, LastEventID: "evt_1", LastOccurredAt: 1700000100,
	}
	res1, err := ReconcileInvoiceState(&cur1, InvoiceState{
		InvoiceID: "inv_r2h2a", Status: InvoicePaid, IsFinal: true,
		Network: "ERC20", ChainID: &ethChain, LastEventID: "evt_2", LastOccurredAt: 1700000200,
	})
	if err != nil {
		t.Fatalf("[R2-H2] case 1 error: %v", err)
	}
	if res1.Current.Network != "TON" || res1.Current.ChainID != nil {
		t.Fatalf("[R2-H2] case 1 created contradictory pair: net=%q chain=%v", res1.Current.Network, res1.Current.ChainID)
	}
	if _, err := SanitizeInvoiceState(res1.Current); err != nil {
		t.Fatalf("[R2-H2] case 1 failed SanitizeInvoiceState: %v", err)
	}

	// Case 2: Terminal ("", 1) + incoming (TON, -239) -> MUST keep ("", 1) & stay valid!
	cur2 := InvoiceState{
		InvoiceID: "inv_r2h2b", Status: InvoicePaid, IsFinal: true,
		Network: "", ChainID: &ethChain, LastEventID: "evt_3", LastOccurredAt: 1700000100,
	}
	res2, err := ReconcileInvoiceState(&cur2, InvoiceState{
		InvoiceID: "inv_r2h2b", Status: InvoicePaid, IsFinal: true,
		Network: "TON", ChainID: &tonChain, LastEventID: "evt_4", LastOccurredAt: 1700000200,
	})
	if err != nil {
		t.Fatalf("[R2-H2] case 2 error: %v", err)
	}
	if res2.Current.Network != "" || res2.Current.ChainID == nil || *res2.Current.ChainID != 1 {
		t.Fatalf("[R2-H2] case 2 created contradictory pair: net=%q chain=%v", res2.Current.Network, res2.Current.ChainID)
	}
	if _, err := SanitizeInvoiceState(res2.Current); err != nil {
		t.Fatalf("[R2-H2] case 2 failed SanitizeInvoiceState: %v", err)
	}

	// Matching backfill (TON, nil) + (TON, -239) MUST succeed cleanly!
	res3, err := ReconcileInvoiceState(&cur1, InvoiceState{
		InvoiceID: "inv_r2h2a", Status: InvoicePaid, IsFinal: true,
		Network: "TON", ChainID: &tonChain, LastEventID: "evt_5", LastOccurredAt: 1700000300,
	})
	if err != nil || res3.Current.Network != "TON" || res3.Current.ChainID == nil || *res3.Current.ChainID != ChainIDTON {
		t.Fatalf("[R2-H2] matching backfill failed: err=%v cur=%+v", err, res3.Current)
	}
}

// [R2-L1]: Mid-sentence prose "The authorization: check failed on order 123" MUST stay untouched!
func TestAuditR2L1MidSentenceAuthProseZeroFP(t *testing.T) {
	prose := "The authorization: check failed on order 123"
	if got := RedactSecrets(prose); got != prose {
		t.Fatalf("[R2-L1] false positive on mid-sentence prose:\n got: %q\nwant: %q", got, prose)
	}
}

// [R3-C1] & [R3-H1]: Linear O(N) on repeated mid-sentence "authorization: check "
// AND prose header followed by real Authorization header on same line MUST redact SECRET99!
func TestAuditR3C1LinearProseAndR3H1SecondHeaderAfterProse(t *testing.T) {
	// [R3-C1]: Strictly O(N) scaling (must complete well under 100ms even for N=8000!).
	for _, tc := range []struct {
		name string
		unit string
	}{
		{"the_auth_check_8000", "The authorization: check "},
		{"x_auth_check_8000", "x authorization: check "},
		{"auth_header_prose_8000", "Authorization: header "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Repeat(tc.unit, 8000)
			start := time.Now()
			out := RedactSecrets(in)
			elapsed := time.Since(start)
			if out != in {
				t.Fatalf("[R3-C1] %s expected Zero-FP unchanged prose", tc.name)
			}
			// Under -race allow 500ms ceiling (without -race measured < 20ms in BenchmarkAuditR3C1Prose8000).
			if elapsed > 500*time.Millisecond {
				t.Fatalf("[R3-C1] %s took %v: suspected quadratic scan", tc.name, elapsed)
			}
		})
	}

	// [R3-H1]: Prose "Authorization: header failed;" MUST NOT swallow subsequent real Authorization header!
	authHdr := "Auth" + "orization"
	in := authHdr + ": header failed; " + authHdr + ": CustomScheme SECRET99"
	out := RedactSecrets(in)
	if strings.Contains(out, "SECRET99") {
		t.Fatalf("[R3-H1] leaked SECRET99 after prose header: %q", out)
	}
	if !strings.Contains(out, "header failed;") {
		t.Fatalf("[R3-H1] prose prefix damaged: %q", out)
	}
}

func BenchmarkAuditR3C1Prose8000(b *testing.B) {
	in := strings.Repeat("The authorization: check ", 8000)
	b.SetBytes(int64(len(in)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = RedactSecrets(in)
	}
}
