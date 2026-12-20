package paymosjsonfeed

import (
	"bytes"
	"encoding/json"
	"errors"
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

type spyReadCloser struct {
	readCalled bool
	r          io.Reader
}

func (s *spyReadCloser) Read(p []byte) (int, error) {
	s.readCalled = true
	return s.r.Read(p)
}
func (s *spyReadCloser) Close() error { return nil }

func TestWebhookHandlerDefenseInDepthOrdering(t *testing.T) {
	primary := []byte("whsec_prim1")
	secondary := []byte("whsec_sec2")
	now := time.Unix(1700000000, 0)
	liveOnly := false

	feedStore, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Handler Feed"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	replay := NewReplayStore(ReplayStoreConfig{
		MaxEntries:   2,
		InFlightTTL:  10 * time.Second,
		ProcessedTTL: time.Hour,
		Now:          func() time.Time { return now },
	})

	h, err := NewWebhookHandler(WebhookHandlerConfig{
		Secret:          primary,
		SecondarySecret: secondary,
		ReplayStore:     replay,
		FeedStore:       feedStore,
		ExpectedIsTest:  &liveOnly,
		MaxPayloadBytes: 1024,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}
	defer h.Close()

	// 1. 405 MUST fire BEFORE 413 and 415, and MUST NOT read body.
	{
		spy := &spyReadCloser{r: strings.NewReader(`{}`)}
		req := httptest.NewRequest(http.MethodGet, "/webhooks/paymos", spy)
		req.ContentLength = 999999
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST" || spy.readCalled {
			t.Fatalf("405 precedence failed: code=%d allow=%q read=%v", rec.Code, rec.Header().Get("Allow"), spy.readCalled)
		}
		assertProblemResponse(t, rec, 405, "method_not_allowed")
	}

	// 1b. Method override header and _method query MUST return 405.
	{
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(`{}`))
		req.Header.Set("X-HTTP-Method-Override", "DELETE")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assertProblemResponse(t, rec, 405, "method_not_allowed")

		req2 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos?_method=PUT", strings.NewReader(`{}`))
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		assertProblemResponse(t, rec2, 405, "method_not_allowed")
	}

	// 2. 413 MUST fire BEFORE 415 and BEFORE reading body.
	{
		spy := &spyReadCloser{r: bytes.NewReader(make([]byte, 2048))}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", spy)
		req.ContentLength = 2048
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge || spy.readCalled {
			t.Fatalf("413 precedence failed: code=%d read=%v", rec.Code, spy.readCalled)
		}
		assertProblemResponse(t, rec, 413, "payload_too_large")
	}

	// 3. 415 MUST reject compressed Content-Encoding AND non-JSON Content-Type BEFORE reading body.
	{
		spy := &spyReadCloser{r: strings.NewReader(`{}`)}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", spy)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType || spy.readCalled {
			t.Fatalf("415 Content-Encoding failed: code=%d read=%v", rec.Code, spy.readCalled)
		}
		assertProblemResponse(t, rec, 415, "unsupported_content_encoding")

		spy2 := &spyReadCloser{r: strings.NewReader(`{}`)}
		req2 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", spy2)
		req2.Header.Set("Content-Type", "text/plain")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusUnsupportedMediaType || spy2.readCalled {
			t.Fatalf("415 Content-Type failed: code=%d read=%v", rec2.Code, spy2.readCalled)
		}
		assertProblemResponse(t, rec2, 415, "unsupported_media_type")
	}

	// 4. Forbidden signature alias & duplicate signature header -> 400.
	{
		alias := ForbiddenWebhookSignatureAliases()[0]
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(alias, "t=1700000000,v1=abcd")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assertProblemResponse(t, rec, 400, "unsupported_signature_header")

		req2 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", strings.NewReader(`{}`))
		req2.Header.Set("Content-Type", "application/json")
		req2.Header.Add(WebhookSignatureHeader, "t=1700000000,v1="+strings.Repeat("a", 64))
		req2.Header.Add(WebhookSignatureHeader, "t=1700000000,v1="+strings.Repeat("b", 64))
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		assertProblemResponse(t, rec2, 400, "duplicate_signature_header")
	}

	// 5. Dual-secret rotation: primary AND secondary both succeed; replay returns 200 already_processed.
	body1 := []byte(`{"event_id":"evt_rot1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot1","status":"paid","is_test":false}}`)
	sig1, _ := BuildWebhookSignatureHeader(string(primary), 1700000000, body1)
	req1 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body1))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set(WebhookSignatureHeader, sig1)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), `"accepted"`) {
		t.Fatalf("primary webhook failed: code=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// Idempotent replay of evt_rot1 -> 200 already_processed.
	req1Dup := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body1))
	req1Dup.Header.Set("Content-Type", "application/json")
	req1Dup.Header.Set(WebhookSignatureHeader, sig1)
	rec1Dup := httptest.NewRecorder()
	h.ServeHTTP(rec1Dup, req1Dup)
	if rec1Dup.Code != http.StatusOK || !strings.Contains(rec1Dup.Body.String(), `"already_processed"`) {
		t.Fatalf("replay ack failed: code=%d body=%s", rec1Dup.Code, rec1Dup.Body.String())
	}

	// Secondary secret accepted on evt_rot2.
	body2 := []byte(`{"event_id":"evt_rot2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot2","status":"paid","is_test":false}}`)
	sig2, _ := BuildWebhookSignatureHeader(string(secondary), 1700000000, body2)
	req2 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(WebhookSignatureHeader, sig2)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"accepted"`) {
		t.Fatalf("secondary webhook failed: code=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 6. ReplayStore is now at 2/2 capacity -> evt_rot3 MUST return 503 with Retry-After!
	body3 := []byte(`{"event_id":"evt_rot3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot3","status":"paid","is_test":false}}`)
	sig3, _ := BuildWebhookSignatureHeader(string(primary), 1700000000, body3)
	req3 := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body3))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set(WebhookSignatureHeader, sig3)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected Retry-After: 5 on 503, got %q", rec3.Header().Get("Retry-After"))
	}
	assertProblemResponse(t, rec3, 503, "replay_store_saturated")

	// 7. Environment mismatch (sandbox event to live-only handler) -> 403!
	bodySbx := []byte(`{"event_id":"evt_sbx1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_sbx1","status":"paid","is_test":true}}`)
	sigSbx, _ := BuildWebhookSignatureHeader(string(primary), 1700000000, bodySbx)
	reqSbx := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(bodySbx))
	reqSbx.Header.Set("Content-Type", "application/json")
	reqSbx.Header.Set(WebhookSignatureHeader, sigSbx)
	recSbx := httptest.NewRecorder()
	h.ServeHTTP(recSbx, reqSbx)
	assertProblemResponse(t, recSbx, 403, "environment_mismatch")
}

func TestWebhookHandlerCallbackFailureReleasesLeaseAndInFlight409(t *testing.T) {
	secret := []byte("whsec_cb1")
	now := time.Unix(1700000000, 0)
	started := make(chan struct{})
	release := make(chan struct{})
	failFirst := true

	h, err := NewWebhookHandler(WebhookHandlerConfig{
		Secret: secret,
		Now:    func() time.Time { return now },
		OnEvent: func(ev WebhookEvent, _ FeedIngestResult) error {
			if failFirst {
				close(started)
				<-release
				return errors.New("transient downstream db failure with secret sk_test_abc12345")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewWebhookHandler: %v", err)
	}
	defer h.Close()

	body := []byte(`{"event_id":"evt_cb1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_cb1","status":"paid","is_test":false}}`)
	sig, _ := BuildWebhookSignatureHeader(string(secret), 1700000000, body)

	var wg sync.WaitGroup
	wg.Add(1)
	rec1 := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(WebhookSignatureHeader, sig)
		h.ServeHTTP(rec1, req)
	}()

	<-started
	// Concurrent duplicate while in-flight -> 409 Conflict!
	reqDup := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.Header.Set(WebhookSignatureHeader, sig)
	recDup := httptest.NewRecorder()
	h.ServeHTTP(recDup, reqDup)
	assertProblemResponse(t, recDup, 409, "event_in_flight")

	close(release)
	wg.Wait()
	// First attempt failed -> 500 with static safe detail (NO secret leaked!) AND lease released.
	assertProblemResponse(t, rec1, 500, "webhook_processing_failed")
	if strings.Contains(rec1.Body.String(), "sk_test_") || strings.Contains(rec1.Body.String(), "transient downstream") {
		t.Fatalf("internal error or secret leaked in 500 response: %s", rec1.Body.String())
	}

	// Retry after transient failure MUST succeed because lease was released!
	failFirst = false
	reqRetry := httptest.NewRequest(http.MethodPost, "/webhooks/paymos", bytes.NewReader(body))
	reqRetry.Header.Set("Content-Type", "application/json")
	reqRetry.Header.Set(WebhookSignatureHeader, sig)
	recRetry := httptest.NewRecorder()
	h.ServeHTTP(recRetry, reqRetry)
	if recRetry.Code != http.StatusOK {
		t.Fatalf("retry after Release failed: code=%d body=%s", recRetry.Code, recRetry.Body.String())
	}
}

func TestWebhookHandlerLiveTCPSlowloris408(t *testing.T) {
	secret := []byte("whsec_slow1")
	h, err := NewWebhookHandler(WebhookHandlerConfig{
		Secret:          secret,
		BodyReadTimeout: 150 * time.Millisecond,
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

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}
	defer conn.Close()

	// Send complete HTTP headers claiming 200 bytes, send only 5 bytes, then stall!
	rawReq := fmt.Sprintf(
		"POST /webhooks/paymos HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n%s: t=1700000000,v1=%s\r\nContent-Length: 200\r\n\r\n{\"ev",
		ln.Addr().String(),
		WebhookSignatureHeader,
		strings.Repeat("a", 64),
	)
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBytes, err := io.ReadAll(conn)
	if err != nil && len(respBytes) == 0 {
		t.Fatalf("failed reading 408 response from Slowloris server: %v", err)
	}
	respText := string(respBytes)
	if !strings.Contains(respText, "408 Request Timeout") {
		t.Fatalf("expected HTTP 408 Request Timeout on Slowloris body stall, got:\n%s", respText)
	}
	if !strings.Contains(respText, ProblemMediaType) || !strings.Contains(respText, `"request_timeout"`) {
		t.Fatalf("expected RFC 9457 problem+json request_timeout body, got:\n%s", respText)
	}
}

func TestFeedHandlerHTTPHeadersETag304AndMethods(t *testing.T) {
	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Merchant Live Feed"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	isTest := false
	_, _ = store.IngestWebhookEvent(WebhookEvent{
		EventID: "evt_f1", EventType: "invoice.paid", Version: 1, OccurredAt: 1700000000,
		ResourceType: "invoice", ResourceID: "inv_f1", Status: "paid", IsTest: &isTest,
		Data: map[string]any{"invoice_id": "inv_f1", "status": "paid", "is_test": false},
	})

	fh, err := NewFeedHandler(FeedHandlerConfig{Store: store, Environment: "live"})
	if err != nil {
		t.Fatalf("NewFeedHandler: %v", err)
	}

	// GET returns 200 + application/feed+json; charset=utf-8 + strong ETag + security headers.
	rec := httptest.NewRecorder()
	fh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/feed.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /feed.json code=%d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != FeedMediaType {
		t.Fatalf("Content-Type got %q, want %q", got, FeedMediaType)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || !strings.HasPrefix(etag, `"`) {
		t.Fatalf("missing strong ETag: %q", etag)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	parsed, err := ParseFeed(rec.Body.Bytes())
	if err != nil || len(parsed.Items) != 1 {
		t.Fatalf("ParseFeed on GET /feed.json failed: err=%v", err)
	}

	// If-None-Match exact & weak W/ -> 304 Not Modified with empty body.
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag} {
		req304 := httptest.NewRequest(http.MethodGet, "/feed.json", nil)
		req304.Header.Set("If-None-Match", inm)
		rec304 := httptest.NewRecorder()
		fh.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
			t.Fatalf("If-None-Match %q failed: code=%d bodyLen=%d", inm, rec304.Code, rec304.Body.Len())
		}
	}

	// HEAD -> 200 with headers and zero body.
	recHead := httptest.NewRecorder()
	fh.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, "/feed.json", nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 || recHead.Header().Get("ETag") != etag {
		t.Fatalf("HEAD /feed.json failed: code=%d len=%d", recHead.Code, recHead.Body.Len())
	}

	// POST -> 405 with Allow: GET, HEAD.
	recPost := httptest.NewRecorder()
	fh.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/feed.json", nil))
	if recPost.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("expected Allow: GET, HEAD, got %q", recPost.Header().Get("Allow"))
	}
	assertProblemResponse(t, recPost, 405, "method_not_allowed")
}

func assertProblemResponse(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status got %d, want %d (body=%s)", rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != ProblemMediaType {
		t.Fatalf("Content-Type got %q, want %q", ct, ProblemMediaType)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store")
	}
	var p ProblemDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("invalid ProblemDetails JSON: %v", err)
	}
	if p.Status != wantStatus || p.Code != wantCode {
		t.Fatalf("ProblemDetails mismatch: got status=%d code=%q, want status=%d code=%q", p.Status, p.Code, wantStatus, wantCode)
	}
}
