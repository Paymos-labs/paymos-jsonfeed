package paymosjsonfeed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const expectedContractSHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"

func loadContractFixture(t *testing.T) ([]byte, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "contract.json"))
	if err != nil {
		t.Fatalf("read testdata/contract.json: %v", err)
	}
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(normalized)
	got := hex.EncodeToString(sum[:])
	if got != expectedContractSHA256 {
		t.Fatalf("contract.json SHA-256 mismatch: got %s, want %s", got, expectedContractSHA256)
	}
	root, err := DecodeStrictRFC8259Object(raw)
	if err != nil {
		t.Fatalf("DecodeStrictRFC8259Object(contract.json): %v", err)
	}
	return raw, root
}

func TestZeroExternalDependencies(t *testing.T) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "require ") || trimmed == "require (" || strings.HasPrefix(trimmed, "require(") {
			t.Fatalf("go.mod must have ZERO external dependencies, found: %q", trimmed)
		}
	}
}

func TestContractConformanceAll20Vectors(t *testing.T) {
	_, root := loadContractFixture(t)
	vectors := root["vectors"].(map[string]any)
	verifiedCount := 0

	// 1. post_signing
	{
		v := vectors["post_signing"].(map[string]any)
		ts, ok := parseStrictPositiveUnixTimestamp(v["timestamp"].(string))
		if !ok {
			t.Fatalf("invalid post_signing timestamp")
		}
		res, err := SignRequest(
			v["api_key"].(string),
			v["api_secret"].(string),
			ts,
			v["method"].(string),
			v["path"].(string),
			v["query"].(string),
			[]byte(v["body"].(string)),
		)
		if err != nil {
			t.Fatalf("post_signing SignRequest failed: %v", err)
		}
		if res.BodySHA256 != v["body_sha256"].(string) {
			t.Fatalf("post_signing body_sha256 got %q, want %q", res.BodySHA256, v["body_sha256"])
		}
		if res.Signature != v["signature"].(string) {
			t.Fatalf("post_signing signature got %q, want %q", res.Signature, v["signature"])
		}
		if res.Authorization != v["authorization"].(string) {
			t.Fatalf("post_signing authorization got %q, want %q", res.Authorization, v["authorization"])
		}
		verifiedCount++
	}

	// 2. post_empty_body_signing
	{
		v := vectors["post_empty_body_signing"].(map[string]any)
		ts, _ := parseStrictPositiveUnixTimestamp(v["timestamp"].(string))
		res, err := SignRequest(
			v["api_key"].(string),
			v["api_secret"].(string),
			ts,
			v["method"].(string),
			v["path"].(string),
			v["query"].(string),
			[]byte(v["body"].(string)),
		)
		if err != nil {
			t.Fatalf("post_empty_body_signing SignRequest failed: %v", err)
		}
		if res.BodySHA256 != "" {
			t.Fatalf("post_empty_body_signing body_sha256 must be empty string, got %q", res.BodySHA256)
		}
		if res.Signature != v["signature"].(string) {
			t.Fatalf("post_empty_body_signing signature got %q, want %q", res.Signature, v["signature"])
		}
		if res.Authorization != v["authorization"].(string) {
			t.Fatalf("post_empty_body_signing authorization got %q, want %q", res.Authorization, v["authorization"])
		}
		verifiedCount++
	}

	// 3. get_query_signing
	{
		v := vectors["get_query_signing"].(map[string]any)
		ts, _ := parseStrictPositiveUnixTimestamp(v["timestamp"].(string))
		res, err := SignRequest(
			v["api_key"].(string),
			v["api_secret"].(string),
			ts,
			v["method"].(string),
			v["path"].(string),
			v["query"].(string),
			[]byte(v["body"].(string)),
		)
		if err != nil {
			t.Fatalf("get_query_signing SignRequest failed: %v", err)
		}
		if res.Signature != v["signature"].(string) {
			t.Fatalf("get_query_signing signature got %q, want %q", res.Signature, v["signature"])
		}
		verifiedCount++
	}

	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Contract Conformance Feed"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}

	// 4. webhook (multi-v1 header with bad first digest + valid second digest)
	{
		v := vectors["webhook"].(map[string]any)
		secret := v["secret"].(string)
		ts, _ := StrictJSONInt64(v["timestamp"])
		now, _ := StrictJSONInt64(v["now"])
		tol, _ := StrictJSONInt64(v["tolerance_seconds"])
		rawBody := []byte(v["raw_body"].(string))
		header := v["header"].(string)
		wantSig := v["signature"].(string)

		gotSig, err := SignWebhookPayload(secret, ts, rawBody)
		if err != nil {
			t.Fatalf("webhook SignWebhookPayload: %v", err)
		}
		if gotSig != wantSig {
			t.Fatalf("webhook signature got %q, want %q", gotSig, wantSig)
		}
		ev, vr, err := ConstructWebhookEvent(rawBody, header, secret, "", now, tol)
		if err != nil || !vr.Valid {
			t.Fatalf("webhook ConstructWebhookEvent failed: err=%v vr=%+v", err, vr)
		}
		if ev.EventID != "evt_123" || ev.EventType != "invoice.paid" || ev.ResourceID != "inv_123" || ev.Status != "paid" {
			t.Fatalf("unexpected webhook event: %+v", ev)
		}
		ing, err := store.IngestWebhookEvent(ev)
		if err != nil || !ing.Accepted {
			t.Fatalf("IngestWebhookEvent(webhook) failed: err=%v ing=%+v", err, ing)
		}
		verifiedCount++
	}

	// 5..20. 16 ton_webhooks vectors (raw/friendly/v1/v2 x invoice/withdrawal/refund/channel_deposit)
	{
		ton := vectors["ton_webhooks"].(map[string]any)
		secret := ton["secret"].(string)
		now, _ := StrictJSONInt64(ton["now"])
		vecList := ton["vectors"].([]any)
		if len(vecList) != 16 {
			t.Fatalf("expected 16 ton_webhooks vectors, got %d", len(vecList))
		}
		for _, item := range vecList {
			vec := item.(map[string]any)
			name := vec["name"].(string)
			header := vec["header"].(string)
			rawBody := []byte(vec["raw_body"].(string))
			wantEventID := vec["event_id"].(string)
			wantEventType := vec["event_type"].(string)
			wantVersion, _ := StrictJSONInt64(vec["version"])

			ev, vr, err := ConstructWebhookEvent(rawBody, header, secret, "", now, DefaultWebhookToleranceSeconds)
			if err != nil || !vr.Valid {
				t.Fatalf("ton_webhooks[%s] ConstructWebhookEvent failed: err=%v vr=%+v", name, err, vr)
			}
			if ev.EventID != wantEventID || ev.EventType != wantEventType || ev.Version != wantVersion {
				t.Fatalf("ton_webhooks[%s] envelope mismatch: got (%s,%s,%d), want (%s,%s,%d)",
					name, ev.EventID, ev.EventType, ev.Version, wantEventID, wantEventType, wantVersion)
			}

			// Verify every expected nested path/value in data.
			for _, expRaw := range vec["expect"].([]any) {
				exp := expRaw.(map[string]any)
				pathSegs := exp["path"].([]any)
				var cur any = ev.Data
				for _, seg := range pathSegs {
					m, ok := cur.(map[string]any)
					if !ok {
						t.Fatalf("ton_webhooks[%s] path %v not an object", name, pathSegs)
					}
					cur = m[seg.(string)]
				}
				wantBytes, _ := json.Marshal(exp["value"])
				gotBytes, _ := json.Marshal(cur)
				if string(gotBytes) != string(wantBytes) {
					t.Fatalf("ton_webhooks[%s] path %v got %s, want %s", name, pathSegs, gotBytes, wantBytes)
				}
			}

			// Ingest into a fresh feed store per vector to ensure every single TON vector renders valid JSON Feed 1.1.
			vecStore, err := NewPaymosFeedStore(FeedStoreConfig{Title: "TON Vector " + name})
			if err != nil {
				t.Fatalf("NewPaymosFeedStore(%s): %v", name, err)
			}
			ing, err := vecStore.IngestWebhookEvent(ev)
			if err != nil || !ing.Accepted {
				t.Fatalf("ton_webhooks[%s] IngestWebhookEvent failed: err=%v ing=%+v", name, err, ing)
			}
			feed, feedBytes, etag, err := vecStore.RenderFeed("live")
			if err != nil || len(feed.Items) != 1 || etag == "" {
				t.Fatalf("ton_webhooks[%s] RenderFeed failed: err=%v items=%d etag=%q", name, err, len(feed.Items), etag)
			}
			reparsed, err := ParseFeed(feedBytes)
			if err != nil || len(reparsed.Items) != 1 {
				t.Fatalf("ton_webhooks[%s] ParseFeed round-trip failed: err=%v", name, err)
			}
			verifiedCount++
		}
	}

	if verifiedCount != 20 {
		t.Fatalf("expected 20 verified contract vectors, got %d", verifiedCount)
	}
}

func TestContractProblemDetailsAndInvoiceFixtures(t *testing.T) {
	_, root := loadContractFixture(t)
	vectors := root["vectors"].(map[string]any)

	// Problem details fixtures (flat & multi).
	pd := vectors["problem_details"].(map[string]any)
	for _, key := range []string{"flat", "multi"} {
		rawBytes, _ := json.Marshal(pd[key])
		var parsed ProblemDetails
		if err := json.Unmarshal(rawBytes, &parsed); err != nil {
			t.Fatalf("unmarshal problem_details.%s: %v", key, err)
		}
		sanitized := SanitizeProblemDetails(parsed)
		if sanitized.Status != parsed.Status || sanitized.Code != parsed.Code || sanitized.Type != "about:blank" {
			t.Fatalf("problem_details.%s mismatch: %+v", key, sanitized)
		}
	}

	// Invoice product fixtures ingest cleanly into sandbox feed partition.
	invs := vectors["invoices"].(map[string]any)
	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Invoice Fixtures"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	for _, key := range []string{"create_single_product", "create_multi_product", "legacy_without_products", "null_products"} {
		fixture := invs[key].(map[string]any)
		resp := fixture["response"].(map[string]any)
		res, err := store.IngestInvoiceSnapshot(resp)
		if err != nil || !res.Accepted || res.Environment != "sandbox" {
			t.Fatalf("IngestInvoiceSnapshot(%s) failed: err=%v res=%+v", key, err, res)
		}
	}
	feed, raw, _, err := store.RenderFeed("sandbox")
	if err != nil || len(feed.Items) != 4 {
		t.Fatalf("RenderFeed(sandbox) got err=%v len=%d", err, len(feed.Items))
	}
	if _, err := ParseFeed(raw); err != nil {
		t.Fatalf("ParseFeed(sandbox fixtures) failed: %v", err)
	}
}
