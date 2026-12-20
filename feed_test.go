package paymosjsonfeed

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONFeed11RoundTripAndExtensions(t *testing.T) {
	chainTON := ChainIDTON
	size := int64(4096)
	dur := int64(12)
	expired := false

	feed := &Feed{
		Version:     FeedVersion11,
		Title:       "Paymos Production Settlements",
		HomePageURL: "https://paymos.io",
		FeedURL:     "https://merchant.example/feed.json",
		Description: "Verified crypto settlement feed.",
		Language:    "en-US",
		Expired:     &expired,
		Authors: []Author{
			{Name: "Paymos Labs", URL: "https://paymos.io", Avatar: "https://paymos.io/favicon.ico"},
		},
		Hubs: []Hub{
			{Type: "WebSub", URL: "https://hub.example/websub"},
		},
		Paymos: &PaymosFeedExtension{
			SchemaVersion: 1,
			Environment:   "live",
			Generator:     UserAgent,
			ProjectID:     "prj_demo1",
			DocsURL:       DocsOverviewURL,
		},
		Items: []Item{
			{
				ID:            "paymos:live:event:evt_1",
				URL:           "https://pay.paymos.io/i/inv_abc123",
				Title:         "Invoice inv_abc123: paid",
				ContentText:   "Paid 50.00 USD via 50.00 USDT on TON.",
				ContentHTML:   "<p>Paid 50.00 USD via 50.00 USDT on TON.</p>",
				DatePublished: "2026-12-20T12:00:00Z",
				DateModified:  "2026-12-20T12:00:05+00:00",
				Tags:          []string{"paymos", "invoice", "paid", "TON"},
				Language:      "en",
				Attachments: []Attachment{
					{
						URL:               "https://merchant.example/receipts/inv_abc123.pdf",
						MIMEType:          "application/pdf",
						Title:             "Receipt",
						SizeInBytes:       &size,
						DurationInSeconds: &dur,
					},
				},
				Paymos: &PaymosItemExtension{
					EventID:      "evt_1",
					EventType:    "invoice.paid",
					ResourceType: "invoice",
					ResourceID:   "inv_abc123",
					ProjectID:    "prj_demo1",
					Status:       "paid",
					IsTest:       false,
					IsFinal:      true,
					Order:        &MoneyAmount{Amount: "50.00", Currency: "USD", Domain: "order"},
					Settlement:   &MoneyAmount{Amount: "50.00", Currency: "USDT", Domain: "settlement"},
					Network:      "TON",
					ChainID:      &chainTON,
					PaymentURL:   "https://pay.paymos.io/i/inv_abc123",
					OccurredAt:   1700000000,
				},
			},
		},
	}

	raw, err := MarshalFeed(feed)
	if err != nil {
		t.Fatalf("MarshalFeed failed: %v", err)
	}
	parsed, err := ParseFeed(raw)
	if err != nil {
		t.Fatalf("ParseFeed failed: %v", err)
	}
	if parsed.Version != FeedVersion11 || parsed.Title != feed.Title || len(parsed.Items) != 1 {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}
	if parsed.Items[0].Paymos == nil || *parsed.Items[0].Paymos.ChainID != ChainIDTON {
		t.Fatalf("missing or wrong _paymos chain_id after round-trip: %+v", parsed.Items[0].Paymos)
	}
}

func TestJSONFeedEmptyItemsNeverNullAndVersion10Compat(t *testing.T) {
	f := NewFeed("Empty Feed")
	raw, err := MarshalFeed(f)
	if err != nil {
		t.Fatalf("MarshalFeed empty failed: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"items":[]`)) {
		t.Fatalf("expected items:[], got %s", string(raw))
	}

	v10 := []byte(`{"version":"https://jsonfeed.org/version/1","title":"Legacy 1.0","items":[{"id":"1","content_text":"hello"}]}`)
	parsed, err := ParseFeed(v10)
	if err != nil || parsed.Version != FeedVersion10 {
		t.Fatalf("JSON Feed 1.0 parse failed: err=%v parsed=%+v", err, parsed)
	}
}

func TestFeedXSSEscapingFromPaymosEvents(t *testing.T) {
	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "XSS Defense Feed"})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	isTest := false
	ev := WebhookEvent{
		EventID:      "evt_xss_1",
		EventType:    "invoice.paid",
		Version:      1,
		OccurredAt:   1700000100,
		ResourceType: "invoice",
		ResourceID:   "inv_xss1",
		Status:       "paid",
		IsTest:       &isTest,
		Data: map[string]any{
			"invoice_id": "inv_xss1",
			"status":     "paid",
			"is_test":    false,
			"order": map[string]any{
				"external_id": `<script>alert("xss")</script><img src=x onerror=alert(1)>`,
				"amount":      "12.50",
				"currency":    "USD",
			},
		},
	}
	if _, err := store.IngestWebhookEvent(ev); err != nil {
		t.Fatalf("IngestWebhookEvent failed: %v", err)
	}
	feed, raw, _, err := store.RenderFeed("live")
	if err != nil {
		t.Fatalf("RenderFeed failed: %v", err)
	}
	if len(feed.Items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(feed.Items))
	}
	htmlBody := feed.Items[0].ContentHTML
	if strings.Contains(htmlBody, "<script>") || strings.Contains(htmlBody, "<img ") {
		t.Fatalf("unescaped HTML leaked into content_html: %s", htmlBody)
	}
	if !strings.Contains(htmlBody, "&lt;script&gt;") {
		t.Fatalf("expected escaped &lt;script&gt; in content_html, got: %s", htmlBody)
	}
	if _, err := ParseFeed(raw); err != nil {
		t.Fatalf("ParseFeed failed: %v", err)
	}
}

func TestParseFeedValidationRejections(t *testing.T) {
	deepJSON := strings.Repeat(`{"a":`, 35) + `1` + strings.Repeat(`}`, 35)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"wrong_version", []byte(`{"version":"https://example.com/v2","title":"T","items":[]}`)},
		{"empty_title", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"   ","items":[]}`)},
		{"null_items", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":null}`)},
		{"missing_items", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T"}`)},
		{"duplicate_item_id", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"dup","content_text":"a"},{"id":"dup","content_text":"b"}]}`)},
		{"missing_content", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","title":"No content"}]}`)},
		{"javascript_url", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","home_page_url":"javascript:alert(1)","items":[]}`)},
		{"data_url", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","content_text":"x","url":"data:text/html,<script>1</script>"}]}`)},
		{"vbscript_url", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","content_text":"x","external_url":"vbscript:msgbox(1)"}]}`)},
		{"userinfo_url", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","home_page_url":"https://user:pass@example.com","items":[]}`)},
		{"bad_rfc3339_date", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","content_text":"x","date_published":"2026-12-20 12:00:00"}]}`)},
		{"naive_date_no_tz", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","content_text":"x","date_published":"2026-12-20T12:00:00"}]}`)},
		{"duplicate_key_unicode", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"A","\u0074itle":"B","items":[]}`)},
		{"utf8_bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[]}`)...)},
		{"lone_surrogate", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"Bad \uD800","items":[]}`)},
		{"excessive_depth", []byte(deepJSON)},
		{"numeric_financial_in_paymos", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[{"id":"1","content_text":"x","_paymos":{"resource_type":"invoice","resource_id":"inv_1","status":"paid","order":{"amount":10.5,"currency":"USD","domain":"order"}}}]}`)},
		{"secret_leak_in_title", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"Leaked sk_test_abc12345","items":[]}`)},
		{"env_mismatch_feed_item", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","_paymos":{"schema_version":1,"environment":"live"},"items":[{"id":"1","content_text":"x","_paymos":{"resource_type":"invoice","resource_id":"inv_1","status":"paid","is_test":true}}]}`)},
		{"trailing_tokens", []byte(`{"version":"https://jsonfeed.org/version/1.1","title":"T","items":[]} {}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseFeed(tc.raw); err == nil {
				t.Fatalf("expected ParseFeed to reject %s, but it succeeded", tc.name)
			}
		})
	}

	// Exceeding 1 MiB body limit must fail cleanly.
	oversized := make([]byte, MaxPayloadBytes+16)
	for i := range oversized {
		oversized[i] = ' '
	}
	if _, err := ParseFeed(oversized); err == nil {
		t.Fatalf("expected ParseFeed to reject > 1 MiB body")
	}
}

func TestFeedPartitionIsolationLiveVsSandbox(t *testing.T) {
	store, err := NewPaymosFeedStore(FeedStoreConfig{Title: "Isolated Feed", MaxItemsPerPartition: 5})
	if err != nil {
		t.Fatalf("NewPaymosFeedStore: %v", err)
	}
	liveFlag := false
	testFlag := true

	liveEv := WebhookEvent{
		EventID: "evt_live_1", EventType: "invoice.paid", Version: 1, OccurredAt: 1700000100,
		ResourceType: "invoice", ResourceID: "inv_same1", Status: "paid", IsTest: &liveFlag,
		Data: map[string]any{"invoice_id": "inv_same1", "status": "paid", "is_test": false},
	}
	sandboxEv := WebhookEvent{
		EventID: "evt_test_1", EventType: "invoice.expired", Version: 1, OccurredAt: 1700000200,
		ResourceType: "invoice", ResourceID: "inv_same1", Status: "expired", IsTest: &testFlag,
		Data: map[string]any{"invoice_id": "inv_same1", "status": "expired", "is_test": true},
	}

	if _, err := store.IngestWebhookEvent(liveEv); err != nil {
		t.Fatalf("ingest live: %v", err)
	}
	if _, err := store.IngestWebhookEvent(sandboxEv); err != nil {
		t.Fatalf("ingest sandbox: %v", err)
	}

	liveFeed, _, _, err := store.RenderFeed("live")
	if err != nil || len(liveFeed.Items) != 1 || liveFeed.Items[0].Paymos.IsTest || liveFeed.Items[0].Paymos.Status != "paid" {
		t.Fatalf("live feed contaminated: err=%v feed=%+v", err, liveFeed)
	}
	sandboxFeed, _, _, err := store.RenderFeed("sandbox")
	if err != nil || len(sandboxFeed.Items) != 1 || !sandboxFeed.Items[0].Paymos.IsTest || sandboxFeed.Items[0].Paymos.Status != "expired" {
		t.Fatalf("sandbox feed contaminated: err=%v feed=%+v", err, sandboxFeed)
	}

	// Ensure bounded ring capacity does not grow past MaxItemsPerPartition.
	for i := 0; i < 12; i++ {
		raw, _ := json.Marshal(map[string]any{
			"event_id":    "evt_ring_" + string(rune('a'+i)),
			"event_type":  "withdrawal.completed",
			"version":     1,
			"occurred_at": 1700000300 + int64(i),
			"data": map[string]any{
				"withdrawal_id": "wdr_" + string(rune('a'+i)),
				"status":        "completed",
				"is_test":       false,
				"currency":      "USDT",
				"network":       "TRC20",
				"amount":        "15.00",
			},
		})
		ev, err := ParseWebhookEvent(raw)
		if err != nil {
			t.Fatalf("ParseWebhookEvent ring %d: %v", i, err)
		}
		if _, err := store.IngestWebhookEvent(ev); err != nil {
			t.Fatalf("IngestWebhookEvent ring %d: %v", i, err)
		}
	}
	liveFeed, _, _, err = store.RenderFeed("live")
	if err != nil || len(liveFeed.Items) != 5 {
		t.Fatalf("expected bounded ring size 5, got %d (err=%v)", len(liveFeed.Items), err)
	}
}
