package paymosjsonfeed

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type staticResolver struct {
	ips []netip.Addr
	err error
}

func (r staticResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return r.ips, r.err
}

func TestSSRFIPPolicyIPv4AndAllowlistFirstIPv6(t *testing.T) {
	blocked := []string{
		// IPv4 denylist (including 192.88.99.0/24)
		"0.0.0.0", "0.1.2.3",
		"10.0.0.1", "10.255.255.255",
		"100.64.0.1", "100.127.255.254",
		"127.0.0.1", "127.255.255.254",
		"169.254.169.254",
		"172.16.0.1", "172.31.255.254",
		"192.0.0.1", "192.0.2.1",
		"192.88.99.1",
		"192.168.0.1",
		"198.18.0.1", "198.19.255.254",
		"198.51.100.1", "203.0.113.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255",
		// IPv6 outside 2000::/3
		"::", "::1", "::ffff:127.0.0.1", "::ffff:1.1.1.1",
		"64:ff9b::1.1.1.1", "100::1", "fc00::1", "fd12::1", "fe80::1", "ff02::1",
		// All 9 IANA special-purpose subranges carved out of 2000::/3
		"2001::1",           // 2001::/32 Teredo
		"2001:2::1",         // 2001:2::/48 Benchmarking
		"2001:3::1",         // 2001:3::/32 AMT
		"2001:10::1",        // 2001:10::/28 ORCHID
		"2001:20::1",        // 2001:20::/28 ORCHIDv2
		"2001:30::1",        // 2001:30::/28 Drone Remote ID
		"2001:db8::1",       // 2001:db8::/32 Documentation
		"2002:c000:0201::1", // 2002::/16 6to4
		"3fff::1",           // 3fff::/20 Documentation
		// Zone IDs rejected
		"fe80::1%eth0", "2606:4700:4700::1111%eth0",
	}
	for _, raw := range blocked {
		if !IsBlockedSSRFAddressString(raw) {
			t.Fatalf("expected SSRF IP %q to be BLOCKED", raw)
		}
	}

	allowed := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34",
		"2606:4700:4700::1111", "2001:4860:4860::8888",
	}
	for _, raw := range allowed {
		if IsBlockedSSRFAddressString(raw) {
			t.Fatalf("expected public IP %q to be ALLOWED", raw)
		}
	}
}

func TestSSRFDialContextSplitHorizonRebindingAndZoneID(t *testing.T) {
	// Split-horizon DNS returning [publicIP, loopback] MUST fail closed!
	dialFn := NewSSRFSafeDialContext(SSRFDialerOptions{
		AllowLoopback: false,
		Resolver: staticResolver{
			ips: []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("127.0.0.1"),
			},
		},
	})
	if _, err := dialFn(context.Background(), "tcp", "api.paymos.io:443"); err == nil {
		t.Fatalf("expected split-horizon DNS with 127.0.0.1 to fail closed")
	}

	// Zone ID host MUST be rejected.
	if _, err := dialFn(context.Background(), "tcp", "[2606:4700:4700::1111%eth0]:443"); err == nil {
		t.Fatalf("expected zone-scoped host to be rejected")
	}

	// IPv4-mapped IPv6 address MUST be rejected.
	dial4In6 := NewSSRFSafeDialContext(SSRFDialerOptions{
		AllowLoopback: false,
		Resolver:      staticResolver{ips: []netip.Addr{netip.MustParseAddr("::ffff:1.1.1.1")}},
	})
	if _, err := dial4In6(context.Background(), "tcp", "api.paymos.io:443"); err == nil {
		t.Fatalf("expected ::ffff:1.1.1.1 (Is4In6) to be rejected")
	}
}

func TestPaymosClientAllEndpointsContractsAndSecurity(t *testing.T) {
	var depositPagesSeen atomic.Int32
	var getRetryCount atomic.Int32
	var post500Count atomic.Int32
	var post429Count atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/time":
			if r.Header.Get(AuthorizationHeader) != "" || r.Header.Get(RequestTimestampHeader) != "" {
				t.Errorf("/v1/time MUST be unsigned, got auth=%q ts=%q", r.Header.Get(AuthorizationHeader), r.Header.Get(RequestTimestampHeader))
			}
			_, _ = w.Write([]byte(`{"server_time":1700000000}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/balances":
			if !strings.HasPrefix(r.Header.Get(AuthorizationHeader), "HMAC-SHA256 rk_test_") {
				t.Errorf("/v1/balances MUST use payout key rk_*, got %q", r.Header.Get(AuthorizationHeader))
			}
			_, _ = w.Write([]byte(`[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.250000"}]`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/invoices":
			if r.URL.Query().Get("client_id") != "" {
				t.Errorf("GET /v1/invoices must NEVER accept client_id")
			}
			_, _ = w.Write([]byte(`{"items":[{"invoice_id":"inv_1","status":"paid","is_test":true,"payment_url":"https://pay.paymos.io/i/inv_1"}],"next_cursor":null}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["external_order_id"] == "trigger_500" {
				post500Count.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"type":"about:blank","title":"Internal Server Error","status":500,"detail":"Server error.","code":"server"}`))
				return
			}
			if body["external_order_id"] == "trigger_429" {
				if post429Count.Add(1) == 1 {
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Rate limited.","code":"rate_limit"}`))
					return
				}
			}
			_, _ = w.Write([]byte(`{"invoice_id":"inv_new1","status":"awaiting_client","is_test":true,"payment_url":"https://pay.paymos.io/i/inv_new1"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices/inv_new1/confirm-payment":
			_, _ = w.Write([]byte(`{"invoice_id":"inv_new1","status":"awaiting_payment","is_test":true}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/invoices/inv_new1/cancel":
			_, _ = w.Write([]byte(`{"invoice_id":"inv_new1","status":"cancelled","is_final":true,"is_test":true}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment-channels":
			_, _ = w.Write([]byte(`{"items":[{"payment_channel_id":"pch_1","status":"provisioning","networks":[{"network":"TON","status":"provisioning"}]}],"next_cursor":null}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/payment-channels":
			// Provisioning network intentionally omits address & minimum_deposit!
			_, _ = w.Write([]byte(`{"payment_channel_id":"pch_2","status":"provisioning","networks":[{"network":"TRC20","status":"provisioning"}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment-channel-deposits":
			if r.URL.Query().Get("confirmed_from") != "1700000000" {
				t.Errorf("confirmed_from MUST be sent on every page (incl. page 2+), got %q", r.URL.Query().Get("confirmed_from"))
			}
			p := depositPagesSeen.Add(1)
			if p == 1 {
				_, _ = w.Write([]byte(`{"items":[{"id":"pcd_1","status":"confirmed","is_final":true,"is_test":true,"gross":"10.00"}],"next_cursor":"cur_page2","blocked":{"deposit_id":"pcd_2","reason":"not_confirmed"}}`))
			} else {
				_, _ = w.Write([]byte(`{"items":[],"next_cursor":"cur_page2"}`))
			}

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment-channel-deposits/pcd_reorg":
			_, _ = w.Write([]byte(`{"id":"pcd_reorg","status":"reorged","is_final":true,"is_test":true}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/payment-channel-deposits/pcd_ok":
			_, _ = w.Write([]byte(`{"id":"pcd_ok","status":"confirmed","is_final":true,"is_test":true,"gross":"12.50"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/withdrawals":
			if getRetryCount.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"Try again.","code":"unavailable"}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"withdrawal_id":"wdr_1","status":"completed","amount":"25.00","currency":"USDT"}],"next_cursor":null}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/withdrawals":
			_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_new1","status":"created","amount":"25.00","currency":"USDT","network":"TRC20"}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/withdrawals/wdr_new1/cancel":
			_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_new1","status":"cancelled"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/refunds":
			_, _ = w.Write([]byte(`{"items":[{"withdrawal_id":"wdr_ref1","invoice_id":"inv_1","mode":"full","status":"completed","is_test":true,"amount":"10.00"}],"next_cursor":null}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			_, _ = w.Write([]byte(`{"withdrawal_id":"wdr_ref2","invoice_id":"inv_1","mode":"overpayment","status":"created","is_test":true,"amount":"2.00"}`))

		case r.URL.Path == "/v1/invoices/inv_redirect":
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)

		case r.URL.Path == "/v1/invoices/inv_huge":
			_, _ = w.Write([]byte(`{"invoice_id":"inv_huge","blob":"` + strings.Repeat("A", int(MaxResponseBytes)+100) + `"}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Cross-env pair (pk_live + rk_test) MUST be rejected!
	if _, err := NewPaymosClient(PaymosClientConfig{
		PaymentAPIKey: "pk_live_1", PaymentAPISecret: "sk_live_1",
		PayoutAPIKey: "rk_test_1", PayoutAPISecret: "sk_test_1",
		BaseURL: srv.URL, AllowLoopbackHTTP: true,
	}); err == nil {
		t.Fatalf("expected mixed live/sandbox payment & payout keys to fail")
	}

	client, err := NewPaymosClient(PaymosClientConfig{
		PaymentAPIKey:     "pk_test_pay1",
		PaymentAPISecret:  "sk_test_pay1",
		PayoutAPIKey:      "rk_test_out1",
		PayoutAPISecret:   "sk_test_out1",
		BaseURL:           srv.URL,
		AllowLoopbackHTTP: true,
		MaxRetries:        2,
		BaseRetryDelay:    time.Millisecond,
		Now:               func() time.Time { return time.Unix(1700000000, 0) },
		Sleep:             func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatalf("NewPaymosClient: %v", err)
	}
	defer client.Close()

	ctx := context.Background()

	// 1. Unsigned GET /v1/time
	ts, err := client.GetServerTime(ctx)
	if err != nil || ts != 1700000000 {
		t.Fatalf("GetServerTime failed: err=%v ts=%d", err, ts)
	}

	// 2. Payout-only GET /v1/balances (top-level array)
	bals, err := client.GetBalances(ctx)
	if err != nil || len(bals) != 2 || bals[0].Currency != "USDT" || bals[1].Currency != "XAUT" {
		t.Fatalf("GetBalances failed: err=%v bals=%+v", err, bals)
	}
	// Payment-only client MUST fail calling GetBalances!
	payOnlyClient, _ := NewPaymosClient(PaymosClientConfig{
		PaymentAPIKey: "pk_test_pay1", PaymentAPISecret: "sk_test_pay1",
		BaseURL: srv.URL, AllowLoopbackHTTP: true,
	})
	defer payOnlyClient.Close()
	if _, err := payOnlyClient.GetBalances(ctx); err == nil {
		t.Fatalf("Payment-only client MUST NOT call GET /v1/balances")
	}

	// 3. Invoices: list, create (wgt_ ban vs WGT_ allow, fiat+network ban, customer_fee_percent, products, cancel UTF-16).
	if _, err := client.ListInvoices(ctx, ListInvoicesParams{Limit: 50, ProjectID: "prj_1", Statuses: []InvoiceStatus{InvoicePaid}}); err != nil {
		t.Fatalf("ListInvoices failed: %v", err)
	}
	feePct := 50
	if _, err := client.CreateInvoice(ctx, CreateInvoiceRequest{
		ProjectID: "prj_1", Amount: "10.00", Currency: "USD",
		ExternalOrderID: "wgt_forbidden", // lowercase wgt_ banned!
	}); err == nil {
		t.Fatalf("lowercase wgt_ external_order_id must fail")
	}
	if _, err := client.CreateInvoice(ctx, CreateInvoiceRequest{
		ProjectID: "prj_1", Amount: "10.00", Currency: "USD", Network: "TRC20", // fiat + network banned!
		ExternalOrderID: "WGT_allowed",
	}); err == nil {
		t.Fatalf("fiat + network must fail")
	}
	if _, err := client.CreateInvoice(ctx, CreateInvoiceRequest{
		ProjectID: "prj_1", Amount: "49.00", Currency: "USD",
		ExternalOrderID:    "WGT_allowed_1",
		CustomerFeePercent: &feePct,
		Products:           []CreateInvoiceProduct{{Title: "Pro Plan", Quantity: 2, UnitAmount: "24.50"}},
	}); err != nil {
		t.Fatalf("valid CreateInvoice with WGT_ and products failed: %v", err)
	}
	if _, err := client.ConfirmInvoicePayment(ctx, "inv_new1", ConfirmPaymentRequest{Currency: "USDT", Network: "TON"}); err != nil {
		t.Fatalf("ConfirmInvoicePayment failed: %v", err)
	}
	// UTF-16 astral character limit check: 251 emoji = 502 UTF-16 code units -> MUST fail! 250 emoji = 500 -> PASS!
	if _, err := client.CancelInvoice(ctx, "inv_new1", strings.Repeat("😀", 251)); err == nil {
		t.Fatalf("502 UTF-16 code units cancel reason must fail")
	}
	if _, err := client.CancelInvoice(ctx, "inv_new1", strings.Repeat("😀", 250)); err != nil {
		t.Fatalf("500 UTF-16 code units cancel reason should succeed: %v", err)
	}

	// 4. Payment Channels & Deposits (provisioning, confirmed_from re-sent on page 2+, paired blocked, reorged is_final guard).
	if _, err := client.ListPaymentChannels(ctx, ListPaymentChannelsParams{Statuses: []PaymentChannelStatus{PaymentChannelProvisioning}}); err != nil {
		t.Fatalf("ListPaymentChannels failed: %v", err)
	}
	if _, err := client.CreatePaymentChannel(ctx, CreatePaymentChannelRequest{ProjectID: "prj_1", ExternalID: "cust_1"}); err != nil {
		t.Fatalf("CreatePaymentChannel provisioning failed: %v", err)
	}
	cf := int64(1700000000)
	var pages []PaymentChannelDepositListResponse
	if err := client.IteratePaymentChannelDeposits(ctx, ListPaymentChannelDepositsParams{ConfirmedFrom: &cf}, 10, func(r PaymentChannelDepositListResponse) error {
		pages = append(pages, r)
		return nil
	}); err != nil || len(pages) != 2 || pages[0].Blocked == nil || pages[0].Blocked.Reason != "not_confirmed" {
		t.Fatalf("IteratePaymentChannelDeposits failed: err=%v pages=%+v", err, pages)
	}
	if _, err := client.GetPaymentChannelDeposit(ctx, "pcd_reorg"); err == nil {
		t.Fatalf("reorged deposit with is_final=true must be rejected")
	}
	if _, err := client.GetPaymentChannelDeposit(ctx, "pcd_ok"); err != nil {
		t.Fatalf("GetPaymentChannelDeposit(pcd_ok) failed: %v", err)
	}

	// 5. Withdrawals (5 fields, NEAR/SUI banned, TRON Base58Check, GET 5xx retry).
	if _, err := client.ListWithdrawals(ctx, ListWithdrawalsParams{Limit: 10}); err != nil || getRetryCount.Load() != 2 {
		t.Fatalf("ListWithdrawals retry failed: err=%v attempts=%d", err, getRetryCount.Load())
	}
	if _, err := client.CreateWithdrawal(ctx, CreateWithdrawalRequest{
		DestinationAddress: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		Network:            "NEAR", Currency: "USDT", Amount: "10.00", ExternalOrderID: "wdr_near",
	}); err == nil {
		t.Fatalf("NEAR withdrawal must be rejected")
	}
	if _, err := client.CreateWithdrawal(ctx, CreateWithdrawalRequest{
		DestinationAddress: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
		Network:            "TRC20", Currency: "USDT", Amount: "25.00", ExternalOrderID: "wgt_allowed_on_wdr",
	}); err != nil {
		t.Fatalf("valid TRC20 withdrawal failed: %v", err)
	}
	if _, err := client.CancelWithdrawal(ctx, "wdr_new1", "operator requested"); err != nil {
		t.Fatalf("CancelWithdrawal failed: %v", err)
	}

	// 6. Refunds (RFC 3339 required, Payment key).
	if _, err := client.ListRefunds(ctx, ListRefundsParams{CreatedFrom: "1700000000"}); err == nil {
		t.Fatalf("GET /v1/refunds must reject Unix int created_from (RFC 3339 required)")
	}
	if _, err := client.ListRefunds(ctx, ListRefundsParams{CreatedFrom: "2026-01-01T00:00:00Z", CreatedTo: "2026-12-31T23:59:59Z"}); err != nil {
		t.Fatalf("ListRefunds RFC 3339 failed: %v", err)
	}
	if _, err := client.CreateRefund(ctx, CreateRefundRequest{InvoiceID: "inv_1", Mode: "overpayment", ExternalOrderID: "ref_1"}); err != nil {
		t.Fatalf("CreateRefund failed: %v", err)
	}

	// 7. POST retry discipline: NEVER retries 500, DOES retry 429!
	if _, err := client.CreateInvoice(ctx, CreateInvoiceRequest{
		ProjectID: "prj_1", Amount: "10.00", Currency: "USD", ExternalOrderID: "trigger_500",
	}); err == nil || post500Count.Load() != 1 {
		t.Fatalf("POST 500 must NOT retry: err=%v count=%d", err, post500Count.Load())
	}
	if _, err := client.CreateInvoice(ctx, CreateInvoiceRequest{
		ProjectID: "prj_1", Amount: "10.00", Currency: "USD", ExternalOrderID: "trigger_429",
	}); err != nil || post429Count.Load() != 2 {
		t.Fatalf("POST 429 must retry: err=%v count=%d", err, post429Count.Load())
	}

	// 8. 3xx redirect blocked & > 1 MiB response capped!
	if _, err := client.GetInvoice(ctx, "inv_redirect"); err == nil {
		t.Fatalf("expected 302 redirect to be blocked")
	}
	if _, err := client.GetInvoice(ctx, "inv_huge"); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge on > 1 MiB upstream body, got %v", err)
	}
}
