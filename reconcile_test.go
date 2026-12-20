package paymosjsonfeed

import (
	"encoding/json"
	"testing"
)

func TestReconcileCancelOnlyFromAwaitingClient(t *testing.T) {
	// Allowed: awaiting_client -> cancelled.
	cur := InvoiceState{
		InvoiceID:      "inv_cancel1",
		Status:         InvoiceAwaitingClient,
		LastOccurredAt: 1700000000,
	}
	res, err := ReconcileInvoiceState(&cur, InvoiceState{
		InvoiceID:      "inv_cancel1",
		Status:         InvoiceCancelled,
		LastOccurredAt: 1700000010,
	})
	if err != nil || !res.Applied || res.Current.Status != InvoiceCancelled || !res.Current.IsFinal {
		t.Fatalf("expected awaiting_client -> cancelled to succeed: err=%v res=%+v", err, res)
	}

	// Strictly forbidden from EVERY other status!
	for _, from := range []InvoiceStatus{
		InvoiceAwaitingPayment,
		InvoiceConfirming,
		InvoiceUnderpaidWaiting,
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
	} {
		state := InvoiceState{
			InvoiceID:      "inv_cancel2",
			Status:         from,
			IsFinal:        from.IsTerminal(),
			LastOccurredAt: 1700000000,
		}
		r, err := ReconcileInvoiceState(&state, InvoiceState{
			InvoiceID:      "inv_cancel2",
			Status:         InvoiceCancelled,
			LastOccurredAt: 1700000050,
		})
		if err != nil {
			t.Fatalf("unexpected error from %s -> cancelled: %v", from, err)
		}
		if r.Applied {
			t.Fatalf("status %s MUST NOT transition to cancelled", from)
		}
		if r.Current.Status != from {
			t.Fatalf("status mutated on rejected cancel from %s to %s", from, r.Current.Status)
		}
	}
}

func TestReconcileReorgRewindsAndStaleTimestamps(t *testing.T) {
	for _, from := range []InvoiceStatus{InvoiceConfirming, InvoiceUnderpaidWaiting} {
		cur := InvoiceState{
			InvoiceID:      "inv_reorg1",
			Status:         from,
			LastOccurredAt: 1700000100,
		}

		// Stale reorg rewind (< last_occurred_at) -> REJECTED.
		stale, err := ReconcileInvoiceState(&cur, InvoiceState{
			InvoiceID:      "inv_reorg1",
			Status:         InvoiceAwaitingPayment,
			LastOccurredAt: 1700000099,
		})
		if err != nil || stale.Applied || stale.Reason != "rejected_stale_timestamp" {
			t.Fatalf("stale reorg from %s should be rejected: err=%v res=%+v", from, err, stale)
		}

		// Untimestamped overwrite of timestamped state -> REJECTED.
		untimestamped, err := ReconcileInvoiceState(&cur, InvoiceState{
			InvoiceID:      "inv_reorg1",
			Status:         InvoiceAwaitingPayment,
			LastOccurredAt: 0,
		})
		if err != nil || untimestamped.Applied || untimestamped.Reason != "rejected_untimestamped_overwrite" {
			t.Fatalf("untimestamped overwrite from %s should be rejected: err=%v res=%+v", from, err, untimestamped)
		}

		// Non-stale reorg rewind (>= last_occurred_at) -> ALLOWED!
		okRes, err := ReconcileInvoiceState(&cur, InvoiceState{
			InvoiceID:      "inv_reorg1",
			Status:         InvoiceAwaitingPayment,
			LastOccurredAt: 1700000100,
		})
		if err != nil || !okRes.Applied || okRes.Reason != "reorg_rewind" || okRes.Current.Status != InvoiceAwaitingPayment {
			t.Fatalf("non-stale reorg from %s should succeed: err=%v res=%+v", from, err, okRes)
		}
	}

	// Untimestamped overwrite on same-terminal state is also REJECTED.
	paid := InvoiceState{
		InvoiceID:      "inv_term1",
		Status:         InvoicePaid,
		IsFinal:        true,
		LastOccurredAt: 1700000200,
	}
	res, err := ReconcileInvoiceState(&paid, InvoiceState{
		InvoiceID:      "inv_term1",
		Status:         InvoicePaid,
		IsFinal:        true,
		LastOccurredAt: 0,
	})
	if err != nil || res.Applied || res.Reason != "rejected_untimestamped_overwrite" {
		t.Fatalf("untimestamped overwrite on terminal should be rejected: err=%v res=%+v", err, res)
	}
}

func TestReconcilePaidLatePreservesStatusAndImmutableExpiresAt(t *testing.T) {
	expired := InvoiceState{
		InvoiceID:      "inv_late1",
		Status:         InvoiceExpired,
		IsFinal:        true,
		ExpiresAt:      1700000500,
		LastOccurredAt: 1700000500,
	}

	// Attempt to spoof an earlier expires_at so an invalid paid_late_at (< real expires_at) looks valid: MUST BE REJECTED!
	spoofed, err := ReconcileInvoiceState(&expired, InvoiceState{
		InvoiceID:      "inv_late1",
		Status:         InvoiceExpired,
		IsFinal:        true,
		ExpiresAt:      1700000100, // attempt to mutate immutable expires_at!
		PaidLateAt:     1700000400, // < real stored expires_at (1700000500)
		LastEventType:  "invoice.paid_late",
		LastOccurredAt: 1700000600,
	})
	if err != nil || spoofed.Applied || spoofed.Reason != "rejected_paid_late_before_expiry" {
		t.Fatalf("spoofed expires_at paid_late must be rejected against immutable stored expires_at: err=%v res=%+v", err, spoofed)
	}
	if spoofed.Current.ExpiresAt != 1700000500 {
		t.Fatalf("stored expires_at mutated! got %d, want 1700000500", spoofed.Current.ExpiresAt)
	}

	// Legitimate invoice.paid_late with paid_late_at >= stored expires_at:
	// preserves expired + is_final === true + records write-once paid_late_at + preserves immutable expires_at!
	validLate, err := ReconcileInvoiceState(&expired, InvoiceState{
		InvoiceID:      "inv_late1",
		Status:         InvoiceExpired,
		IsFinal:        true,
		ExpiresAt:      1700000600, // even if incoming differs (valid on incoming), stored expires_at stays 1700000500
		PaidLateAt:     1700000700,
		LastEventType:  "invoice.paid_late",
		LastOccurredAt: 1700000700,
	})
	if err != nil || !validLate.Applied || validLate.Reason != "paid_late_recorded" {
		t.Fatalf("valid paid_late should succeed: err=%v res=%+v", err, validLate)
	}
	if validLate.Current.Status != InvoiceExpired || !validLate.Current.IsFinal || validLate.Current.PaidLateAt != 1700000700 || validLate.Current.ExpiresAt != 1700000500 {
		t.Fatalf("paid_late invariants violated: %+v", validLate.Current)
	}

	// Write-once paid_late_at: second paid_late must NOT overwrite PaidLateAt!
	secondLate, err := ReconcileInvoiceState(&validLate.Current, InvoiceState{
		InvoiceID:      "inv_late1",
		Status:         InvoiceExpired,
		IsFinal:        true,
		PaidLateAt:     1700000800,
		LastEventType:  "invoice.paid_late",
		LastOccurredAt: 1700000800,
	})
	if err != nil || secondLate.Applied || secondLate.Current.PaidLateAt != 1700000700 {
		t.Fatalf("paid_late_at must be write-once: err=%v res=%+v", err, secondLate)
	}
}

func TestWebhookEvent1To1StatusCheckoutURLChainIDAndAtomicDomains(t *testing.T) {
	// Valid 1-to-1 cases across withdrawal.processing (4 states), withdrawal.completion_rewound -> signed,
	// payment_channel.deposit.*, and invoice.paid_late.
	validPayloads := []map[string]any{
		{"event_id": "evt_w1", "event_type": "withdrawal.processing", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "signed", "is_test": false}},
		{"event_id": "evt_w2", "event_type": "withdrawal.processing", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "pending_review", "is_test": false}},
		{"event_id": "evt_w3", "event_type": "withdrawal.processing", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "cancelling", "is_test": false}},
		{"event_id": "evt_w4", "event_type": "withdrawal.completion_rewound", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "signed", "is_test": false}},
		{"event_id": "evt_d1", "event_type": "payment_channel.deposit.reorged", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"id": "pcd_1", "status": "reorged", "is_final": false, "is_test": false}},
		{"event_id": "evt_pl", "event_type": "invoice.paid_late", "version": 1, "occurred_at": 1700000700, "data": map[string]any{"invoice_id": "inv_1", "status": "underpaid", "is_final": true, "expires_at": 1700000500, "paid_late_at": 1700000700, "is_test": false}},
		// TON_TESTNET = -3 allowed ONLY when is_test: true
		{"event_id": "evt_ton_sbx", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "is_test": true, "payment": map[string]any{"network": "TON", "currency": "USDT", "chain_id": -3, "expected": "10.00"}}},
	}
	for _, p := range validPayloads {
		raw, _ := json.Marshal(p)
		if _, err := ParseWebhookEvent(raw); err != nil {
			t.Fatalf("expected valid webhook %s, got err: %v", p["event_id"], err)
		}
	}

	// Invalid cases MUST be rejected!
	invalidPayloads := []struct {
		name string
		body map[string]any
	}{
		{"status_mismatch_invoice", map[string]any{"event_id": "evt_bad1", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "expired"}}},
		{"status_mismatch_rewound", map[string]any{"event_id": "evt_bad2", "event_type": "withdrawal.completion_rewound", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "completed"}}},
		{"reorged_is_final_true", map[string]any{"event_id": "evt_bad3", "event_type": "payment_channel.deposit.reorged", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"id": "pcd_1", "status": "reorged", "is_final": true}}},
		{"paid_late_not_final", map[string]any{"event_id": "evt_bad4", "event_type": "invoice.paid_late", "version": 1, "occurred_at": 1700000700, "data": map[string]any{"invoice_id": "inv_1", "status": "expired", "is_final": false}}},
		{"paid_late_paid_status", map[string]any{"event_id": "evt_bad5", "event_type": "invoice.paid_late", "version": 1, "occurred_at": 1700000700, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "is_final": true}}},
		{"ton_testnet_on_live", map[string]any{"event_id": "evt_bad6", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "is_test": false, "payment": map[string]any{"network": "TON", "currency": "USDT", "chain_id": -3}}}},
		{"checkout_url_on_withdrawal", map[string]any{"event_id": "evt_bad7", "event_type": "withdrawal.completed", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "completed", "payment_url": "https://pay.paymos.io/i/inv_1"}}},
		{"checkout_url_wrong_invoice_id", map[string]any{"event_id": "evt_bad8", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "payment_url": "https://pay.paymos.io/i/inv_other"}}},
		{"checkout_url_evil_host", map[string]any{"event_id": "evt_bad9", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "payment_url": "https://evil.example/invoice/inv_1"}}},
		{"numeric_float_amount", map[string]any{"event_id": "evt_bad10", "event_type": "withdrawal.completed", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"withdrawal_id": "wdr_1", "status": "completed", "amount": 10.50, "currency": "USDT"}}},
		{"fiat_on_payment_currency", map[string]any{"event_id": "evt_bad11", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000000, "data": map[string]any{"invoice_id": "inv_1", "status": "paid", "payment": map[string]any{"currency": "USD", "expected": "10.00"}}}},
	}
	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.body)
			if _, err := ParseWebhookEvent(raw); err == nil {
				t.Fatalf("expected ParseWebhookEvent to reject %s", tc.name)
			}
		})
	}

	// Verify atomic same-domain separation: fiat order.amount NEVER bleeds into crypto Settlement!
	rawMixed, _ := json.Marshal(map[string]any{
		"event_id": "evt_atomic", "event_type": "invoice.paid", "version": 1, "occurred_at": 1700000100,
		"data": map[string]any{
			"invoice_id": "inv_atomic1", "status": "paid", "is_test": false,
			"order":   map[string]any{"amount": "15000", "currency": "JPY"},
			"payment": map[string]any{"currency": "XAUT", "network": "ERC20"}, // no payment amount provided!
		},
	})
	ev, err := ParseWebhookEvent(rawMixed)
	if err != nil {
		t.Fatalf("ParseWebhookEvent atomic: %v", err)
	}
	st, err := InvoiceStateFromWebhookEvent(ev)
	if err != nil {
		t.Fatalf("InvoiceStateFromWebhookEvent: %v", err)
	}
	if st.Order == nil || st.Order.Amount != "15000" || st.Order.Currency != "JPY" {
		t.Fatalf("expected Order 15000 JPY, got %+v", st.Order)
	}
	if st.Settlement != nil {
		t.Fatalf("fiat order.amount MUST NEVER cross-attribute to crypto Settlement: got %+v", st.Settlement)
	}
}

func TestCatalogAssetsNetworksChainIDsAndAddresses(t *testing.T) {
	goldAsset := "XAUT"
	if len(Stablecoins()) != 4 || IsStablecoin(goldAsset) || !IsGoldBackedAsset(goldAsset) {
		t.Fatalf("XAUT must be strictly separate from the 4 stablecoins")
	}
	if dec, ok := CryptoInvoiceDecimals("USDT"); !ok || dec != 2 {
		t.Fatalf("USDT decimals mismatch")
	}
	if dec, ok := CryptoInvoiceDecimals("XAUT"); !ok || dec != 6 {
		t.Fatalf("XAUT decimals mismatch")
	}
	if len(DepositNetworks()) != 13 || len(WithdrawalNetworks()) != 11 {
		t.Fatalf("network counts mismatch: dep=%d wdr=%d", len(DepositNetworks()), len(WithdrawalNetworks()))
	}
	if _, err := ValidateWithdrawalNetwork("NEAR"); err == nil {
		t.Fatalf("NEAR must be deposit-only")
	}
	if _, err := ValidateWithdrawalNetwork("SUI"); err == nil {
		t.Fatalf("SUI must be deposit-only")
	}
	if len(FiatCurrencies()) != 45 {
		t.Fatalf("expected 45 fiats, got %d", len(FiatCurrencies()))
	}
	// Precision checks: JPY 0dp, BHD 3dp, USD 2dp, XAUT 6dp.
	if _, _, err := ValidateAmountForCurrency("1000", "JPY"); err != nil {
		t.Fatalf("JPY 1000 should be valid: %v", err)
	}
	if _, _, err := ValidateAmountForCurrency("10.0", "JPY"); err == nil {
		t.Fatalf("JPY fractional must fail")
	}
	if _, _, err := ValidateAmountForCurrency("1.234", "BHD"); err != nil {
		t.Fatalf("BHD 3dp should be valid: %v", err)
	}
	if _, _, err := ValidateAmountForCurrency("0.123456", "XAUT"); err != nil {
		t.Fatalf("XAUT 6dp should be valid: %v", err)
	}
	if _, _, err := ValidateAmountForCurrency("0.1234567", "XAUT"); err == nil {
		t.Fatalf("XAUT 7dp must fail")
	}

	// Canonical chain IDs.
	wantChains := map[string]int64{
		"TRC20": 728126428, "SOL": -2, "TON": -239, "NEAR": -15, "SUI": -21,
	}
	for netCode, wantID := range wantChains {
		got, ok := NetworkChainID(netCode)
		if !ok || got != wantID {
			t.Fatalf("chain_id(%s) got %d (%v), want %d", netCode, got, ok, wantID)
		}
	}
	if IsValidChainID(ChainIDTONTestnet, false) {
		t.Fatalf("TON_TESTNET (-3) must be rejected when isTest=false")
	}
	if !IsValidChainID(ChainIDTONTestnet, true) {
		t.Fatalf("TON_TESTNET (-3) must be allowed when isTest=true")
	}

	// TRON Base58Check: valid USDT-TRC20 contract address vs corrupted checksum.
	if err := ValidateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRC20"); err != nil {
		t.Fatalf("valid TRON Base58Check failed: %v", err)
	}
	if err := ValidateDestinationAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "TRC20"); err == nil {
		t.Fatalf("corrupted TRON Base58Check checksum must fail")
	}
	// TON raw & EQ/UQ friendly addresses.
	if err := ValidateDestinationAddress("UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", "TON"); err != nil {
		t.Fatalf("valid TON UQ address failed: %v", err)
	}
	if err := ValidateDestinationAddress("0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e", "TON"); err != nil {
		t.Fatalf("valid TON raw address failed: %v", err)
	}
	// EVM & Solana.
	if err := ValidateDestinationAddress("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "ERC20"); err != nil {
		t.Fatalf("valid EVM address failed: %v", err)
	}
	if err := ValidateDestinationAddress("11111111111111111111111111111111", "SOL"); err != nil {
		t.Fatalf("valid SOL 32-byte address failed: %v", err)
	}
}
