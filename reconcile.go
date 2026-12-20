package paymosjsonfeed

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MonetaryFieldNames enumerates financial wire keys that MUST be JSON strings
// (never numeric floats/integers) across Paymos API and webhook payloads.
var financialFieldSet = map[string]struct{}{
	"amount":          {},
	"expected":        {},
	"received":        {},
	"paid":            {},
	"paid_amount":     {},
	"credited":        {},
	"credited_amount": {},
	"gross":           {},
	"net":             {},
	"fee":             {},
	"network_fee":     {},
	"processing_fee":  {},
	"service_fee":     {},
	"merchant_fee":    {},
	"customer_fee":    {},
	"overpayment":     {},
	"underpayment":    {},
	"refund_amount":   {},
	"unit_amount":     {},
	"available":       {},
	"balance":         {},
	"minimum_deposit": {},
	"min_amount":      {},
	"max_amount":      {},
	"total":           {},
	"subtotal":        {},
	"rate":            {},
	"exchange_rate":   {},
}

// AssertNoNumericFinancialFields recursively verifies that no financial field in v
// carries a JSON number/float (Paymos enforces string-only decimal amounts).
func AssertNoNumericFinancialFields(v any) error {
	return assertNoNumericFinancialRec(v, 0)
}

func assertNoNumericFinancialRec(v any, depth int) error {
	if depth > MaxJSONDepth {
		return errors.New("JSON depth exceeded during financial field verification")
	}
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if _, isFin := financialFieldSet[strings.ToLower(k)]; isFin {
				switch val.(type) {
				case json.Number, float64, float32, int, int64, int32, uint, uint64:
					return fmt.Errorf("financial field %q must be a decimal string, never a JSON number", SanitizeForDisplay(k))
				}
			}
			if err := assertNoNumericFinancialRec(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := assertNoNumericFinancialRec(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// AssertNoCredentialLeak recursively verifies that no key or string value in v
// embeds Paymos API keys, signing secrets, webhook secrets, or Authorization headers.
func AssertNoCredentialLeak(v any) error {
	return assertNoCredentialLeakRec(v, 0)
}

func assertNoCredentialLeakRec(v any, depth int) error {
	if depth > MaxJSONDepth {
		return errors.New("JSON depth exceeded during credential leak check")
	}
	switch x := v.(type) {
	case string:
		if ContainsNonWidgetSecretPrefix(x) || !IsCleanAllowingWidgetToken(x) {
			return errors.New("payload contains disallowed credential material")
		}
	case map[string]any:
		for k, val := range x {
			if ContainsNonWidgetSecretPrefix(k) || !IsCleanAllowingWidgetToken(k) {
				return errors.New("payload key contains disallowed credential material")
			}
			if err := assertNoCredentialLeakRec(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := assertNoCredentialLeakRec(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// PartitionKey builds a strict "<live|test>:<id>" storage isolation key so sandbox
// and production events never collide even if resource IDs match.
func PartitionKey(isTest bool, resourceID string) (string, error) {
	if resourceID == "" || ContainsControlChar(resourceID) || strings.TrimSpace(resourceID) != resourceID {
		return "", errors.New("resourceID must be non-empty without whitespace or control characters")
	}
	if strings.ContainsRune(resourceID, ':') {
		return "", errors.New("resourceID must not contain ':'")
	}
	if isTest {
		return "test:" + resourceID, nil
	}
	return "live:" + resourceID, nil
}

// MoneyAmount represents an atomic same-domain (amount, currency) pair so fiat order
// amounts can NEVER be cross-attributed to crypto settlement assets (e.g. USDT/XAUT).
type MoneyAmount struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
	Domain   string `json:"domain"` // "order" (fiat or crypto invoice) or "settlement" (crypto)
}

// NewOrderAmount constructs a validated atomic order-domain (amount, currency) pair.
func NewOrderAmount(amount, currency string) (MoneyAmount, error) {
	normAmt, normCur, err := ValidateAmountForCurrency(amount, currency)
	if err != nil {
		return MoneyAmount{}, err
	}
	return MoneyAmount{Amount: normAmt, Currency: normCur, Domain: "order"}, nil
}

// NewSettlementAmount constructs a validated atomic crypto settlement-domain (amount, currency) pair.
func NewSettlementAmount(amount, currency string) (MoneyAmount, error) {
	normCur, _, err := ValidateCryptoCurrency(currency)
	if err != nil {
		return MoneyAmount{}, err
	}
	if err := ValidateNonNegativeDecimal18(amount); err != nil {
		return MoneyAmount{}, err
	}
	return MoneyAmount{Amount: amount, Currency: normCur, Domain: "settlement"}, nil
}

// InvoiceState holds reconciled, domain-isolated Paymos invoice state for a single
// "<live|test>:<invoice_id>" partition.
type InvoiceState struct {
	InvoiceID       string
	ProjectID       string
	ExternalOrderID string
	IsTest          bool
	Status          InvoiceStatus
	IsFinal         bool
	Order           *MoneyAmount
	Settlement      *MoneyAmount
	Network         string
	ChainID         *int64
	PaymentURL      string
	ExpiresAt       int64
	PaidLateAt      int64
	LastEventID     string
	LastEventType   string
	LastOccurredAt  int64
	Revision        int64
}

// InvoiceReconcileResult describes the outcome of reconciling an incoming invoice update.
type InvoiceReconcileResult struct {
	Applied  bool
	Reason   string // "created", "applied", "reorg_rewind", "paid_late_recorded", "idempotent_noop", "rejected_*"
	Previous *InvoiceState
	Current  InvoiceState
}

// Clone returns a deep copy of InvoiceState so callers cannot alias internal pointers.
func (s InvoiceState) Clone() InvoiceState {
	cp := s
	if s.Order != nil {
		o := *s.Order
		cp.Order = &o
	}
	if s.Settlement != nil {
		st := *s.Settlement
		cp.Settlement = &st
	}
	if s.ChainID != nil {
		c := *s.ChainID
		cp.ChainID = &c
	}
	return cp
}

// SanitizeInvoiceState strictly validates all invariants of an InvoiceState snapshot.
func SanitizeInvoiceState(s InvoiceState) (InvoiceState, error) {
	invID, err := ValidateInvoiceID(s.InvoiceID)
	if err != nil {
		return InvoiceState{}, err
	}
	s.InvoiceID = invID

	if s.ProjectID != "" {
		prjID, err := ValidateProjectID(s.ProjectID)
		if err != nil {
			return InvoiceState{}, err
		}
		s.ProjectID = prjID
	}

	if s.ExternalOrderID != "" {
		extID, err := validateExternalOrderIDImpl(s.ExternalOrderID, 200, false)
		if err != nil {
			return InvoiceState{}, err
		}
		s.ExternalOrderID = extID
	}

	st, ok := ParseInvoiceStatus(string(s.Status))
	if !ok {
		return InvoiceState{}, fmt.Errorf("invalid invoice status: %q", SanitizeForDisplay(string(s.Status)))
	}
	s.Status = st
	if s.IsFinal && !s.Status.IsTerminal() {
		return InvoiceState{}, errors.New("non-terminal invoice status cannot have is_final=true")
	}
	if s.Status.IsTerminal() {
		s.IsFinal = true
	}

	if s.Order != nil {
		if s.Order.Domain != "" && s.Order.Domain != "order" {
			return InvoiceState{}, errors.New("order amount has wrong monetary domain")
		}
		ord, err := NewOrderAmount(s.Order.Amount, s.Order.Currency)
		if err != nil {
			return InvoiceState{}, fmt.Errorf("invalid order amount: %w", err)
		}
		s.Order = &ord
	}

	if s.Settlement != nil {
		if s.Settlement.Domain != "" && s.Settlement.Domain != "settlement" {
			return InvoiceState{}, errors.New("settlement amount has wrong monetary domain")
		}
		stl, err := NewSettlementAmount(s.Settlement.Amount, s.Settlement.Currency)
		if err != nil {
			return InvoiceState{}, fmt.Errorf("invalid settlement amount: %w", err)
		}
		s.Settlement = &stl
	}

	if s.Network != "" {
		wireNet, err := ValidateDepositNetwork(s.Network)
		if err != nil {
			return InvoiceState{}, err
		}
		s.Network = wireNet
	}

	if s.ChainID != nil {
		if !IsValidChainID(*s.ChainID, s.IsTest) {
			return InvoiceState{}, fmt.Errorf("chain_id %d is not valid for is_test=%t", *s.ChainID, s.IsTest)
		}
		if s.Network != "" {
			if expected, ok := NetworkChainID(s.Network); ok {
				if s.IsTest && s.Network == "TON" {
					if *s.ChainID != ChainIDTON && *s.ChainID != ChainIDTONTestnet {
						return InvoiceState{}, fmt.Errorf("chain_id %d conflicts with network %s", *s.ChainID, s.Network)
					}
				} else if *s.ChainID != expected {
					return InvoiceState{}, fmt.Errorf("chain_id %d conflicts with network %s", *s.ChainID, s.Network)
				}
			}
		}
	}

	if s.PaymentURL != "" {
		checkedURL, err := ValidateCheckoutURLForInvoice(s.PaymentURL, s.InvoiceID)
		if err != nil {
			return InvoiceState{}, err
		}
		s.PaymentURL = checkedURL
	}

	if s.ExpiresAt < 0 || s.ExpiresAt > MaxUnixTimestamp {
		return InvoiceState{}, errors.New("expires_at out of valid Unix second bounds")
	}
	if s.PaidLateAt < 0 || s.PaidLateAt > MaxUnixTimestamp {
		return InvoiceState{}, errors.New("paid_late_at out of valid Unix second bounds")
	}
	if s.PaidLateAt > 0 {
		if s.Status != InvoiceExpired && s.Status != InvoiceUnderpaid {
			return InvoiceState{}, errors.New("paid_late_at is only valid on expired or underpaid invoices")
		}
		if s.ExpiresAt > 0 && s.PaidLateAt < s.ExpiresAt {
			return InvoiceState{}, errors.New("paid_late_at must be >= expires_at")
		}
	}
	if s.LastOccurredAt < 0 || s.LastOccurredAt > MaxUnixTimestamp {
		return InvoiceState{}, errors.New("last_occurred_at out of valid Unix second bounds")
	}
	if s.LastEventID != "" {
		if err := ValidateWebhookIdentifier(s.LastEventID); err != nil {
			return InvoiceState{}, err
		}
	}
	if s.LastEventType != "" && !IsWebhookEventType(s.LastEventType) {
		return InvoiceState{}, errors.New("invalid last_event_type")
	}

	return s.Clone(), nil
}

// ReconcileInvoiceState applies canonical monotonic Paymos 9-state reconciliation:
//   - Environment isolation (live != sandbox).
//   - InvoiceID match.
//   - Terminal statuses NEVER transition to a different status.
//   - cancelled strictly from awaiting_client ONLY.
//   - Stale occurred_at (< existing.LastOccurredAt) AND untimestamped overwrites
//     of timestamped state are REJECTED on ALL non-terminal and same-terminal updates.
//   - Reorg rewinds (confirming / underpaid_waiting -> awaiting_payment) require
//     non-stale occurred_at >= existing.LastOccurredAt.
//   - invoice.paid_late preserves expired/underpaid + is_final === true + write-once
//     paid_late_at >= expires_at + strict immutability of stored expires_at.
//   - Atomic same-domain (amount, currency) updates (Order never mixed with Settlement).
func ReconcileInvoiceState(existing *InvoiceState, incoming InvoiceState) (InvoiceReconcileResult, error) {
	inc, err := SanitizeInvoiceState(incoming)
	if err != nil {
		return InvoiceReconcileResult{}, err
	}

	// Special validation for incoming invoice.paid_late without existing state.
	isPaidLateEvent := inc.LastEventType == "invoice.paid_late"
	if isPaidLateEvent {
		if inc.Status != InvoiceExpired && inc.Status != InvoiceUnderpaid {
			return InvoiceReconcileResult{}, errors.New("invoice.paid_late must preserve expired or underpaid status")
		}
		if !inc.IsFinal {
			return InvoiceReconcileResult{}, errors.New("invoice.paid_late requires is_final === true")
		}
		if inc.PaidLateAt == 0 {
			if inc.LastOccurredAt > 0 {
				inc.PaidLateAt = inc.LastOccurredAt
			} else {
				return InvoiceReconcileResult{}, errors.New("invoice.paid_late requires a valid paid_late_at timestamp")
			}
		}
		if inc.ExpiresAt > 0 && inc.PaidLateAt < inc.ExpiresAt {
			return InvoiceReconcileResult{}, errors.New("invoice.paid_late paid_late_at must be >= expires_at")
		}
	}

	if existing == nil {
		inc.Revision = 1
		return InvoiceReconcileResult{
			Applied: true,
			Reason:  "created",
			Current: inc.Clone(),
		}, nil
	}

	cur, err := SanitizeInvoiceState(*existing)
	if err != nil {
		return InvoiceReconcileResult{}, fmt.Errorf("existing invoice state invalid: %w", err)
	}
	prevCopy := cur.Clone()

	if cur.InvoiceID != inc.InvoiceID {
		return InvoiceReconcileResult{Applied: false, Reason: "rejected_invoice_id_mismatch", Previous: &prevCopy, Current: cur}, errors.New("invoice_id mismatch")
	}
	if cur.IsTest != inc.IsTest {
		return InvoiceReconcileResult{Applied: false, Reason: "rejected_environment_mismatch", Previous: &prevCopy, Current: cur}, errors.New("live/sandbox environment mismatch")
	}

	// Immutable expires_at guard: once recorded, expires_at MUST NEVER be mutated.
	effectiveExpiresAt := cur.ExpiresAt
	if effectiveExpiresAt == 0 && inc.ExpiresAt > 0 {
		effectiveExpiresAt = inc.ExpiresAt
	}

	// Dedicated invoice.paid_late reconciliation path.
	if isPaidLateEvent {
		if cur.Status != InvoiceExpired && cur.Status != InvoiceUnderpaid {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "rejected_paid_late_non_eligible_status",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}
		if cur.Status != inc.Status {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "rejected_paid_late_status_mutation",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}
		// Reject stale or untimestamped overwrite of timestamped state.
		if cur.LastOccurredAt > 0 {
			if inc.LastOccurredAt == 0 || inc.LastOccurredAt < cur.LastOccurredAt {
				return InvoiceReconcileResult{
					Applied:  false,
					Reason:   "rejected_stale_timestamp",
					Previous: &prevCopy,
					Current:  cur,
				}, nil
			}
		}
		// Validate paid_late_at against IMMUTABLE stored expires_at!
		if effectiveExpiresAt > 0 && inc.PaidLateAt < effectiveExpiresAt {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "rejected_paid_late_before_expiry",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}
		// Write-once paid_late_at: never overwrite once recorded.
		if cur.PaidLateAt > 0 {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "idempotent_noop",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}

		next := mergeNonFinancialMetadata(cur, inc, effectiveExpiresAt)
		next.Status = cur.Status // strictly preserve expired/underpaid
		next.IsFinal = true      // strictly preserve is_final === true
		next.PaidLateAt = inc.PaidLateAt
		next.Revision = cur.Revision + 1
		return InvoiceReconcileResult{
			Applied:  true,
			Reason:   "paid_late_recorded",
			Previous: &prevCopy,
			Current:  next,
		}, nil
	}

	// Enforce strict 9-state transition rules (including terminal immutability and
	// cancelled strictly from awaiting_client ONLY).
	if !CanTransitionInvoiceStatus(cur.Status, inc.Status) {
		reason := "rejected_invalid_transition"
		if cur.Status.IsTerminal() {
			reason = "rejected_terminal_immutable"
		} else if inc.Status == InvoiceCancelled && cur.Status != InvoiceAwaitingClient {
			reason = "rejected_cancel_only_from_awaiting_client"
		}
		return InvoiceReconcileResult{
			Applied:  false,
			Reason:   reason,
			Previous: &prevCopy,
			Current:  cur,
		}, nil
	}

	// Reject stale timestamps AND untimestamped overwrites of timestamped state
	// on ALL non-terminal and same-terminal transitions (including reorg rewinds).
	if cur.LastOccurredAt > 0 {
		if inc.LastOccurredAt == 0 {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "rejected_untimestamped_overwrite",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}
		if inc.LastOccurredAt < cur.LastOccurredAt {
			return InvoiceReconcileResult{
				Applied:  false,
				Reason:   "rejected_stale_timestamp",
				Previous: &prevCopy,
				Current:  cur,
			}, nil
		}
	}

	// For reorg rewinds (confirming / underpaid_waiting -> awaiting_payment),
	// require a positive timestamp even if existing had none.
	isReorg := IsReorgRewindTransition(cur.Status, inc.Status)
	if isReorg && inc.LastOccurredAt == 0 {
		return InvoiceReconcileResult{
			Applied:  false,
			Reason:   "rejected_reorg_missing_timestamp",
			Previous: &prevCopy,
			Current:  cur,
		}, nil
	}

	// Same-status duplicate event with identical event_id -> idempotent no-op.
	if cur.Status == inc.Status && inc.LastEventID != "" && inc.LastEventID == cur.LastEventID {
		return InvoiceReconcileResult{
			Applied:  false,
			Reason:   "idempotent_noop",
			Previous: &prevCopy,
			Current:  cur,
		}, nil
	}

	// Prevent mutating an already-terminal invoice via same-status replay unless
	// enriching missing metadata at a non-stale timestamp; never clear PaidLateAt
	// or mutate stored ExpiresAt.
	next := mergeNonFinancialMetadata(cur, inc, effectiveExpiresAt)
	next.Status = inc.Status
	next.IsFinal = inc.Status.IsTerminal()
	if cur.PaidLateAt > 0 {
		next.PaidLateAt = cur.PaidLateAt
	}
	next.Revision = cur.Revision + 1

	reason := "applied"
	if isReorg {
		reason = "reorg_rewind"
	} else if cur.Status == inc.Status {
		reason = "idempotent_refresh"
	}

	return InvoiceReconcileResult{
		Applied:  true,
		Reason:   reason,
		Previous: &prevCopy,
		Current:  next,
	}, nil
}

func chainIDMatchesNetwork(network string, chainID int64, isTest bool) bool {
	if network == "" {
		return true
	}
	expected, ok := NetworkChainID(network)
	if !ok {
		return false
	}
	if isTest && network == "TON" {
		return chainID == ChainIDTON || chainID == ChainIDTONTestnet
	}
	return chainID == expected
}

func mergeNonFinancialMetadata(cur, inc InvoiceState, immutableExpiresAt int64) InvoiceState {
	next := cur.Clone()
	next.ExpiresAt = immutableExpiresAt
	terminalLock := cur.Status.IsTerminal()

	if inc.ProjectID != "" && next.ProjectID == "" {
		next.ProjectID = inc.ProjectID
	}
	if inc.ExternalOrderID != "" && next.ExternalOrderID == "" {
		next.ExternalOrderID = inc.ExternalOrderID
	}
	// [H7]: On terminal invoices, NEVER overwrite already-recorded financial or routing
	// fields (Order, Settlement, Network, ChainID, PaymentURL); only fill missing nil/empty ones.
	if inc.Order != nil && (!terminalLock || next.Order == nil) {
		ord := *inc.Order
		next.Order = &ord
	}
	if inc.Settlement != nil && (!terminalLock || next.Settlement == nil) {
		stl := *inc.Settlement
		next.Settlement = &stl
	}
	// [R2-H2]: Treat (Network, ChainID) as a coupled pair under terminalLock so
	// partial backfills can NEVER produce contradictory (Network, ChainID) states.
	if !terminalLock {
		if inc.Network != "" {
			next.Network = inc.Network
			if inc.ChainID == nil && next.ChainID != nil && !chainIDMatchesNetwork(next.Network, *next.ChainID, next.IsTest) {
				next.ChainID = nil
			}
		}
		if inc.ChainID != nil {
			if next.Network == "" || chainIDMatchesNetwork(next.Network, *inc.ChainID, next.IsTest) {
				cid := *inc.ChainID
				next.ChainID = &cid
			}
		}
	} else {
		switch {
		case next.Network == "" && next.ChainID == nil:
			if inc.Network != "" {
				next.Network = inc.Network
			}
			if inc.ChainID != nil {
				cid := *inc.ChainID
				next.ChainID = &cid
			}
		case next.Network != "" && next.ChainID == nil:
			if inc.ChainID != nil &&
				(inc.Network == "" || inc.Network == next.Network) &&
				chainIDMatchesNetwork(next.Network, *inc.ChainID, next.IsTest) {
				cid := *inc.ChainID
				next.ChainID = &cid
			}
		case next.Network == "" && next.ChainID != nil:
			if inc.Network != "" &&
				(inc.ChainID == nil || *inc.ChainID == *next.ChainID) &&
				chainIDMatchesNetwork(inc.Network, *next.ChainID, next.IsTest) {
				next.Network = inc.Network
			}
		}
	}
	if inc.PaymentURL != "" && (!terminalLock || next.PaymentURL == "") {
		next.PaymentURL = inc.PaymentURL
	}
	if inc.LastEventID != "" {
		next.LastEventID = inc.LastEventID
	}
	if inc.LastEventType != "" {
		next.LastEventType = inc.LastEventType
	}
	if inc.LastOccurredAt > next.LastOccurredAt {
		next.LastOccurredAt = inc.LastOccurredAt
	}
	return next
}

// InvoiceStateFromWebhookEvent extracts a validated InvoiceState snapshot from a verified invoice.* WebhookEvent.
func InvoiceStateFromWebhookEvent(ev WebhookEvent) (InvoiceState, error) {
	if ev.ResourceType != "invoice" || !strings.HasPrefix(ev.EventType, "invoice.") {
		return InvoiceState{}, errors.New("event is not an invoice webhook event")
	}
	isTest := ev.IsTest != nil && *ev.IsTest
	isFinal := ev.IsFinal != nil && *ev.IsFinal

	state := InvoiceState{
		InvoiceID:      ev.ResourceID,
		IsTest:         isTest,
		Status:         InvoiceStatus(ev.Status),
		IsFinal:        isFinal,
		LastEventID:    ev.EventID,
		LastEventType:  ev.EventType,
		LastOccurredAt: ev.OccurredAt,
	}

	if prj, ok := ev.Data["project_id"].(string); ok && prj != "" {
		state.ProjectID = prj
	}
	if rawURL, ok := ev.Data["payment_url"].(string); ok && rawURL != "" {
		state.PaymentURL = rawURL
	} else if rawURL, ok := ev.Data["hosted_checkout_url"].(string); ok && rawURL != "" {
		state.PaymentURL = rawURL
	}
	if exp, ok := StrictJSONInt64(ev.Data["expires_at"]); ok && exp > 0 {
		state.ExpiresAt = exp
	}
	if pl, ok := StrictJSONInt64(ev.Data["paid_late_at"]); ok && pl > 0 {
		state.PaidLateAt = pl
	}
	if cid, ok := StrictJSONSignedInt64(ev.Data["chain_id"]); ok {
		state.ChainID = &cid
	}

	if orderObj, ok := ev.Data["order"].(map[string]any); ok {
		if ext, ok := orderObj["external_id"].(string); ok && ext != "" {
			state.ExternalOrderID = ext
		}
		amt, ok1 := orderObj["amount"].(string)
		cur, ok2 := orderObj["currency"].(string)
		if ok1 && ok2 && amt != "" && cur != "" {
			ord, err := NewOrderAmount(amt, cur)
			if err != nil {
				return InvoiceState{}, err
			}
			state.Order = &ord
		}
	}

	if payObj, ok := ev.Data["payment"].(map[string]any); ok {
		if netCode, ok := payObj["network"].(string); ok && netCode != "" {
			state.Network = netCode
		}
		if cid, ok := StrictJSONSignedInt64(payObj["chain_id"]); ok {
			state.ChainID = &cid
		}
		if cur, ok := payObj["currency"].(string); ok && cur != "" {
			// Pick crypto settlement amount strictly from payment.* (never from order.amount!).
			var settleAmt string
			for _, k := range []string{"received", "paid", "credited", "expected"} {
				if s, ok := payObj[k].(string); ok && s != "" {
					settleAmt = s
					break
				}
			}
			if settleAmt != "" {
				stl, err := NewSettlementAmount(settleAmt, cur)
				if err != nil {
					return InvoiceState{}, err
				}
				state.Settlement = &stl
			}
		}
	}

	return SanitizeInvoiceState(state)
}

// ReconcileInvoiceEvent converts a verified invoice.* WebhookEvent into an InvoiceState
// and applies monotonic 9-state reconciliation against existing.
func ReconcileInvoiceEvent(existing *InvoiceState, ev WebhookEvent) (InvoiceReconcileResult, error) {
	inc, err := InvoiceStateFromWebhookEvent(ev)
	if err != nil {
		return InvoiceReconcileResult{}, err
	}
	return ReconcileInvoiceState(existing, inc)
}
