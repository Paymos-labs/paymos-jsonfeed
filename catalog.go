// Package paymosjsonfeed provides a zero-dependency Go 1.23+ JSON Feed 1.1
// library (https://jsonfeed.org/version/1.1) and a hardened Paymos Merchant
// API v1 / Webhook to JSON Feed 1.1 bridge.
//
// Paymos (https://paymos.io) is a custodial crypto payment processor with
// unified double-entry merchant balances per asset and self-serve onboarding.
// Paymos accepts 4 stablecoins (USDT, USDC, USD1, DAI; 2 invoice decimal
// places) and gold-backed XAUT (6 invoice decimal places, strictly separate
// from stablecoins) across 13 mainnet deposit networks and 11 withdrawal and
// Payment Channel networks (NEAR and SUI are deposit-only), with invoicing in
// 45 ISO 4217 fiat currencies or supported crypto assets. Incoming transfers
// carry a 1.0% standard processing fee (0.3% on request for high-volume
// merchants) and 0% Paymos withdrawal commission (disclosed subsidised network
// fee only).
package paymosjsonfeed

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// Version is the semantic version of github.com/Paymos-labs/paymos-jsonfeed.
	Version = "1.0.0"

	// UserAgent is the canonical Paymos client User-Agent header value.
	UserAgent = "paymos-jsonfeed/" + Version

	// CanonicalAPIBaseURL is the single shared Paymos Merchant API origin for
	// both Production (pk_live_* / rk_live_*) and Sandbox (pk_test_* / rk_test_*).
	CanonicalAPIBaseURL = "https://api.paymos.io"

	// APIHost is the canonical Paymos Merchant API hostname.
	APIHost = "api.paymos.io"

	// DashboardURL is the Paymos Merchant Dashboard origin.
	DashboardURL = "https://app.paymos.io"

	// CheckoutHost is the primary Paymos Hosted Checkout hostname.
	CheckoutHost = "checkout.paymos.io"

	// ShortCheckoutHost is the short Paymos Hosted Checkout hostname.
	ShortCheckoutHost = "pay.paymos.io"

	// CheckoutInvoicePrefix is the canonical Hosted Checkout URL prefix.
	CheckoutInvoicePrefix = "https://checkout.paymos.io/invoice/"

	// PayInvoicePrefix is the canonical short Hosted Checkout URL prefix.
	PayInvoicePrefix = "https://pay.paymos.io/i/"

	// HomepageURL is the official Paymos homepage URL.
	HomepageURL = "https://paymos.io"

	// DocsOverviewURL is the Paymos overview documentation URL.
	DocsOverviewURL = "https://paymos.io/docs/overview"

	// DocsWebhooksURL is the Paymos webhooks documentation URL.
	DocsWebhooksURL = "https://paymos.io/docs/webhooks"

	// DocsWebhookVerifyURL is the Paymos webhook verification documentation URL.
	DocsWebhookVerifyURL = "https://paymos.io/docs/webhooks/verify"

	// DocsSupportedCurrenciesURL is the Paymos supported currencies and networks reference URL.
	DocsSupportedCurrenciesURL = "https://paymos.io/docs/supported-currencies"

	// DocsTestingURL is the Paymos Sandbox testing documentation URL.
	DocsTestingURL = "https://paymos.io/docs/testing"

	// DocsErrorCodesURL is the Paymos RFC 9457 error codes documentation URL.
	DocsErrorCodesURL = "https://paymos.io/docs/errors/codes"

	// AuthorizationHeader is the HTTP Authorization header name.
	AuthorizationHeader = "Authorization"

	// AuthorizationScheme is the canonical Paymos Merchant API auth scheme.
	AuthorizationScheme = "HMAC-SHA256"

	// AuthorizationSchemePrefix is the canonical Paymos Authorization prefix.
	AuthorizationSchemePrefix = "HMAC-SHA256 "

	// RequestTimestampHeader is the canonical Paymos request timestamp header.
	RequestTimestampHeader = "X-Request-Timestamp"

	// WebhookSignatureHeader is the canonical Paymos webhook signature header.
	WebhookSignatureHeader = "X-Webhook-Signature"

	// DefaultWebhookToleranceSeconds is the default webhook replay window (+/- 300s).
	DefaultWebhookToleranceSeconds = int64(300)

	// MinWebhookToleranceSeconds is the minimum allowed webhook replay window.
	MinWebhookToleranceSeconds = int64(0)

	// MaxWebhookToleranceSeconds is the maximum allowed webhook replay window (24h).
	MaxWebhookToleranceSeconds = int64(86400)

	// MaxUnixTimestamp is the upper bound for canonical 12-digit Unix second timestamps.
	MaxUnixTimestamp = int64(999999999999)

	// MaxListUnixTimestamp is 9999-12-31T23:59:59Z used by Merchant API list filters.
	MaxListUnixTimestamp = int64(253402300799)

	// MaxWebhookHeaderBytes caps X-Webhook-Signature byte length.
	MaxWebhookHeaderBytes = 4096

	// MaxWebhookSignatures caps v1= digests in a single header.
	MaxWebhookSignatures = 16

	// MaxPayloadBytes caps inbound webhook, feed, and upstream API bodies to 1 MiB.
	MaxPayloadBytes = int64(1048576)

	// MaxWebhookPayloadBytes aliases MaxPayloadBytes for webhook verification.
	MaxWebhookPayloadBytes = MaxPayloadBytes

	// MaxResponseBytes caps upstream Paymos API response bodies to 1 MiB.
	MaxResponseBytes = MaxPayloadBytes

	// MaxJSONDepth caps JSON object/array nesting depth.
	MaxJSONDepth = 32

	// MaxJSONNumberLen caps JSON numeric token length.
	MaxJSONNumberLen = 64

	// MaxURLLength caps validated URL and path length.
	MaxURLLength = 2048

	// MaxPercentDecodePasses bounds iterative percent-decoding passes.
	MaxPercentDecodePasses = 6

	// MaxCancellationReasonUTF16 is the Paymos Merchant API UTF-16 code-unit limit
	// for invoice and withdrawal cancellation reasons.
	MaxCancellationReasonUTF16 = 500

	// ChainIDTRC20 is the canonical Paymos chain_id for Tron mainnet (TRC20).
	ChainIDTRC20 = int64(728126428)

	// ChainIDSOL is the canonical signed non-EVM chain_id for Solana mainnet.
	ChainIDSOL = int64(-2)

	// ChainIDTON is the canonical signed non-EVM chain_id for TON mainnet.
	ChainIDTON = int64(-239)

	// ChainIDNEAR is the canonical signed non-EVM chain_id for NEAR mainnet.
	ChainIDNEAR = int64(-15)

	// ChainIDSUI is the canonical signed non-EVM chain_id for Sui mainnet.
	ChainIDSUI = int64(-21)

	// ChainIDTONTestnet is the sandbox-only chain_id for TON testnet.
	// It is strictly rejected when is_test is false.
	ChainIDTONTestnet = int64(-3)
)

// InvoiceStatus enumerates the exact 9 canonical Paymos wire invoice statuses.
type InvoiceStatus string

const (
	InvoiceAwaitingClient   InvoiceStatus = "awaiting_client"
	InvoiceAwaitingPayment  InvoiceStatus = "awaiting_payment"
	InvoiceConfirming       InvoiceStatus = "confirming"
	InvoiceUnderpaidWaiting InvoiceStatus = "underpaid_waiting"
	InvoicePaid             InvoiceStatus = "paid"
	InvoicePaidOver         InvoiceStatus = "paid_over"
	InvoiceUnderpaid        InvoiceStatus = "underpaid"
	InvoiceExpired          InvoiceStatus = "expired"
	InvoiceCancelled        InvoiceStatus = "cancelled"
)

// IsTerminal reports whether s is one of the 5 terminal invoice statuses.
func (s InvoiceStatus) IsTerminal() bool {
	switch s {
	case InvoicePaid, InvoicePaidOver, InvoiceUnderpaid, InvoiceExpired, InvoiceCancelled:
		return true
	default:
		return false
	}
}

// IsSettled reports whether s is a paid terminal status (paid or paid_over).
func (s InvoiceStatus) IsSettled() bool {
	return s == InvoicePaid || s == InvoicePaidOver
}

// Category classifies s as "open", "settled", "failed", or "unknown".
func (s InvoiceStatus) Category() string {
	switch s {
	case InvoiceAwaitingClient, InvoiceAwaitingPayment, InvoiceConfirming, InvoiceUnderpaidWaiting:
		return "open"
	case InvoicePaid, InvoicePaidOver:
		return "settled"
	case InvoiceUnderpaid, InvoiceExpired, InvoiceCancelled:
		return "failed"
	default:
		return "unknown"
	}
}

// IsReorgRewindTransition reports whether moving from -> to is a legitimate
// blockchain reorg rewind (confirming/underpaid_waiting -> awaiting_payment).
func IsReorgRewindTransition(from, to InvoiceStatus) bool {
	return (from == InvoiceConfirming || from == InvoiceUnderpaidWaiting) && to == InvoiceAwaitingPayment
}

// CanTransitionInvoiceStatus enforces canonical Paymos 9-state invoice lifecycle rules:
//   - Terminal statuses NEVER transition to another status.
//   - Cancellation (-> cancelled) is allowed strictly from awaiting_client ONLY (or idempotently cancelled -> cancelled).
//   - Other terminal statuses (paid, paid_over, underpaid, expired) are reachable from any open state.
//   - Invoices past awaiting_client NEVER regress to awaiting_client.
//   - Reorg rewinds (confirming/underpaid_waiting -> awaiting_payment) are permitted when non-stale.
func CanTransitionInvoiceStatus(from, to InvoiceStatus) bool {
	if !IsInvoiceStatus(string(from)) || !IsInvoiceStatus(string(to)) {
		return false
	}
	if from == to {
		return true
	}
	if from.IsTerminal() {
		return false
	}
	if to == InvoiceCancelled {
		return from == InvoiceAwaitingClient
	}
	if to.IsTerminal() {
		return true
	}
	if to == InvoiceAwaitingClient {
		return false
	}
	return true
}

// WithdrawalStatus enumerates the canonical Paymos withdrawal statuses.
type WithdrawalStatus string

const (
	WithdrawalCreated       WithdrawalStatus = "created"
	WithdrawalPendingReview WithdrawalStatus = "pending_review"
	WithdrawalSigned        WithdrawalStatus = "signed"
	WithdrawalProcessing    WithdrawalStatus = "processing"
	WithdrawalCancelling    WithdrawalStatus = "cancelling"
	WithdrawalCompleted     WithdrawalStatus = "completed"
	WithdrawalFailed        WithdrawalStatus = "failed"
	WithdrawalCancelled     WithdrawalStatus = "cancelled"
)

// IsTerminal reports whether s is a terminal withdrawal status.
func (s WithdrawalStatus) IsTerminal() bool {
	return s == WithdrawalCompleted || s == WithdrawalFailed || s == WithdrawalCancelled
}

// PaymentChannelStatus enumerates the 3 canonical Paymos Payment Channel statuses.
type PaymentChannelStatus string

const (
	PaymentChannelActive       PaymentChannelStatus = "active"
	PaymentChannelBlocked      PaymentChannelStatus = "blocked"
	PaymentChannelProvisioning PaymentChannelStatus = "provisioning"
)

// PaymentChannelDepositStatus enumerates the 3 canonical Payment Channel deposit statuses.
type PaymentChannelDepositStatus string

const (
	DepositConfirming PaymentChannelDepositStatus = "confirming"
	DepositReorged    PaymentChannelDepositStatus = "reorged"
	DepositConfirmed  PaymentChannelDepositStatus = "confirmed"
)

// SupportedAsset describes a supported Paymos crypto settlement asset.
type SupportedAsset struct {
	Symbol          string
	Category        string // "stablecoin" or "gold_backed"
	InvoiceDecimals int
	Description     string
}

// SupportedNetwork describes a supported Paymos mainnet blockchain network.
type SupportedNetwork struct {
	Code                   string
	DisplayName            string
	AddressGroup           string
	ChainID                int64
	DepositsEnabled        bool
	WithdrawalsEnabled     bool
	PaymentChannelsEnabled bool
}

var (
	invoiceStatuses = []InvoiceStatus{
		InvoiceAwaitingClient,
		InvoiceAwaitingPayment,
		InvoiceConfirming,
		InvoiceUnderpaidWaiting,
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	terminalInvoiceStatuses = []InvoiceStatus{
		InvoicePaid,
		InvoicePaidOver,
		InvoiceUnderpaid,
		InvoiceExpired,
		InvoiceCancelled,
	}

	// Canonical 7 API withdrawal list/response statuses (plus "processing" accepted on webhook data.status).
	withdrawalListStatuses = []WithdrawalStatus{
		WithdrawalCreated,
		WithdrawalPendingReview,
		WithdrawalSigned,
		WithdrawalCancelling,
		WithdrawalCompleted,
		WithdrawalFailed,
		WithdrawalCancelled,
	}

	paymentChannelStatuses = []PaymentChannelStatus{
		PaymentChannelActive,
		PaymentChannelBlocked,
		PaymentChannelProvisioning,
	}

	paymentChannelDepositStatuses = []PaymentChannelDepositStatus{
		DepositConfirming,
		DepositReorged,
		DepositConfirmed,
	}

	// Closed set of 6 Payment Channel deposit feed blockage reason codes.
	depositBlockageReasons = map[string]struct{}{
		"booked_auth_missing": {},
		"inconsistent":        {},
		"deposit_missing":     {},
		"channel_missing":     {},
		"transfer_missing":    {},
		"not_confirmed":       {},
	}

	// Exact closed set of 18 canonical Paymos webhook event types.
	webhookEventTypes = []string{
		// Invoices (9)
		"invoice.awaiting_payment",
		"invoice.confirming",
		"invoice.underpaid_waiting",
		"invoice.paid",
		"invoice.paid_over",
		"invoice.underpaid",
		"invoice.expired",
		"invoice.cancelled",
		"invoice.paid_late",
		// Payment channel deposits (3)
		"payment_channel.deposit.confirming",
		"payment_channel.deposit.reorged",
		"payment_channel.deposit.confirmed",
		// Withdrawals (6)
		"withdrawal.created",
		"withdrawal.processing",
		"withdrawal.completed",
		"withdrawal.failed",
		"withdrawal.cancelled",
		"withdrawal.completion_rewound",
	}

	// 4 supported stablecoins (2 invoice decimal places).
	stablecoins = []string{"USDT", "USDC", "USD1", "DAI"}

	// 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
	goldBackedAssets = []string{"XAUT"}

	cryptoInvoiceDecimals = map[string]int{
		"USDT": 2,
		"USDC": 2,
		"USD1": 2,
		"DAI":  2,
		"XAUT": 6,
	}

	supportedAssets = []SupportedAsset{
		{Symbol: "USDT", Category: "stablecoin", InvoiceDecimals: 2, Description: "Tether USD stablecoin"},
		{Symbol: "USDC", Category: "stablecoin", InvoiceDecimals: 2, Description: "USD Coin stablecoin"},
		{Symbol: "USD1", Category: "stablecoin", InvoiceDecimals: 2, Description: "USD1 stablecoin"},
		{Symbol: "DAI", Category: "stablecoin", InvoiceDecimals: 2, Description: "DAI stablecoin"},
		{Symbol: "XAUT", Category: "gold_backed", InvoiceDecimals: 6, Description: "Tether Gold (gold-backed asset)"},
	}

	// 13 mainnet deposit networks.
	depositNetworks = []string{
		"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
		"OPTIMISM", "BASE", "TON", "AVAX", "SOL",
		"NEAR", "SUI", "PLASMA",
	}

	// 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
	withdrawalNetworks = []string{
		"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
		"OPTIMISM", "BASE", "TON", "AVAX", "SOL", "PLASMA",
	}

	depositOnlyNetworks = []string{"NEAR", "SUI"}

	evmNetworks = map[string]struct{}{
		"ERC20": {}, "BEP20": {}, "POLYGON": {}, "ARBITRUM": {},
		"OPTIMISM": {}, "BASE": {}, "AVAX": {}, "PLASMA": {},
	}

	networkChainIDs = map[string]int64{
		"ERC20":    1,
		"OPTIMISM": 10,
		"BEP20":    56,
		"POLYGON":  137,
		"BASE":     8453,
		"PLASMA":   9745,
		"ARBITRUM": 42161,
		"AVAX":     43114,
		"TRC20":    ChainIDTRC20,
		"SOL":      ChainIDSOL,
		"TON":      ChainIDTON,
		"NEAR":     ChainIDNEAR,
		"SUI":      ChainIDSUI,
	}

	nonEVMMainnetChainIDs = map[int64]struct{}{
		ChainIDTON:  {},
		ChainIDSOL:  {},
		ChainIDNEAR: {},
		ChainIDSUI:  {},
	}

	assetDepositNetworks = map[string][]string{
		"USDT": {"TRC20", "BEP20", "ERC20", "POLYGON", "ARBITRUM", "OPTIMISM", "TON", "AVAX", "SOL", "NEAR", "PLASMA"},
		"USDC": {"ERC20", "BASE", "ARBITRUM", "OPTIMISM", "POLYGON", "BEP20", "AVAX", "SOL", "NEAR", "SUI"},
		"USD1": {"ERC20", "SOL"},
		"DAI":  {"ERC20"},
		"XAUT": {"ERC20"},
	}

	assetWithdrawalNetworks = map[string][]string{
		"USDT": {"TRC20", "BEP20", "ERC20", "POLYGON", "ARBITRUM", "OPTIMISM", "TON", "AVAX", "SOL", "PLASMA"},
		"USDC": {"ERC20", "BASE", "ARBITRUM", "OPTIMISM", "POLYGON", "BEP20", "AVAX", "SOL"},
		"USD1": {"ERC20", "SOL"},
		"DAI":  {"ERC20"},
		"XAUT": {"ERC20"},
	}

	supportedNetworks = []SupportedNetwork{
		{Code: "TRC20", DisplayName: "Tron", AddressGroup: "Tron", ChainID: ChainIDTRC20, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "ERC20", DisplayName: "Ethereum", AddressGroup: "EVM", ChainID: 1, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "BEP20", DisplayName: "BNB Smart Chain", AddressGroup: "EVM", ChainID: 56, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "POLYGON", DisplayName: "Polygon", AddressGroup: "EVM", ChainID: 137, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "ARBITRUM", DisplayName: "Arbitrum", AddressGroup: "EVM", ChainID: 42161, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "OPTIMISM", DisplayName: "Optimism", AddressGroup: "EVM", ChainID: 10, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "BASE", DisplayName: "Base", AddressGroup: "EVM", ChainID: 8453, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "TON", DisplayName: "TON", AddressGroup: "TON", ChainID: ChainIDTON, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "AVAX", DisplayName: "Avalanche", AddressGroup: "EVM", ChainID: 43114, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "SOL", DisplayName: "Solana", AddressGroup: "Solana", ChainID: ChainIDSOL, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
		{Code: "NEAR", DisplayName: "NEAR", AddressGroup: "NEAR", ChainID: ChainIDNEAR, DepositsEnabled: true, WithdrawalsEnabled: false, PaymentChannelsEnabled: false},
		{Code: "SUI", DisplayName: "Sui", AddressGroup: "Sui", ChainID: ChainIDSUI, DepositsEnabled: true, WithdrawalsEnabled: false, PaymentChannelsEnabled: false},
		{Code: "PLASMA", DisplayName: "Plasma", AddressGroup: "EVM", ChainID: 9745, DepositsEnabled: true, WithdrawalsEnabled: true, PaymentChannelsEnabled: true},
	}

	networkToWireCode = map[string]string{
		"TRON":      "TRC20",
		"TRC20":     "TRC20",
		"ETH":       "ERC20",
		"ETHEREUM":  "ERC20",
		"ERC20":     "ERC20",
		"BSC":       "BEP20",
		"BEP20":     "BEP20",
		"POLYGON":   "POLYGON",
		"ARBITRUM":  "ARBITRUM",
		"OPTIMISM":  "OPTIMISM",
		"BASE":      "BASE",
		"TON":       "TON",
		"AVALANCHE": "AVAX",
		"AVAX":      "AVAX",
		"SOLANA":    "SOL",
		"SOL":       "SOL",
		"NEAR":      "NEAR",
		"SUI":       "SUI",
		"PLASMA":    "PLASMA",
	}

	// Exact 45 ISO 4217 fiat invoicing currencies mapped to minor-unit precision:
	// 4 zero-decimal (JPY, KRW, VND, CLP), 2 three-decimal (BHD, KWD), 39 two-decimal.
	fiatMinorUnits = map[string]int{
		// Zero-decimal (4)
		"JPY": 0, "KRW": 0, "VND": 0, "CLP": 0,
		// Three-decimal (2)
		"BHD": 3, "KWD": 3,
		// Two-decimal (39)
		"USD": 2, "EUR": 2, "GBP": 2, "CHF": 2, "CAD": 2,
		"AUD": 2, "NZD": 2, "PLN": 2, "CZK": 2, "DKK": 2,
		"SEK": 2, "NOK": 2, "HUF": 2, "RUB": 2, "UAH": 2,
		"GEL": 2, "CNY": 2, "HKD": 2, "INR": 2, "IDR": 2,
		"MYR": 2, "PHP": 2, "THB": 2, "PKR": 2, "SGD": 2,
		"BRL": 2, "MXN": 2, "ARS": 2, "TRY": 2, "AED": 2,
		"ILS": 2, "NGN": 2, "ZAR": 2, "BDT": 2, "BMD": 2,
		"LKR": 2, "MMK": 2, "SAR": 2, "TWD": 2,
	}

	fiatCurrenciesOrdered = []string{
		"JPY", "KRW", "VND", "CLP",
		"BHD", "KWD",
		"USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
		"PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
		"RUB", "UAH", "GEL",
		"CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
		"BRL", "MXN", "ARS",
		"TRY", "AED", "ILS", "NGN", "ZAR",
		"BDT", "BMD", "LKR", "MMK", "SAR", "TWD",
	}

	invoiceStatusSet         = toInvoiceStatusSet(invoiceStatuses)
	terminalInvoiceStatusSet = toInvoiceStatusSet(terminalInvoiceStatuses)
	withdrawalListStatusSet  = toWithdrawalStatusSet(withdrawalListStatuses)
	paymentChannelStatusSet  = toPaymentChannelStatusSet(paymentChannelStatuses)
	depositStatusSet         = toDepositStatusSet(paymentChannelDepositStatuses)
	webhookEventTypeSet      = toStringSet(webhookEventTypes)
	stablecoinSet            = toStringSet(stablecoins)
	goldBackedSet            = toStringSet(goldBackedAssets)
	depositNetworkSet        = toStringSet(depositNetworks)
	withdrawalNetworkSet     = toStringSet(withdrawalNetworks)
	depositOnlyNetworkSet    = toStringSet(depositOnlyNetworks)
)

func toStringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toInvoiceStatusSet(items []InvoiceStatus) map[InvoiceStatus]struct{} {
	out := make(map[InvoiceStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toWithdrawalStatusSet(items []WithdrawalStatus) map[WithdrawalStatus]struct{} {
	out := make(map[WithdrawalStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toPaymentChannelStatusSet(items []PaymentChannelStatus) map[PaymentChannelStatus]struct{} {
	out := make(map[PaymentChannelStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

func toDepositStatusSet(items []PaymentChannelDepositStatus) map[PaymentChannelDepositStatus]struct{} {
	out := make(map[PaymentChannelDepositStatus]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

// InvoiceStatuses returns a defensive copy of all 9 canonical invoice statuses.
func InvoiceStatuses() []InvoiceStatus { return slices.Clone(invoiceStatuses) }

// TerminalInvoiceStatuses returns a defensive copy of the 5 terminal invoice statuses.
func TerminalInvoiceStatuses() []InvoiceStatus { return slices.Clone(terminalInvoiceStatuses) }

// IsInvoiceStatus reports whether s is one of the 9 canonical Paymos invoice statuses.
func IsInvoiceStatus(s string) bool {
	_, ok := invoiceStatusSet[InvoiceStatus(s)]
	return ok
}

// ParseInvoiceStatus parses a canonical lowercase wire invoice status string.
func ParseInvoiceStatus(s string) (InvoiceStatus, bool) {
	if s == "" || ContainsControlChar(s) || strings.TrimSpace(s) != s {
		return "", false
	}
	if IsInvoiceStatus(s) {
		return InvoiceStatus(s), true
	}
	return "", false
}

// IsWithdrawalListStatus reports whether s is one of the 7 canonical withdrawal API statuses.
func IsWithdrawalListStatus(s string) bool {
	_, ok := withdrawalListStatusSet[WithdrawalStatus(s)]
	return ok
}

// IsPaymentChannelStatus reports whether s is one of active, blocked, provisioning.
func IsPaymentChannelStatus(s string) bool {
	_, ok := paymentChannelStatusSet[PaymentChannelStatus(s)]
	return ok
}

// IsPaymentChannelDepositStatus reports whether s is confirming, reorged, or confirmed.
func IsPaymentChannelDepositStatus(s string) bool {
	_, ok := depositStatusSet[PaymentChannelDepositStatus(s)]
	return ok
}

// IsDepositBlockageReason reports whether reason is one of the 6 closed deposit feed blockage codes.
func IsDepositBlockageReason(reason string) bool {
	_, ok := depositBlockageReasons[reason]
	return ok
}

// WebhookEventTypes returns a defensive copy of all 18 canonical webhook event types.
func WebhookEventTypes() []string { return slices.Clone(webhookEventTypes) }

// IsWebhookEventType reports whether s is one of the 18 canonical Paymos webhook event types.
func IsWebhookEventType(s string) bool {
	_, ok := webhookEventTypeSet[s]
	return ok
}

// Stablecoins returns a defensive copy of the 4 Paymos stablecoins (USDT, USDC, USD1, DAI).
func Stablecoins() []string { return slices.Clone(stablecoins) }

// GoldBackedAssets returns a defensive copy of Paymos gold-backed assets (XAUT).
func GoldBackedAssets() []string { return slices.Clone(goldBackedAssets) }

// CryptoCurrencies returns a defensive copy of all 5 supported crypto settlement assets.
func CryptoCurrencies() []string {
	out := make([]string, 0, len(stablecoins)+len(goldBackedAssets))
	out = append(out, stablecoins...)
	out = append(out, goldBackedAssets...)
	return out
}

// SupportedAssets returns a defensive copy of all 5 crypto asset descriptors.
func SupportedAssets() []SupportedAsset { return slices.Clone(supportedAssets) }

// IsStablecoin reports whether code is one of the 4 Paymos stablecoins (never XAUT).
func IsStablecoin(code string) bool {
	_, ok := stablecoinSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsGoldBackedAsset reports whether code is gold-backed XAUT.
func IsGoldBackedAsset(code string) bool {
	_, ok := goldBackedSet[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsCryptoCurrency reports whether code is one of the 5 supported Paymos crypto assets.
func IsCryptoCurrency(code string) bool {
	_, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// CryptoInvoiceDecimals returns the invoice decimal precision for a Paymos crypto asset
// (2 for USDT/USDC/USD1/DAI; 6 for gold-backed XAUT).
func CryptoInvoiceDecimals(code string) (int, bool) {
	dec, ok := cryptoInvoiceDecimals[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// AssetKind classifies currency as "stablecoin", "gold_backed", "fiat", or "unknown".
func AssetKind(currency string) string {
	switch {
	case IsStablecoin(currency):
		return "stablecoin"
	case IsGoldBackedAsset(currency):
		return "gold_backed"
	case IsFiatCurrency(currency):
		return "fiat"
	default:
		return "unknown"
	}
}

// DepositNetworks returns a copy of all 13 mainnet Paymos deposit networks.
func DepositNetworks() []string { return slices.Clone(depositNetworks) }

// WithdrawalNetworks returns a copy of all 11 mainnet Paymos withdrawal and Payment Channel networks.
func WithdrawalNetworks() []string { return slices.Clone(withdrawalNetworks) }

// PaymentChannelNetworks returns a copy of all 11 mainnet Payment Channel networks.
func PaymentChannelNetworks() []string { return slices.Clone(withdrawalNetworks) }

// DepositOnlyNetworks returns a copy of the 2 deposit-only networks (NEAR, SUI).
func DepositOnlyNetworks() []string { return slices.Clone(depositOnlyNetworks) }

// SupportedNetworks returns a copy of all 13 mainnet network descriptors.
func SupportedNetworks() []SupportedNetwork { return slices.Clone(supportedNetworks) }

// NetworkChainID returns the canonical Paymos chain_id for a mainnet deposit network code.
func NetworkChainID(network string) (int64, bool) {
	wire, err := ToWireNetwork(network)
	if err != nil {
		return 0, false
	}
	id, ok := networkChainIDs[wire]
	return id, ok
}

// IsValidChainID validates a Paymos chain_id integer:
//   - Positive integers (EVM networks + Tron mainnet 728126428)
//   - Signed negative mainnet non-EVM chain IDs (-239 TON, -2 SOL, -15 NEAR, -21 SUI)
//   - Testnet-only TON_TESTNET = -3 strictly when isTest is true (rejected on isTest == false).
func IsValidChainID(chainID int64, isTest bool) bool {
	if chainID > 0 {
		return true
	}
	if _, ok := nonEVMMainnetChainIDs[chainID]; ok {
		return true
	}
	if isTest && chainID == ChainIDTONTestnet {
		return true
	}
	return false
}

// IsEVMNetwork reports whether network is one of the 8 EVM Paymos networks.
func IsEVMNetwork(network string) bool {
	_, ok := evmNetworks[strings.ToUpper(strings.TrimSpace(network))]
	return ok
}

// IsAssetCompatibleWithNetwork reports whether currency is supported on network for deposits or withdrawals.
func IsAssetCompatibleWithNetwork(currency, network string, withdrawal bool) bool {
	cur := strings.ToUpper(strings.TrimSpace(currency))
	wire, err := ToWireNetwork(network)
	if err != nil {
		return false
	}
	var allowed []string
	if withdrawal {
		allowed = assetWithdrawalNetworks[cur]
	} else {
		allowed = assetDepositNetworks[cur]
	}
	return slices.Contains(allowed, wire)
}

// ToWireNetwork resolves a Paymos network name or wire code to its canonical API wire code.
func ToWireNetwork(network string) (string, error) {
	if network == "" || ContainsControlChar(network) || strings.TrimSpace(network) != network {
		return "", errors.New("network must be a canonical Paymos network code without whitespace or controls")
	}
	wire, ok := networkToWireCode[strings.ToUpper(network)]
	if !ok {
		return "", fmt.Errorf("unsupported Paymos network: %q", SanitizeForDisplay(network))
	}
	return wire, nil
}

// ValidateDepositNetwork resolves network to one of the 13 canonical mainnet deposit networks.
func ValidateDepositNetwork(network string) (string, error) {
	wire, err := ToWireNetwork(network)
	if err != nil {
		return "", err
	}
	if _, ok := depositNetworkSet[wire]; !ok {
		return "", fmt.Errorf("unsupported Paymos deposit network: %s", wire)
	}
	return wire, nil
}

// ValidateWithdrawalNetwork resolves network to one of the 11 withdrawal networks (rejecting NEAR/SUI).
func ValidateWithdrawalNetwork(network string) (string, error) {
	wire, err := ToWireNetwork(network)
	if err != nil {
		return "", err
	}
	if IsDepositOnlyNetwork(wire) {
		return "", fmt.Errorf("network %s is deposit-only and does not support withdrawals or Payment Channels", wire)
	}
	if _, ok := withdrawalNetworkSet[wire]; !ok {
		return "", fmt.Errorf("network %s does not support withdrawals", wire)
	}
	return wire, nil
}

// ValidatePaymentChannelNetwork resolves network to one of the 11 Payment Channel networks (rejecting NEAR/SUI).
func ValidatePaymentChannelNetwork(network string) (string, error) {
	return ValidateWithdrawalNetwork(network)
}

// IsDepositNetwork reports whether network is one of the 13 mainnet deposit networks.
func IsDepositNetwork(network string) bool {
	_, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	return ok
}

// IsWithdrawalNetwork reports whether network is one of the 11 mainnet withdrawal networks.
func IsWithdrawalNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, allowed := withdrawalNetworkSet[wire]
	return allowed
}

// IsPaymentChannelNetwork reports whether network is one of the 11 Payment Channel networks.
func IsPaymentChannelNetwork(network string) bool {
	return IsWithdrawalNetwork(network)
}

// IsDepositOnlyNetwork reports whether network is deposit-only (NEAR or SUI).
func IsDepositOnlyNetwork(network string) bool {
	wire, ok := networkToWireCode[strings.ToUpper(strings.TrimSpace(network))]
	if !ok {
		return false
	}
	_, depositOnly := depositOnlyNetworkSet[wire]
	return depositOnly
}

// FiatCurrencies returns a copy of all 45 supported ISO 4217 fiat currency codes.
func FiatCurrencies() []string { return slices.Clone(fiatCurrenciesOrdered) }

// FiatMinorUnits returns the ISO 4217 minor-unit decimal precision for a Paymos fiat currency.
func FiatMinorUnits(code string) (int, bool) {
	dec, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return dec, ok
}

// IsFiatCurrency reports whether code is one of the 45 supported ISO 4217 fiat currencies.
func IsFiatCurrency(code string) bool {
	_, ok := fiatMinorUnits[strings.ToUpper(strings.TrimSpace(code))]
	return ok
}

// IsSupportedCurrency reports whether code is one of the 50 supported invoicing currencies.
func IsSupportedCurrency(code string) bool {
	return IsCryptoCurrency(code) || IsFiatCurrency(code)
}

// CurrencyMinorUnits returns exact invoice decimal places for any supported crypto or fiat currency.
func CurrencyMinorUnits(code string) (int, bool) {
	if dec, ok := CryptoInvoiceDecimals(code); ok {
		return dec, true
	}
	return FiatMinorUnits(code)
}

// ValidateCurrency validates one of the 50 canonical uppercase Paymos invoicing currencies.
func ValidateCurrency(code string) (string, int, error) {
	if code == "" || ContainsControlChar(code) || strings.TrimSpace(code) != code {
		return "", 0, errors.New("currency must be a canonical currency code without whitespace or controls")
	}
	upper := strings.ToUpper(code)
	dec, ok := CurrencyMinorUnits(upper)
	if !ok {
		return "", 0, fmt.Errorf("unsupported Paymos currency: %q", SanitizeForDisplay(code))
	}
	return upper, dec, nil
}

// ValidateCryptoCurrency validates one of the 5 canonical Paymos crypto settlement assets.
func ValidateCryptoCurrency(code string) (string, int, error) {
	if code == "" || ContainsControlChar(code) || strings.TrimSpace(code) != code {
		return "", 0, errors.New("currency must be a canonical crypto asset symbol without whitespace or controls")
	}
	upper := strings.ToUpper(code)
	dec, ok := CryptoInvoiceDecimals(upper)
	if !ok {
		return "", 0, fmt.Errorf("unsupported Paymos crypto asset: %q", SanitizeForDisplay(code))
	}
	return upper, dec, nil
}

// ValidateAmountForCurrency validates a canonical positive decimal string amount
// against the exact invoice minor-unit precision of currency (0, 2, 3, or 6 dp).
func ValidateAmountForCurrency(amount, currency string) (string, string, error) {
	normCurrency, maxDecimals, err := ValidateCurrency(currency)
	if err != nil {
		return "", "", err
	}
	if err := validateCanonicalDecimal(amount, 20, maxDecimals, false); err != nil {
		return "", "", fmt.Errorf("currency %s: %w", normCurrency, err)
	}
	return amount, normCurrency, nil
}

// ValidatePositiveDecimal18 validates a positive canonical decimal string with up to 18 decimals.
func ValidatePositiveDecimal18(amount string) error {
	return validateCanonicalDecimal(amount, 20, 18, false)
}

// ValidateNonNegativeDecimal18 validates a non-negative canonical decimal string with up to 18 decimals.
func ValidateNonNegativeDecimal18(amount string) error {
	return validateCanonicalDecimal(amount, 20, 18, true)
}

// ValidateProductUnitAmount validates a canonical non-negative decimal string unit_amount.
func ValidateProductUnitAmount(amount string) (string, error) {
	if err := validateCanonicalDecimal(amount, 20, 18, true); err != nil {
		return "", err
	}
	return amount, nil
}

func validateCanonicalDecimal(amount string, maxIntDigits, maxFracDigits int, allowZero bool) error {
	if amount == "" || len(amount) > maxIntDigits+maxFracDigits+1 || ContainsControlChar(amount) || strings.TrimSpace(amount) != amount {
		return errors.New("amount must be a canonical decimal string")
	}
	dotIdx := -1
	for i := 0; i < len(amount); i++ {
		c := amount[i]
		if c == '.' {
			if dotIdx >= 0 {
				return errors.New("amount must contain at most one decimal point")
			}
			dotIdx = i
			continue
		}
		if c < '0' || c > '9' {
			return errors.New("amount must contain only ASCII digits and an optional decimal point")
		}
	}
	intPart := amount
	fracPart := ""
	if dotIdx >= 0 {
		intPart = amount[:dotIdx]
		fracPart = amount[dotIdx+1:]
		if intPart == "" || fracPart == "" {
			return errors.New("amount must have digits on both sides of the decimal point")
		}
		if maxFracDigits == 0 {
			return errors.New("currency has 0 decimal places and does not allow fractional amounts")
		}
		if len(fracPart) > maxFracDigits {
			return fmt.Errorf("allows at most %d decimal places", maxFracDigits)
		}
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return errors.New("amount must not have leading zeros")
	}
	if len(intPart) > maxIntDigits {
		return errors.New("amount integer part exceeds maximum supported length")
	}
	if !allowZero {
		hasNonZero := false
		for i := 0; i < len(amount); i++ {
			if amount[i] >= '1' && amount[i] <= '9' {
				hasNonZero = true
				break
			}
		}
		if !hasNonZero {
			return errors.New("amount must be strictly greater than zero")
		}
	}
	return nil
}

// UTF16Len returns the exact UTF-16 code-unit length of s (BMP = 1, astral = 2).
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// ValidateCancellationReason validates a Paymos invoice or withdrawal cancel reason
// (1..500 UTF-16 code units, non-empty after trim, no controls or credentials).
func ValidateCancellationReason(reason string) (string, error) {
	if !utf8.ValidString(reason) || ContainsControlChar(reason) {
		return "", errors.New("reason must be valid UTF-8 without control characters")
	}
	if strings.TrimSpace(reason) == "" {
		return "", errors.New("reason is required and must not be empty")
	}
	if UTF16Len(reason) > MaxCancellationReasonUTF16 {
		return "", fmt.Errorf("reason must not exceed %d UTF-16 code units", MaxCancellationReasonUTF16)
	}
	if ContainsAnchoredSecretPrefix(reason) || RedactSecrets(reason) != reason {
		return "", errors.New("reason must not contain Paymos credentials")
	}
	return reason, nil
}

// ValidatePrefixedID validates a canonical Paymos prefixed resource ID (inv_*, prj_*, wdr_*, pch_*, pcd_*).
func ValidatePrefixedID(id, prefix string) (string, error) {
	if id == "" || len(id) > 128 || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return "", fmt.Errorf("invalid Paymos %s* identifier", prefix)
	}
	if !strings.HasPrefix(id, prefix) || len(id) <= len(prefix) || strings.Contains(id, "..") {
		return "", fmt.Errorf("identifier must start with %q and contain a valid suffix", prefix)
	}
	for i := len(prefix); i < len(id); i++ {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("identifier %s* contains disallowed characters", prefix)
		}
	}
	if ContainsAnchoredSecretPrefix(id) {
		return "", errors.New("identifier must not contain Paymos credential prefixes")
	}
	return id, nil
}

// ValidateInvoiceID validates a canonical Paymos inv_* identifier.
func ValidateInvoiceID(id string) (string, error) { return ValidatePrefixedID(id, "inv_") }

// ValidateProjectID validates a canonical Paymos prj_* identifier.
func ValidateProjectID(id string) (string, error) { return ValidatePrefixedID(id, "prj_") }

// ValidateWithdrawalID validates a canonical Paymos wdr_* identifier.
func ValidateWithdrawalID(id string) (string, error) { return ValidatePrefixedID(id, "wdr_") }

// ValidatePaymentChannelID validates a canonical Paymos pch_* identifier.
func ValidatePaymentChannelID(id string) (string, error) { return ValidatePrefixedID(id, "pch_") }

// ValidatePaymentChannelDepositID validates a canonical Paymos pcd_* identifier.
func ValidatePaymentChannelDepositID(id string) (string, error) {
	return ValidatePrefixedID(id, "pcd_")
}

// ValidateInvoiceExternalOrderID validates external_order_id for POST /v1/invoices:
// 1..128 chars after trim, case-sensitive ban on lowercase "wgt_" (explicitly allowing "WGT_*").
func ValidateInvoiceExternalOrderID(raw string) (string, error) {
	return validateExternalOrderIDImpl(raw, 128, true)
}

// ValidateWithdrawalExternalOrderID validates external_order_id for withdrawals & refunds
// (1..200 chars, NO wgt_ ban, rejects real server credentials).
func ValidateWithdrawalExternalOrderID(raw string) (string, error) {
	return validateExternalOrderIDImpl(raw, 200, false)
}

// ValidatePaymentChannelExternalID validates external_id for Payment Channels (1..128 chars, NO wgt_ ban).
func ValidatePaymentChannelExternalID(raw string) (string, error) {
	return validateExternalOrderIDImpl(raw, 128, false)
}

func validateExternalOrderIDImpl(raw string, maxLen int, disallowLowerWidget bool) (string, error) {
	if raw == "" || !utf8.ValidString(raw) || ContainsControlChar(raw) {
		return "", fmt.Errorf("external identifier must be non-empty valid UTF-8 (<= %d chars)", maxLen)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxLen {
		return "", fmt.Errorf("external identifier must be 1..%d chars after trimming", maxLen)
	}
	if disallowLowerWidget && strings.HasPrefix(trimmed, "wgt_") {
		return "", errors.New(`external_order_id must not start with reserved lowercase "wgt_" prefix`)
	}
	if ContainsNonWidgetSecretPrefix(trimmed) {
		return "", errors.New("external identifier must not contain Paymos API or webhook credentials")
	}
	if !IsCleanAllowingWidgetToken(trimmed) {
		return "", errors.New("external identifier must not contain secrets")
	}
	return trimmed, nil
}

// ValidateClientID validates an optional invoice client_id (1..200 chars, no controls/credentials).
func ValidateClientID(id string) (string, error) {
	if id == "" || len(id) > 200 || !utf8.ValidString(id) || ContainsControlChar(id) || strings.TrimSpace(id) != id {
		return "", errors.New("client_id must be 1..200 valid UTF-8 bytes without leading/trailing whitespace or controls")
	}
	if ContainsAnchoredSecretPrefix(id) || RedactSecrets(id) != id {
		return "", errors.New("client_id must not contain Paymos credentials")
	}
	return id, nil
}

// ValidateCheckoutURL strictly validates a Paymos Hosted Checkout URL against the
// canonical allowlist:
//   - https://checkout.paymos.io/invoice/{invoice_id}
//   - https://pay.paymos.io/i/{invoice_id}
func ValidateCheckoutURL(raw string) (string, string, error) {
	if raw == "" || len(raw) > MaxURLLength {
		return "", "", errors.New("checkout URL must be non-empty and within 2048 bytes")
	}
	if !isPrintableASCIIOnly(raw) || ContainsControlChar(raw) {
		return "", "", errors.New("checkout URL must contain printable ASCII without whitespace or controls")
	}
	if !strings.HasPrefix(raw, "https://") {
		return "", "", errors.New("checkout URL must start with lowercase https://")
	}
	if strings.ContainsAny(raw, `\?#%@;{}|^<>"'`+"`") || strings.Contains(raw, "..") {
		return "", "", errors.New("checkout URL contains disallowed delimiters, percent-encoding, or traversal")
	}

	var invID string
	switch {
	case strings.HasPrefix(raw, CheckoutInvoicePrefix):
		invID = raw[len(CheckoutInvoicePrefix):]
	case strings.HasPrefix(raw, PayInvoicePrefix):
		invID = raw[len(PayInvoicePrefix):]
	default:
		return "", "", errors.New("checkout URL must use https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}")
	}

	if strings.ContainsRune(invID, '/') {
		return "", "", errors.New("checkout URL must not contain extra path segments")
	}
	cleanInvID, err := ValidateInvoiceID(invID)
	if err != nil {
		return "", "", errors.New("checkout URL contains invalid invoice_id")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Port() != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != raw {
		return "", "", errors.New("checkout URL failed canonical structural verification")
	}
	if parsed.Host != CheckoutHost && parsed.Host != ShortCheckoutHost {
		return "", "", errors.New("checkout URL host is not allowlisted")
	}
	return raw, cleanInvID, nil
}

// ValidateCheckoutURLForInvoice validates raw against the Hosted Checkout URL allowlist
// AND verifies exact binding to expectedInvoiceID.
func ValidateCheckoutURLForInvoice(raw, expectedInvoiceID string) (string, error) {
	checkedURL, invID, err := ValidateCheckoutURL(raw)
	if err != nil {
		return "", err
	}
	if expectedInvoiceID != "" && invID != expectedInvoiceID {
		return "", errors.New("checkout URL invoice_id does not match target invoice_id")
	}
	return checkedURL, nil
}

// ---------------------------------------------------------------------------
// Zero-dependency destination address validation (EVM, TRON Base58Check, TON, SOL)
// ---------------------------------------------------------------------------

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Index = func() [128]int8 {
	var tbl [128]int8
	for i := range tbl {
		tbl[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		tbl[base58Alphabet[i]] = int8(i)
	}
	return tbl
}()

func decodeBase58(s string) ([]byte, bool) {
	if s == "" || len(s) > 128 {
		return nil, false
	}
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == '1' {
		leadingZeros++
	}
	val := new(big.Int)
	radix := big.NewInt(58)
	digit := new(big.Int)
	for i := leadingZeros; i < len(s); i++ {
		c := s[i]
		if c >= 128 || base58Index[c] < 0 {
			return nil, false
		}
		val.Mul(val, radix)
		digit.SetInt64(int64(base58Index[c]))
		val.Add(val, digit)
	}
	raw := val.Bytes()
	out := make([]byte, leadingZeros+len(raw))
	copy(out[leadingZeros:], raw)
	return out, true
}

// ValidateTRONBase58CheckAddress strictly validates a 34-char TRON mainnet Base58Check
// address: starts with 'T', decodes to 25 bytes with 0x41 prefix and matching double-SHA-256 checksum.
func ValidateTRONBase58CheckAddress(addr string) error {
	if len(addr) != 34 || addr[0] != 'T' {
		return errors.New("TRC20 requires a 34-character TRON Base58Check address starting with 'T'")
	}
	decoded, ok := decodeBase58(addr)
	if !ok || len(decoded) != 25 || decoded[0] != 0x41 {
		return errors.New("invalid TRON Base58Check payload (expected 25 bytes with 0x41 prefix)")
	}
	h1 := sha256.Sum256(decoded[:21])
	h2 := sha256.Sum256(h1[:])
	if h2[0] != decoded[21] || h2[1] != decoded[22] || h2[2] != decoded[23] || h2[3] != decoded[24] {
		return errors.New("invalid TRON Base58Check double-SHA-256 checksum")
	}
	return nil
}

func crc16CCITT(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for bit := 0; bit < 8; bit++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func decodeTON48Base64(s string, urlSafe bool) ([]byte, bool) {
	if len(s) != 48 {
		return nil, false
	}
	const stdAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	const urlAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	alpha := stdAlpha
	if urlSafe {
		alpha = urlAlpha
	}
	out := make([]byte, 36)
	outIdx := 0
	for i := 0; i < 48; i += 4 {
		c0 := strings.IndexByte(alpha, s[i])
		c1 := strings.IndexByte(alpha, s[i+1])
		c2 := strings.IndexByte(alpha, s[i+2])
		c3 := strings.IndexByte(alpha, s[i+3])
		if c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0 {
			return nil, false
		}
		triple := (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
		out[outIdx] = byte((triple >> 16) & 0xFF)
		out[outIdx+1] = byte((triple >> 8) & 0xFF)
		out[outIdx+2] = byte(triple & 0xFF)
		outIdx += 3
	}
	return out, true
}

// ValidateTONAddress validates a TON mainnet raw workchain-0 ("0:" + 64 hex) or
// 48-char user-friendly Base64/Base64url address (EQ/UQ, workchain 0, valid CRC16-CCITT).
func ValidateTONAddress(addr string) error {
	if strings.HasPrefix(addr, "0:") && len(addr) == 66 {
		for i := 2; i < 66; i++ {
			if !isHexRune(rune(addr[i])) {
				return errors.New("TON raw address must contain 64 hex characters after '0:'")
			}
		}
		return nil
	}
	if len(addr) != 48 {
		return errors.New("TON requires a raw workchain-0 address (0:<64-hex>) or 48-char mainnet user-friendly address")
	}
	hasURL := strings.ContainsAny(addr, "-_")
	hasStd := strings.ContainsAny(addr, "+/")
	if hasURL && hasStd {
		return errors.New("TON user-friendly address mixes standard and URL-safe Base64 characters")
	}
	decoded, ok := decodeTON48Base64(addr, hasURL || !hasStd)
	if !ok {
		return errors.New("invalid TON user-friendly Base64 encoding")
	}
	tag := decoded[0]
	workchain := decoded[1]
	if tag != 0x11 && tag != 0x51 {
		return errors.New("TON user-friendly address must be mainnet (EQ or UQ; testnet tags rejected)")
	}
	if workchain != 0x00 {
		return errors.New("TON user-friendly address must target basechain workchain 0")
	}
	expectedCRC := (uint16(decoded[34]) << 8) | uint16(decoded[35])
	if crc16CCITT(decoded[:34]) != expectedCRC {
		return errors.New("invalid TON user-friendly address CRC16-CCITT checksum")
	}
	return nil
}

// ValidateDestinationAddress validates a withdrawal destination address for any of the
// 11 supported Paymos withdrawal networks (EVM, TRON Base58Check, TON, Solana).
func ValidateDestinationAddress(address, network string) error {
	if address == "" || len(address) > 256 || !utf8.ValidString(address) || ContainsControlChar(address) || strings.TrimSpace(address) != address {
		return errors.New("destination_address must be a non-empty string without whitespace or control characters")
	}
	if ContainsAnchoredSecretPrefix(address) || RedactSecrets(address) != address {
		return errors.New("destination_address must not contain credentials")
	}
	wireNet, err := ValidateWithdrawalNetwork(network)
	if err != nil {
		return err
	}
	if IsEVMNetwork(wireNet) {
		if len(address) != 42 || address[0] != '0' || address[1] != 'x' {
			return fmt.Errorf("%s requires a 42-character EVM address (0x + 40 hex)", wireNet)
		}
		for i := 2; i < 42; i++ {
			if !isHexRune(rune(address[i])) {
				return fmt.Errorf("%s EVM address contains non-hex characters", wireNet)
			}
		}
		return nil
	}
	switch wireNet {
	case "TRC20":
		return ValidateTRONBase58CheckAddress(address)
	case "TON":
		return ValidateTONAddress(address)
	case "SOL":
		if len(address) < 32 || len(address) > 44 {
			return errors.New("SOL requires a 32-byte Base58 Solana address")
		}
		decoded, ok := decodeBase58(address)
		if !ok || len(decoded) != 32 {
			return errors.New("SOL destination_address must decode to exactly 32 bytes")
		}
		return nil
	default:
		return fmt.Errorf("unsupported withdrawal network: %s", wireNet)
	}
}
