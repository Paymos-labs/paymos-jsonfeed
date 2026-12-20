# paymos-jsonfeed

Zero-dependency Go 1.23+ **JSON Feed 1.1** (`https://jsonfeed.org/version/1.1`) library, validator, and hardened **[Paymos](https://paymos.io)** payment/webhook feed bridge.

`github.com/Paymos-labs/paymos-jsonfeed` uses only the Go standard library (`go.mod` contains zero `require` directives) and enforces strict JSON Feed 1.1 validation, Paymos Merchant API v1 canonical wire fidelity, constant-time dual-secret webhook verification, monotonic 9-state invoice reconciliation, SSRF IP-pinning, and linear-time `O(N)` secret redaction.

## Features

- **Strict JSON Feed 1.1 (`application/feed+json; charset=utf-8`):**
  - Full `Feed`, `Item`, `Author`, `Attachment`, `Hub`, and Section 2 `_paymos` extension structs (`PaymosFeedExtension`, `PaymosItemExtension`).
  - `ParseFeed`, `ValidateFeed`, and `MarshalFeed` enforce `version` (`1.1` / `1`), non-empty `title`, unique item `id`s, RFC 3339 timestamps, safe `http://`/`https://` URLs (rejecting `javascript:`, `data:`, `vbscript:`, userinfo, and control chars), non-null `items: []`, bounded `<= 1 MiB` / `<= 32` depth strict RFC 8259 decoding with duplicate-key and lone-surrogate rejection, and strict HTML escaping for Paymos-derived `content_html`.
- **Paymos Custodial Crypto Payment & Webhook Bridge:**
  - Supports Paymos's 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals, strictly separate from stablecoins) across 13 mainnet deposit networks and 11 withdrawal/Payment Channel networks (`NEAR` and `SUI` are deposit-only), plus 45 ISO 4217 fiat invoicing currencies (`0`, `2`, and `3` minor-unit precision). Incoming transfers carry a 1.0% standard processing fee (0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies).
  - Constant-time, non-short-circuiting dual-secret `X-Webhook-Signature` HMAC-SHA256 verification verified against all 20 official `contract.json` vectors (`POST`, empty-body `POST`, RFC 3986 query `GET`, multi-`v1=` webhook, and 16 TON raw/friendly/v1/v2 events). See [Webhook Verification](https://paymos.io/docs/webhooks/verify).
  - Two-stage bounded `ReplayStore` (`Acquire` / `MarkProcessed` / `Release`) with 128-bit ownership tokens, `O(log n)` min-heap TTL eviction before capacity checks, and fail-closed `503 Service Unavailable` on saturation.
  - Monotonic 9-state `InvoiceStatus` reconciler (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`) with strict cancellation-from-`awaiting_client`-only, non-stale reorg rewinds, `invoice.paid_late` preservation with immutable `expires_at`, atomic `(amount, currency)` domain separation, and canonical signed `chain_id` validation (`TRC20=728126428`, `SOL=-2`, `TON=-239`, `NEAR=-15`, `SUI=-21`, sandbox-only `TON_TESTNET=-3`).
  - Thread-safe, bounded `PaymosFeedStore` isolating `live` and `sandbox` feeds (`FeedHandler` serving `GET`/`HEAD /feed.json` with `application/feed+json; charset=utf-8`, strong SHA-256 `ETag` + `304 Not Modified`, and `WebhookHandler` enforcing `405` before `413` before `415` before body read, Slowloris `408` read deadlines, and RFC 9457 `application/problem+json`).
- **SSRF-Hardened Paymos Merchant API v1 Client (`PaymosClient`):**
  - Connects exclusively to `https://api.paymos.io` (same origin for Production `pk_live_*`/`rk_live_*` and [Sandbox](https://paymos.io/docs/testing) `pk_test_*`/`rk_test_*`).
  - IP-pinning `DialContext` SSRF guard with allowlist-first IPv6 (`2000::/3` minus all 9 IANA special-purpose subranges), full IPv4 private/loopback/CGNAT/link-local/documentation/`192.88.99.0/24`/multicast/reserved denylist, zone-ID rejection, `CheckRedirect` blocking 3xx redirects, TLS 1.2+ minimum, `Proxy: nil`, and `<= 1 MiB` bounded responses.
  - Covers `/v1/time` (unsigned), `/v1/balances` (Payout `rk_*` top-level array), `/v1/invoices` (create, list, get, confirm-payment, cancel), `/v1/payment-channels`, `/v1/payment-channel-deposits`, `/v1/withdrawals`, and `/v1/refunds`.
- **Linear-Time `O(N)` Secret Redactor (`redactor.go`):**
  - Collapses nested SGR/CSI, VT500-aborted control strings, unbounded ST bridges, re-fused 2-byte ESC finals, multi-scheme `Authorization`/`Proxy-Authorization` headers, and recursive maps/slices without false positives on `WWW-Authenticate` or JSON siblings.

## Installation

```bash
go get github.com/Paymos-labs/paymos-jsonfeed@v1.0.0
```

## Quick Start

### 1. Parse, Validate, and Marshal JSON Feed 1.1

```go
package main

import (
	"fmt"
	"log"

	paymosjsonfeed "github.com/Paymos-labs/paymos-jsonfeed"
)

func main() {
	feed := paymosjsonfeed.NewFeed("Merchant Settlement Feed")
	feed.HomePageURL = "https://paymos.io"
	feed.Items = append(feed.Items, paymosjsonfeed.Item{
		ID:            "paymos:live:event:evt_1",
		Title:         "Invoice inv_123: paid",
		ContentText:   "Settled 50.00 USDT on TON.",
		DatePublished: "2026-12-20T12:00:00Z",
	})

	raw, err := paymosjsonfeed.MarshalFeed(feed)
	if err != nil {
		log.Fatal(err)
	}
	parsed, err := paymosjsonfeed.ParseFeed(raw)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Validated %s (%d items)\n", parsed.Title, len(parsed.Items))
}
```

### 2. Serve a Verified Paymos Webhook to JSON Feed 1.1 Bridge

```go
store, err := paymosjsonfeed.NewPaymosFeedStore(paymosjsonfeed.FeedStoreConfig{
	Title: "Paymos Live Settlements",
})
if err != nil {
	log.Fatal(err)
}

liveOnly := false
wh, err := paymosjsonfeed.NewWebhookHandler(paymosjsonfeed.WebhookHandlerConfig{
	Secret:         []byte(os.Getenv("PAYMOS_WEBHOOK_SECRET")),
	FeedStore:      store,
	ExpectedIsTest: &liveOnly,
})
if err != nil {
	log.Fatal(err)
}
defer wh.Close()

feedHandler, err := paymosjsonfeed.NewFeedHandler(paymosjsonfeed.FeedHandlerConfig{
	Store:       store,
	Environment: "live",
})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("/webhooks/paymos", wh)
mux.Handle("/feed.json", feedHandler)

srv := paymosjsonfeed.NewHardenedHTTPServer(":8080", mux)
log.Fatal(srv.ListenAndServe())
```

### 3. CLI (`cmd/paymos-jsonfeed`)

```bash
go run ./cmd/paymos-jsonfeed validate-feed -file feed.json
PAYMOS_WEBHOOK_SECRET="whsec_..." go run ./cmd/paymos-jsonfeed verify-webhook -signature "t=...,v1=..." -file event.json
PAYMOS_WEBHOOK_SECRET="whsec_..." go run ./cmd/paymos-jsonfeed serve -addr 127.0.0.1:8080 -env live
```

## Documentation & Security

- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Paymos Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- Security disclosures: `security@paymos.io` (see [SECURITY.md](SECURITY.md))

## License

MIT License — Copyright (c) 2026 Paymos Labs (`support@paymos.io`). See [LICENSE](LICENSE).
