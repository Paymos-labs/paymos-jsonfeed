# Changelog

All notable changes to `github.com/Paymos-labs/paymos-jsonfeed` are documented here.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- Strict zero-dependency Go 1.23+ **JSON Feed 1.1** (`https://jsonfeed.org/version/1.1`
  and `1`) parser, validator, and serializer (`ParseFeed`, `ValidateFeed`, `MarshalFeed`)
  with Section 2 `_paymos` extension support and `application/feed+json; charset=utf-8`
  HTTP serving (`FeedHandler` with `ETag` and `Cache-Control`).
- Thread-safe, bounded, `live`/`sandbox`-partitioned `PaymosFeedStore` bridging verified
  Paymos webhooks and Merchant API v1 snapshots into HTML-escaped, secret-scrubbed
  JSON Feed 1.1 items.
- Full constant-time dual-secret `X-Webhook-Signature` verifier passing all 20/20
  `contract.json` signing and webhook conformance vectors.
- Two-stage ownership-leased `ReplayStore` with min-heap TTL eviction before unexpired
  entries and bounded saturation returning HTTP `503 Service Unavailable`.
- Monotonic 9-state Paymos invoice reconciler with `awaiting_client`-only cancellation,
  timestamp-guarded reorg rewinds, stale/untimestamped overwrite rejection, immutable
  `expires_at`, write-once `paid_late_at >= expires_at`, 1-to-1 `event_type <-> status`
  validation across invoices, withdrawals, and payment-channel deposits, and atomic
  same-domain `(amount, currency)` handling.
- Zero-dependency SSRF-hardened `PaymosClient` covering Paymos Merchant API v1 routes
  for Payment (`pk_*`) and optional Payout (`rk_*`) keys with IP-pinning `DialContext`,
  TLS 1.2+, `Proxy: nil`, disabled redirects, `<= 1 MiB` response caps, and TRON
  Base58Check / EVM / TON / Solana destination address validation.
- Hardened strictly `O(N)` secret redactor with single-pass stack-based nested SGR/CSI
  collapsing, VT500-aborted control string handling, forward `Authorization:` /
  `Proxy-Authorization:` tracking, and recursive map/slice/key scrubbing.
- `cmd/paymos-jsonfeed` CLI (`serve`, `validate-feed`, `verify-webhook`).
