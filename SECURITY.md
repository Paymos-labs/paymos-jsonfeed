# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io**.
Do not open public GitHub issues for suspected security defects, secret-redaction
bypasses, SSRF issues, or signature verification bugs.

Include:
- Affected version (`v1.0.0` or commit SHA)
- Minimal reproduction input or test case
- Expected vs. actual behavior

We acknowledge reports promptly and coordinate disclosure once a fix is verified.

## Security Design Guarantees

- **Zero external dependencies:** Pure Go 1.23+ standard library only.
- **Constant-time dual-secret webhook verification:** Non-short-circuiting HMAC-SHA256
  verification across primary and secondary `whsec_*` secrets with uniform dummy-key
  work and replay protection.
- **SSRF IP-pinning transport:** Allowlist-first IPv6 Global Unicast (`2000::/3`) minus
  special-purpose subranges, full IPv4 non-public denylist, zone-ID rejection,
  `Proxy: nil`, TLS 1.2+, disabled 3xx redirects, `<= 1 MiB` response caps, and
  wall-clock deadlines.
- **Strict O(N) secret redaction:** Stack-based nested SGR/CSI collapsing, VT500
  control-string abort handling, forward `Authorization:`/`Proxy-Authorization:`
  tracking, and recursive map/slice/key scrubbing.
- **RFC 9457 error responses:** Static safe `detail` strings with `nosniff` and
  `no-store` headers so internal exceptions and secrets are never reflected over HTTP.
