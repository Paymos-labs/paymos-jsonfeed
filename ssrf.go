package paymosjsonfeed

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// IPResolver abstracts DNS resolution for deterministic SSRF testing and IP-pinned dialing.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var (
	// IPv4 denylist covering RFC 1122, RFC 1918, RFC 6598 (CGNAT), RFC 3927 (link-local),
	// RFC 6890, RFC 5737 (TEST-NET 1/2/3), RFC 7526 (192.88.99.0/24 6to4 relay),
	// RFC 2544 (benchmarking), multicast, reserved, and limited broadcast.
	blockedIPv4Prefixes = mustParsePrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"255.255.255.255/32",
	)

	// Allowlist-first IPv6 Global Unicast space (RFC 4291 / IANA).
	ipv6GlobalUnicast = netip.MustParsePrefix("2000::/3")

	// Special-purpose subranges carved OUT of IPv6 2000::/3:
	//   - 2001::/32     Teredo (RFC 4380)
	//   - 2001:2::/48   Benchmarking (RFC 5180)
	//   - 2001:3::/32   AMT (RFC 7450)
	//   - 2001:10::/28  ORCHID (RFC 4843)
	//   - 2001:20::/28  ORCHIDv2 (RFC 7343)
	//   - 2001:30::/28  Drone Remote ID (RFC 9374)
	//   - 2001:db8::/32 Documentation (RFC 3849)
	//   - 2002::/16     6to4 (RFC 3056)
	//   - 3fff::/20     Documentation (RFC 9637)
	blockedIPv6GlobalSpecialPrefixes = mustParsePrefixes(
		"2001::/32",
		"2001:2::/48",
		"2001:3::/32",
		"2001:10::/28",
		"2001:20::/28",
		"2001:30::/28",
		"2001:db8::/32",
		"2002::/16",
		"3fff::/20",
	)
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}

// IsBlockedSSRFIP reports whether addr is forbidden for outbound connections.
//
// Policy:
//   - Invalid addresses, zone-scoped addresses (%eth0 / %lo0), and IPv4-mapped IPv6
//     addresses (::ffff:a.b.c.d) are ALWAYS blocked.
//   - IPv4 addresses are checked against the complete private/loopback/CGNAT/
//     link-local/documentation/6to4-relay(192.88.99.0/24)/multicast/reserved denylist.
//   - IPv6 addresses use allowlist-first enforcement: ONLY Global Unicast 2000::/3
//     minus the 9 IANA special-purpose subranges are allowed.
func IsBlockedSSRFIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	if addr.Is4In6() {
		return true
	}
	if addr.Is4() {
		for _, p := range blockedIPv4Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	// IPv6 allowlist-first: must fall inside 2000::/3 and outside special-purpose subranges.
	if !ipv6GlobalUnicast.Contains(addr) {
		return true
	}
	for _, p := range blockedIPv6GlobalSpecialPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedSSRFAddressString parses a raw IP string (rejecting zone IDs '%') and
// evaluates IsBlockedSSRFIP.
func IsBlockedSSRFAddressString(raw string) bool {
	if raw == "" || strings.ContainsRune(raw, '%') {
		return true
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return true
	}
	return IsBlockedSSRFIP(addr)
}

func isStrictLoopbackIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	return addr == netip.MustParseAddr("127.0.0.1") || addr == netip.MustParseAddr("::1")
}

// SSRFDialerOptions configures the strict IP-pinning SSRF DialContext guard.
type SSRFDialerOptions struct {
	AllowLoopback bool
	Resolver      IPResolver
	DialTimeout   time.Duration
	KeepAlive     time.Duration
}

// NewSSRFSafeDialContext returns a net.Dialer DialContext function that:
//  1. Rejects any host containing a zone ID ('%'), whitespace, or control chars.
//  2. Resolves DNS once via the configured resolver (or parses IP literals directly).
//  3. Fails closed if ANY resolved IP is blocked (or Is4In6 / zoned), preventing
//     split-horizon DNS rebinding.
//  4. Dials the exact validated IP literal directly so no second DNS lookup can occur.
func NewSSRFSafeDialContext(opts SSRFDialerOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	keepAlive := opts.KeepAlive
	if keepAlive <= 0 {
		keepAlive = 30 * time.Second
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	baseDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: keepAlive,
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("SSRF guard blocked unsupported network %q", SanitizeForDisplay(network))
		}
		bracketed := strings.HasPrefix(addr, "[")
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" {
			return nil, errors.New("SSRF guard rejected malformed target address")
		}
		if strings.ContainsRune(host, '%') || ContainsControlChar(host) || strings.TrimSpace(host) != host {
			return nil, errors.New("SSRF guard rejected zone-scoped or malformed host")
		}
		if !isCanonicalPort(port) {
			return nil, errors.New("SSRF guard rejected invalid target port")
		}

		isAllowedLoopbackHost := opts.AllowLoopback &&
			(strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1")

		var candidates []netip.Addr
		if parsedIP, parseErr := netip.ParseAddr(host); parseErr == nil {
			if bracketed && !parsedIP.Is6() {
				return nil, errors.New("SSRF guard rejected bracketed non-IPv6 address")
			}
			candidates = []netip.Addr{parsedIP}
		} else {
			if bracketed {
				return nil, errors.New("SSRF guard rejected bracketed non-IPv6 hostname")
			}
			ips, lookupErr := resolver.LookupNetIP(ctx, "ip", host)
			if lookupErr != nil || len(ips) == 0 {
				return nil, errors.New("SSRF guard DNS resolution failed")
			}
			candidates = ips
		}

		// Fail-closed: EVERY resolved address must satisfy the IP policy.
		validated := make([]netip.Addr, 0, len(candidates))
		for _, ip := range candidates {
			if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
				return nil, errors.New("SSRF guard rejected invalid, zoned, or IPv4-mapped IPv6 address")
			}
			if isAllowedLoopbackHost {
				if !isStrictLoopbackIP(ip) {
					return nil, errors.New("SSRF guard rejected non-loopback address for loopback target")
				}
				validated = append(validated, ip)
				continue
			}
			if IsBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("SSRF guard blocked disallowed target IP %s", ip.String())
			}
			validated = append(validated, ip)
		}

		var lastErr error
		for _, pinnedIP := range validated {
			pinnedAddr := net.JoinHostPort(pinnedIP.String(), port)
			conn, dialErr := baseDialer.DialContext(ctx, "tcp", pinnedAddr)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("SSRF guard could not dial any validated IP")
		}
		return nil, lastErr
	}
}

// NewHardenedHTTPTransport constructs an *http.Transport with IP-pinning SSRF guard,
// TLS 1.2+ minimum, Proxy: nil (no ambient proxy env interception), and tight timeouts.
func NewHardenedHTTPTransport(opts SSRFDialerOptions) *http.Transport {
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	return &http.Transport{
		Proxy:                 nil, // Never follow ambient HTTP_PROXY / HTTPS_PROXY env vars
		DialContext:           NewSSRFSafeDialContext(opts),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: dialTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}
