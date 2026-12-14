package ghost

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// PublicTransport pins each connection to a checked DNS result, disables proxies
// and prevents owner-entered destinations from reaching private infrastructure.
func PublicTransport() *http.Transport { return PublicTransportWithRoutes(nil) }

func PublicTransportWithRoutes(routes DirectRoutes) *http.Transport {
	pinned := make(DirectRoutes, len(routes))
	for source, destination := range routes {
		pinned[source] = destination
	}
	t := &http.Transport{TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second, MaxIdleConns: 32, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true}
	t.Proxy = nil
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrConfiguration
		}
		// Only an exact operator-configured endpoint can reach a private origin.
		// Dialing an IP preserves request Host and TLS SNI/certificate verification.
		if destination, ok := pinned[net.JoinHostPort(strings.ToLower(host), port)]; ok {
			d := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, destination)
		}
		addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, ErrUnavailable
		}
		for _, ip := range addresses {
			if !publicIP(ip) {
				return nil, ErrConfiguration
			}
		}
		d := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
		for _, ip := range addresses {
			conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return conn, nil
			}
		}
		return nil, ErrUnavailable
	}
	return t
}
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/32", "2001:db8::/32", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}

// NewPublic is used for all requests involving workspace-owned destinations.
var workspaceTransport = PublicTransport()

func NewPublic(cfg Config) (*Client, error) { return newClient(cfg, workspaceTransport) }

// NewWithTransport is for tests that serve a fake Ghost. Production code uses
// NewPublic, which refuses private network destinations.
func NewWithTransport(cfg Config, transport http.RoundTripper) (*Client, error) {
	return newClient(cfg, transport)
}

// PublicFactory shares one bounded transport with fixed operator routes.
func PublicFactory(routes DirectRoutes) func(Config) (*Client, error) {
	transport := PublicTransportWithRoutes(routes)
	return func(cfg Config) (*Client, error) { return newClient(cfg, transport) }
}
