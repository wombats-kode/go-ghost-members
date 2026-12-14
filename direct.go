package ghost

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// DirectRoutes is an operator-owned mapping of exact HTTPS host:port endpoints
// to literal IP:port destinations. Customer forms cannot set these routes.
type DirectRoutes map[string]string

func ParseDirectRoutes(raw string) (DirectRoutes, error) {
	if raw == "" {
		return nil, nil
	}
	invalid := errors.New("invalid Ghost direct routes")
	if len(raw) > 16384 {
		return nil, invalid
	}
	var entries map[string]string
	d := json.NewDecoder(strings.NewReader(raw))
	if d.Decode(&entries) != nil || d.Decode(new(any)) != io.EOF || len(entries) < 1 || len(entries) > 32 {
		return nil, invalid
	}
	routes := DirectRoutes{}
	for origin, destination := range entries {
		u, e := url.Parse(origin)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, invalid
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		if !validPort(port) {
			return nil, invalid
		}
		source := net.JoinHostPort(strings.ToLower(u.Hostname()), port)
		host, targetPort, e := net.SplitHostPort(destination)
		if e != nil || !validPort(targetPort) {
			return nil, invalid
		}
		ip, e := netip.ParseAddr(host)
		if e != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return nil, invalid
		}
		if _, exists := routes[source]; exists {
			return nil, invalid
		}
		routes[source] = net.JoinHostPort(ip.Unmap().String(), targetPort)
	}
	return routes, nil
}
func validPort(value string) bool {
	n, e := strconv.Atoi(value)
	return e == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == value
}
