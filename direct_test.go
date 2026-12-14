package ghost

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectRouteValidation(t *testing.T) {
	routes, e := ParseDirectRoutes(`{"https://publication.example":"192.168.222.100:443"}`)
	if e != nil || routes["publication.example:443"] != "192.168.222.100:443" {
		t.Fatal("invalid direct route", e)
	}
	for _, raw := range []string{`null`, `{}`, `{"http://publication.example":"192.168.222.100:443"}`, `{"https://publication.example/path":"192.168.222.100:443"}`, `{"https://publication.example":"169.254.169.254:80"}`, `{"https://publication.example":"127.0.0.1:443"}`, `{"https://publication.example":"origin.internal:443"}`, `{"https://publication.example":"192.168.222.100:0"}`, `{"https://publication.example":"192.168.222.100:443","https://publication.example:443":"192.168.222.101:443"}`} {
		if _, e := ParseDirectRoutes(raw); e == nil {
			t.Fatalf("accepted route %s", raw)
		}
	}
}

func TestDirectRoutePreservesTLSAndExactScope(t *testing.T) {
	seen := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.TLS.ServerName != "example.com" {
			t.Error("origin hostname or TLS SNI changed")
		}
		seen = true
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"config":{"version":"` + MinRelease + `"}}`))
	}))
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "https://")
	// A loopback listener is injected only for this disposable TLS fixture.
	transport := PublicTransportWithRoutes(DirectRoutes{"example.com:443": address})
	transport.TLSClientConfig = &tls.Config{RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS12}
	client, e := newClient(Config{SiteID: "site", Release: MinRelease, PublicURL: "https://example.com", AdminURL: "https://example.com", AdminKey: testID + ":" + testSecret}, transport)
	if e != nil {
		t.Fatal(e)
	}
	if e = client.CheckRelease(context.Background()); e != nil || !seen {
		t.Fatal("direct route did not reach origin", e)
	}
	if conn, e := transport.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", "443")); e == nil {
		conn.Close()
		t.Fatal("unlisted private destination allowed")
	}
	wrong := PublicTransportWithRoutes(DirectRoutes{"wrong.example:443": address})
	wrong.TLSClientConfig = transport.TLSClientConfig.Clone()
	bad, e := newClient(Config{SiteID: "site", Release: MinRelease, PublicURL: "https://wrong.example", AdminURL: "https://wrong.example", AdminKey: testID + ":" + testSecret}, wrong)
	if e != nil {
		t.Fatal(e)
	}
	if e = bad.CheckRelease(context.Background()); e == nil {
		t.Fatal("invalid origin certificate accepted")
	}
}
