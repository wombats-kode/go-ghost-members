package ghost

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"
)

// installedURL is the public URL scripts/verify-ghost.py configures Ghost with.
const installedURL = "https://127.0.0.1:24443"

// installation drives a fresh, disposable Ghost the way its owner and members do.
type installation struct {
	t         *testing.T
	ctx       context.Context
	transport *http.Transport
	owner     *http.Client
}

// TestInstalledGhost checks the whole contract against a real Ghost: integration
// keys, member reads, the signed member proof and signing-key rotation.
// Run it through scripts/verify-ghost.py, never against a customer's site.
func TestInstalledGhost(t *testing.T) {
	upstream, release := os.Getenv("GHOST_TEST_UPSTREAM"), os.Getenv("GHOST_TEST_RELEASE")
	if upstream == "" {
		t.Skip("run scripts/verify-ghost.py to test against a disposable Ghost")
	}
	target, err := url.Parse(upstream)
	if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" {
		t.Fatal("installed test requires a disposable loopback upstream")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	g := &installation{t: t, ctx: ctx, transport: serveTLS(t, target)}
	g.owner = g.browser()

	password := rand.Text()
	g.admin("POST", "authentication/setup/", map[string]any{"setup": []any{map[string]any{"name": "Owner", "email": "owner@go-ghost-members.invalid", "password": password, "blogTitle": "Verification"}}}, 201, nil)
	g.admin("POST", "session/", map[string]any{"username": "owner@go-ghost-members.invalid", "password": password}, 201, nil)
	var created struct {
		Integrations []struct {
			Keys []struct{ Type, Secret string } `json:"api_keys"`
		} `json:"integrations"`
	}
	g.admin("POST", "integrations/", map[string]any{"integrations": []any{map[string]any{"name": "go-ghost-members verification"}}}, 201, &created)
	keys := map[string]string{}
	for _, integration := range created.Integrations {
		for _, k := range integration.Keys {
			keys[k.Type] = k.Secret
		}
	}
	c, err := NewWithTransport(Config{SiteID: "site", Release: release, PublicURL: installedURL, AdminURL: installedURL, AdminKey: keys["admin"],
		Observe: func(_ context.Context, found string) { t.Errorf("Ghost reports release %q, not %q", found, release) }}, g.transport)
	if err != nil {
		t.Fatal(err)
	}

	if found, err := c.CheckIntegrationCompatibility(ctx); err != nil || found != release {
		t.Fatalf("connection check: %q %v", found, err)
	}
	if err := c.CheckContent(ctx, installedURL, keys["content"]); err != nil {
		t.Fatal("content key:", err)
	}
	if s, err := c.ReadPublicSettings(ctx, installedURL, keys["content"]); err != nil || s.Title != "Verification" {
		t.Fatalf("public settings: %+v %v", s, err)
	}
	if o, err := c.ReadOptions(ctx); err != nil || len(o.Tiers) == 0 {
		t.Fatalf("labels and tiers: %+v %v", o, err)
	}

	id, uuid := g.member("member@go-ghost-members.invalid")
	if m, err := c.FindMember(ctx, uuid); err != nil || m.ID != id || !m.Membership.Complete || m.Membership.Status != "free" {
		t.Fatalf("find by UUID: %+v %v", m, err)
	}
	// Exact case: Ghost's SQLite lookup is case-sensitive.
	if m, err := c.FindMemberByEmail(ctx, "member@go-ghost-members.invalid"); err != nil || m.ID != id {
		t.Fatalf("find by email: %+v %v", m, err)
	}
	if found, _, err := c.SearchMembers(ctx, "ember@go-gh", 1); err != nil || len(found) != 1 || found[0].UUID != uuid {
		t.Fatalf("search: %+v %v", found, err)
	}
	if names, err := c.ReadMemberNames(ctx, []string{id}); err != nil || names[id].Email != "member@go-ghost-members.invalid" {
		t.Fatalf("names: %+v %v", names, err)
	}

	proof := g.proof(id)
	if m, err := c.VerifyIdentity(ctx, proof); err != nil || m.UUID != uuid {
		t.Fatalf("member proof: %+v %v", m, err)
	}
	if _, err := c.VerifyIdentity(ctx, proof+"x"); !errors.Is(err, ErrInvalidProof) {
		t.Fatal("altered proof accepted:", err)
	}
	// 6.67.0 has no signing-key rotation.
	if release != "6.67.0" {
		g.rotateKeys(c, id, proof)
	}

	goneID, goneUUID := g.member("removed@go-ghost-members.invalid")
	goneProof := g.proof(goneID)
	g.admin("DELETE", "members/"+goneID+"/", nil, 204, nil)
	if _, err := c.ReadMember(ctx, goneID, goneUUID); !errors.Is(err, ErrMemberNotFound) {
		t.Fatal("removed member read:", err)
	}
	if _, err := c.VerifyIdentity(ctx, goneProof); !errors.Is(err, ErrMemberNotFound) {
		t.Fatal("removed member's proof accepted:", err)
	}
}

// rotateKeys ages Ghost's rotation timestamps, then lets Ghost's own startup code
// publish, promote and retire its signing keys.
func (g *installation) rotateKeys(c *Client, memberID, oldProof string) {
	g.t.Helper()
	container := os.Getenv("GHOST_TEST_CONTAINER")
	if container == "" {
		g.t.Fatal("key rotation needs GHOST_TEST_CONTAINER")
	}
	podman := func(args ...string) {
		g.t.Helper()
		if connection := os.Getenv("PODMAN_CONNECTION"); connection != "" {
			args = append([]string{"--connection", connection}, args...)
		}
		if out, err := exec.CommandContext(g.ctx, "podman", args...).CombinedOutput(); err != nil {
			g.t.Fatalf("key rotation: %v: %s", err, out)
		}
	}
	const script = `const {createRequire}=require('node:module');const r=createRequire('/var/lib/ghost/current/package.json');const db=r('knex')({client:'better-sqlite3',connection:{filename:'/tmp/ghost.db'},useNullAsDefault:true});const phase=process.argv[1];(async()=>{let key,changes;if(phase==='publish'){key='members_next_private_key';const {privateKey}=require('node:crypto').generateKeyPairSync('rsa',{modulusLength:2048,privateKeyEncoding:{type:'pkcs1',format:'pem'},publicKeyEncoding:{type:'pkcs1',format:'pem'}});changes={value:privateKey,updated_at:new Date().toISOString()};}else{key=phase==='promote'?'members_next_private_key':'members_previous_public_key';changes={updated_at:new Date(Date.now()-(phase==='promote'?49:3)*3600000).toISOString()};}if(await db('settings').where({key}).update(changes)!==1)throw Error('missing rotation setting');})().then(()=>db.destroy()).catch((e)=>{console.error(e.name,e.code||'');process.exitCode=1;db.destroy()});`
	advance := func(phase string, wantKeys int) {
		g.t.Helper()
		podman("exec", "--user", "node", container, "node", "-e", script, phase)
		podman("restart", container)
		for deadline := time.Now().Add(30 * time.Second); c.CheckRelease(g.ctx) != nil; time.Sleep(300 * time.Millisecond) {
			if time.Now().After(deadline) {
				g.t.Fatal("Ghost did not recover after a restart")
			}
		}
		var set struct{ Keys []json.RawMessage }
		g.call(g.browser(), "GET", "/members/.well-known/jwks.json", nil, 200, &set)
		if len(set.Keys) != wantKeys {
			g.t.Fatalf("%s: Ghost publishes %d keys, want %d", phase, len(set.Keys), wantKeys)
		}
	}
	verify := func(when, proof string, want error) {
		g.t.Helper()
		if _, err := c.VerifyIdentity(g.ctx, proof); !errors.Is(err, want) {
			g.t.Fatalf("%s: %v, want %v", when, err, want)
		}
	}
	advance("publish", 2)
	verify("current key with the next one published", oldProof, nil)
	advance("promote", 2)
	verify("previous key in its grace period", oldProof, nil)
	newProof := g.proof(memberID)
	verify("new key", newProof, nil)
	advance("retire", 1)
	verify("retired key", oldProof, ErrInvalidProof)
	verify("new key after the old one retired", newProof, nil)
}

// member creates a free member without sending mail.
func (g *installation) member(email string) (id, uuid string) {
	g.t.Helper()
	var out struct{ Members []struct{ ID, UUID string } }
	g.admin("POST", "members/?send_email=false", map[string]any{"members": []any{map[string]any{"email": email, "name": "Installed member"}}}, 201, &out)
	if len(out.Members) != 1 {
		g.t.Fatal("member not created")
	}
	return out.Members[0].ID, out.Members[0].UUID
}

// proof signs the member in to Ghost and returns the proof their browser would get.
func (g *installation) proof(memberID string) string {
	g.t.Helper()
	var out struct {
		URLs []struct{ URL string } `json:"member_signin_urls"`
	}
	g.admin("GET", "members/"+memberID+"/signin_urls/", nil, 200, &out)
	if len(out.URLs) != 1 {
		g.t.Fatal("no member sign-in URL")
	}
	browser := g.browser()
	res, err := browser.Get(out.URLs[0].URL)
	if err != nil {
		g.t.Fatal(err)
	}
	res.Body.Close()
	return string(g.call(browser, "GET", "/members/api/session/", nil, 200, nil))
}

func (g *installation) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: g.transport, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (g *installation) admin(method, path string, input any, want int, out any) {
	g.t.Helper()
	g.call(g.owner, method, "/ghost/api/admin/"+path, input, want, out)
}

func (g *installation) call(client *http.Client, method, path string, input any, want int, out any) []byte {
	g.t.Helper()
	var body []byte
	if input != nil {
		body, _ = json.Marshal(input)
	}
	r, err := http.NewRequestWithContext(g.ctx, method, installedURL+path, bytes.NewReader(body))
	if err != nil {
		g.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", installedURL)
	res, err := client.Do(r)
	if err != nil {
		g.t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || res.StatusCode != want {
		g.t.Fatalf("Ghost %s %s: status %d, want %d (%v): %.300s", method, path, res.StatusCode, want, err, data)
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		g.t.Fatalf("Ghost %s %s: unexpected response", method, path)
	}
	return data
}

// serveTLS puts Ghost behind its configured HTTPS URL and returns a transport that
// trusts only that server's throwaway certificate.
func serveTLS(t *testing.T, target *url.URL) *http.Transport {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := httptest.NewUnstartedServer(&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // Ghost serves only its configured host.
			pr.SetXForwarded()
		},
		ErrorLog: log.New(io.Discard, "", 0), // Ghost is restarted during key rotation.
	})
	server.Listener.Close()
	if server.Listener, err = net.Listen("tcp", "127.0.0.1:24443"); err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
}
