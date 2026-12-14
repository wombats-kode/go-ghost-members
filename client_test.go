package ghost

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testID = "0123456789abcdef01234567"
const testUUID = "01234567-89ab-cdef-0123-456789abcdef"
const testTier = "1123456789abcdef01234567"
const testLabel = "2123456789abcdef01234567"
const testSecret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var testNow = time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
var keyOnce sync.Once
var signingKey *rsa.PrivateKey

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		signingKey, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
	})
	return signingKey
}

func jwk(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}
}

func freeWire() map[string]any {
	return map[string]any{"id": testID, "uuid": testUUID, "email": "member@example.com", "name": "Member", "status": "free", "labels": []any{map[string]any{"id": testLabel}}, "tiers": []any{}, "subscriptions": []any{}}
}

type fixture struct {
	client      *Client
	version     string
	member      map[string]any
	total       int
	keys        []map[string]any
	keyReads    int
	memberReads int
	intercept   func(http.ResponseWriter, *http.Request) bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{version: MinRelease, member: freeWire(), total: 1, keys: []map[string]any{jwk(&testKey(t).PublicKey, "key-a")}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("unexpected mutation method: %s", r.Method)
		}
		if f.intercept != nil && f.intercept(w, r) {
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ghost/api/admin/") {
			signed := strings.TrimPrefix(r.Header.Get("Authorization"), "Ghost ")
			_, err := jwt.Parse(signed, func(token *jwt.Token) (any, error) {
				if token.Header["kid"] != testID {
					t.Error("wrong Admin API key ID")
				}
				return f.client.key, nil
			}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience("/admin/"), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return testNow }))
			if err != nil {
				t.Errorf("invalid Admin API authentication: %v", err)
			}
			if r.Header.Get("Accept-Version") != "v6.0" {
				t.Error("missing API version")
			}
		} else if r.Header.Get("Authorization") != "" {
			t.Error("Admin credentials leaked to public endpoint")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ghost/api/admin/config/":
			_ = json.NewEncoder(w).Encode(map[string]any{"config": map[string]any{"version": f.version}})
		case "/members/.well-known/jwks.json":
			f.keyReads++
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": f.keys})
		case "/ghost/api/admin/members/", "/ghost/api/admin/members/" + testID + "/":
			f.memberReads++
			if r.URL.Query().Get("include") != "tiers" {
				t.Error("missing tier include")
			}
			var members []any
			if f.total > 0 {
				members = []any{f.member}
			} else {
				members = []any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"members": members, "meta": map[string]any{"pagination": map[string]any{"total": f.total, "next": nil}}})
		default:
			t.Errorf("unexpected endpoint: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	c, err := newClient(Config{SiteID: "site-a", Release: MinRelease, PublicURL: s.URL, AdminURL: s.URL, AdminKey: testID + ":" + testSecret}, s.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return testNow }
	f.client = c
	return f
}

func (f *fixture) claims() *identityClaims {
	return &identityClaims{RegisteredClaims: jwt.RegisteredClaims{Issuer: f.client.issuer, Subject: "member@example.com", Audience: jwt.ClaimStrings{f.client.issuer}, IssuedAt: jwt.NewNumericDate(testNow), ExpiresAt: jwt.NewNumericDate(testNow.Add(10 * time.Minute))}, Scope: "members:identity", KeyID: "key-a"}
}

func sign(t *testing.T, claims jwt.Claims, method jwt.SigningMethod, key any, header map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = "key-a"
	for k, v := range header {
		token.Header[k] = v
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestIdentityProofValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*identityClaims, map[string]any)
		valid  bool
	}{
		{"identity", func(*identityClaims, map[string]any) {}, true},
		{"entitlement scope", func(c *identityClaims, _ map[string]any) { c.Scope = "members:entitlements:read" }, false},
		{"missing scope", func(c *identityClaims, _ map[string]any) { c.Scope = "" }, false},
		{"wrong issuer", func(c *identityClaims, _ map[string]any) { c.Issuer = "https://attacker.example/members/api" }, false},
		{"wrong audience", func(c *identityClaims, _ map[string]any) { c.Audience = jwt.ClaimStrings{"attacker"} }, false},
		{"missing audience", func(c *identityClaims, _ map[string]any) { c.Audience = nil }, false},
		{"future issued", func(c *identityClaims, _ map[string]any) { c.IssuedAt = jwt.NewNumericDate(testNow.Add(time.Second)) }, false},
		{"too old", func(c *identityClaims, _ map[string]any) {
			c.IssuedAt = jwt.NewNumericDate(testNow.Add(-5*time.Minute - time.Second))
			c.ExpiresAt = jwt.NewNumericDate(testNow.Add(time.Minute))
		}, false},
		{"missing issued", func(c *identityClaims, _ map[string]any) { c.IssuedAt = nil }, false},
		{"expired", func(c *identityClaims, _ map[string]any) { c.ExpiresAt = jwt.NewNumericDate(testNow) }, false},
		{"missing expiry", func(c *identityClaims, _ map[string]any) { c.ExpiresAt = nil }, false},
		{"unbounded lifetime", func(c *identityClaims, _ map[string]any) { c.ExpiresAt = jwt.NewNumericDate(testNow.Add(time.Hour)) }, false},
		{"not yet valid", func(c *identityClaims, _ map[string]any) { c.NotBefore = jwt.NewNumericDate(testNow.Add(time.Second)) }, false},
		{"unsigned email not allowed", func(c *identityClaims, _ map[string]any) { c.Subject = "" }, false},
		{"member UUID not email subject", func(c *identityClaims, _ map[string]any) { c.Subject = testUUID }, false},
		{"display email", func(c *identityClaims, _ map[string]any) { c.Subject = "Someone <member@example.com>" }, false},
		{"mismatched payload kid", func(c *identityClaims, _ map[string]any) { c.KeyID = "key-b" }, false},
		{"unknown kid", func(_ *identityClaims, h map[string]any) { h["kid"] = "key-b" }, false},
		{"missing kid", func(_ *identityClaims, h map[string]any) { h["kid"] = nil }, false},
		{"untrusted jku", func(_ *identityClaims, h map[string]any) { h["jku"] = "https://attacker.example/keys" }, false},
		{"untrusted x5u", func(_ *identityClaims, h map[string]any) { h["x5u"] = "https://attacker.example/keys" }, false},
		{"critical header", func(_ *identityClaims, h map[string]any) { h["crit"] = []string{"custom"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			claims, headers := f.claims(), map[string]any{}
			tc.change(claims, headers)
			proof := sign(t, claims, jwt.SigningMethodRS512, testKey(t), headers)
			m, err := f.client.VerifyIdentity(context.Background(), proof)
			if tc.valid {
				if err != nil || m.UUID != testUUID || m.Membership.SiteID != "site-a" {
					t.Fatalf("member = %+v, error = %v", m, err)
				}
			} else if !errors.Is(err, ErrInvalidProof) || m.ID != "" || f.memberReads != 0 {
				t.Fatalf("invalid proof accepted/resolved: %v", err)
			}
		})
	}
}

func TestRejectAlgorithmConfusionAndBadProof(t *testing.T) {
	f := newFixture(t)
	for _, proof := range []string{
		"", "invalid", strings.Repeat("x", (16<<10)+1),
		sign(t, f.claims(), jwt.SigningMethodHS512, []byte("not-an-rsa-key"), nil),
		sign(t, f.claims(), jwt.SigningMethodRS256, testKey(t), nil),
		sign(t, f.claims(), jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, nil),
	} {
		if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("error = %v", err)
		}
	}
	if f.keyReads != 0 || f.memberReads != 0 {
		t.Fatal("invalid algorithms triggered key/member requests")
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	forged := sign(t, f.claims(), jwt.SigningMethodRS512, other, nil)
	if _, err := f.client.VerifyIdentity(context.Background(), forged); !errors.Is(err, ErrInvalidProof) || f.memberReads != 0 {
		t.Fatalf("forged signature accepted: %v", err)
	}
}

func TestReleaseAndConfigurationFailClosed(t *testing.T) {
	for _, release := range []string{"5.130.0", "6.66.0", "6.66.9", "6.69", "6.78.0-custom", "7.0.0", ""} {
		f := newFixture(t)
		f.version = release
		// A refused release is still reported, so its failed check warns the organisation.
		var seen string
		f.client.observe = func(_ context.Context, r string) { seen = r }
		want := ErrUnsupportedRelease
		if release == "" {
			want = ErrUnavailable
		}
		if err := f.client.CheckRelease(context.Background()); !errors.Is(err, want) || seen != release {
			t.Fatalf("release %q: %v, observed %q", release, err, seen)
		}
	}
	// Ghost updates keep working and are reported, so they do not cause outages.
	for _, release := range []string{"6.68.0", "6.69.1", "6.73.1", "6.77.1", "6.79.0", "6.120.3"} {
		f := newFixture(t)
		f.version = release
		var seen string
		f.client.observe = func(_ context.Context, r string) { seen = r }
		if err := f.client.CheckRelease(context.Background()); err != nil || seen != release || !Accepted(release) {
			t.Fatalf("newer release %q: %v, observed %q", release, err, seen)
		}
	}
	for _, raw := range []string{"http://ghost.example", "https://user:pass@ghost.example", "https://ghost.example/?key=secret", "https://ghost.example/#fragment", "https://ghost.example/a/../b", "https://ghost.example/%2f"} {
		if _, err := baseURL(raw); err == nil {
			t.Fatalf("accepted URL %s", raw)
		}
	}
	if got, err := baseURL("https://ghost.example/blog/"); err != nil || got != "https://ghost.example/blog/" {
		t.Fatalf("subdirectory: %s, %v", got, err)
	}
	f := newFixture(t)
	f.client.observe = func(context.Context, string) { t.Error("unchanged release observed") }
	if err := f.client.CheckRelease(context.Background()); err != nil {
		t.Fatal(err)
	}
	discovery := newFixture(t)
	discovery.version = "6.68.0"
	discovery.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		for _, resource := range []string{"members", "labels", "tiers"} {
			if r.URL.Path == "/ghost/api/admin/"+resource+"/" {
				_ = json.NewEncoder(w).Encode(map[string]any{resource: []any{}})
				return true
			}
		}
		return false
	}
	if release, err := discovery.client.CheckIntegrationCompatibility(context.Background()); err != nil || release != "6.68.0" {
		t.Fatalf("connection release discovery: %q %v", release, err)
	}
	if release, err := discovery.client.CheckIntegrationCompatibility(context.Background()); err != nil || release != "6.68.0" {
		t.Fatalf("connection release discovery repeated: %q %v", release, err)
	}
	discovery.version = "6.79.2"
	if release, err := discovery.client.CheckIntegrationCompatibility(context.Background()); err != nil || release != "6.79.2" {
		t.Fatalf("connection to a newer release: %q %v", release, err)
	}
	for _, release := range []string{"7.0.0", "6.66.0"} {
		if _, err := New(Config{Release: release}); !errors.Is(err, ErrUnsupportedRelease) {
			t.Fatal(release, err)
		}
	}
}

func TestExactLookupAndFreshReads(t *testing.T) {
	f := newFixture(t)
	proof := sign(t, f.claims(), jwt.SigningMethodRS512, testKey(t), nil)
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/ghost/api/admin/members/" && (r.URL.Query().Get("filter") != "email:'member@example.com'" || r.URL.Query().Get("limit") != "2") {
			t.Error("lookup is not exact and bounded")
		}
		return false
	}
	if _, err := f.client.VerifyIdentity(context.Background(), proof); err != nil {
		t.Fatal(err)
	}
	f.member["email"] = "different@example.com"
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("wrong email resolved: %v", err)
	}
	f.total = 2
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ambiguous email resolved: %v", err)
	}
	f.total = 0
	if _, err := f.client.ReadMember(context.Background(), testID, testUUID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("empty read: %v", err)
	}
	f.total = 1
	if _, err := f.client.ReadMember(context.Background(), testID, testUUID); err != nil {
		t.Fatal(err)
	}
	f.member["uuid"] = "11234567-89ab-cdef-0123-456789abcdef"
	if _, err := f.client.ReadMember(context.Background(), testID, testUUID); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("identity changed: %v", err)
	}
	if f.memberReads != 6 {
		t.Fatalf("membership was cached: %d reads", f.memberReads)
	}
}

func TestUpstreamFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply func(http.ResponseWriter, *http.Request)
		want  error
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://attacker.example/", http.StatusFound)
		}, ErrUnavailable},
		{"outage", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "sensitive upstream details", 503) }, ErrUnavailable},
		{"credentials refused", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }, ErrKeysRejected},
		{"permission refused", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }, ErrKeysRejected},
		{"oversized JSON", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("x", (1<<20)+1))) }, ErrUnavailable},
		{"invalid JSON", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("invalid")) }, ErrUnavailable},
		{"removed member", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, ErrMemberNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				if strings.Contains(r.URL.Path, "/members/") {
					tc.reply(w, r)
					return true
				}
				return false
			}
			_, err := f.client.ReadMember(context.Background(), testID, testUUID)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v", err)
			}
			// Rejected keys are still an unavailable upstream to every caller.
			if tc.want == ErrKeysRejected && (!errors.Is(err, ErrUnavailable) || errors.Is(ErrUnavailable, ErrKeysRejected)) {
				t.Fatal("rejected keys are not reported as unavailable")
			}
		})
	}
	f := newFixture(t)
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool { <-r.Context().Done(); return true }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	if err := f.client.CheckRelease(ctx); !errors.Is(err, ErrUnavailable) || time.Since(started) > time.Second {
		t.Fatalf("deadline not honored: %v", err)
	}
}

func TestKeyRotationAndStrength(t *testing.T) {
	f := newFixture(t)
	proof := sign(t, f.claims(), jwt.SigningMethodRS512, testKey(t), nil)
	if _, err := f.client.VerifyIdentity(context.Background(), proof); err != nil {
		t.Fatal(err)
	}
	// Both a previous and next key are accepted while published by Ghost.
	nextKey, keyErr := rsa.GenerateKey(rand.Reader, 2048)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	f.keys = append(f.keys, jwk(&nextKey.PublicKey, "key-next"))
	claims := f.claims()
	claims.KeyID = "key-next"
	next := sign(t, claims, jwt.SigningMethodRS512, nextKey, map[string]any{"kid": "key-next"})
	if _, err := f.client.VerifyIdentity(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if _, err := f.client.VerifyIdentity(context.Background(), proof); err != nil {
		t.Fatal(err)
	}
	f.keys = f.keys[1:]
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("removed key accepted: %v", err)
	}
	if f.keyReads != 4 {
		t.Fatalf("expected one bounded fresh key read per proof: %d", f.keyReads)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	f.keys = []map[string]any{jwk(&weak.PublicKey, "key-a")}
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("weak key accepted: %v", err)
	}
	f.keys = []map[string]any{jwk(&testKey(t).PublicKey, "key-a"), jwk(&testKey(t).PublicKey, "key-a")}
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("duplicate kid accepted: %v", err)
	}
}

func TestJWKUseVariants(t *testing.T) {
	f := newFixture(t)
	proof := sign(t, f.claims(), jwt.SigningMethodRS512, testKey(t), nil)
	delete(f.keys[0], "use") // Ghost 6.67 omits the optional member.
	if _, err := f.client.VerifyIdentity(context.Background(), proof); err != nil {
		t.Fatal("6.67 JWK without use rejected", err)
	}
	f.keys[0]["use"] = "enc"
	if _, err := f.client.VerifyIdentity(context.Background(), proof); !errors.Is(err, ErrUnavailable) {
		t.Fatal("explicit non-signature JWK use accepted", err)
	}
}

func TestFindMemberUUID(t *testing.T) {
	f := newFixture(t)
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/ghost/api/admin/members/" && r.URL.Query().Get("filter") != "uuid:'"+testUUID+"'" {
			t.Error("wrong UUID filter")
		}
		return false
	}
	m, err := f.client.FindMember(context.Background(), testUUID)
	if err != nil || m.UUID != testUUID {
		t.Fatalf("UUID lookup: %+v, %v", m, err)
	}
	f.total = 0
	if _, err := f.client.FindMember(context.Background(), testUUID); !errors.Is(err, ErrMemberNotFound) {
		t.Fatal(err)
	}
}

func TestSearchMembersIsBoundedAndMinimal(t *testing.T) {
	f := newFixture(t)
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/ghost/api/admin/members/" {
			return false
		}
		q := r.URL.Query()
		if q.Get("filter") != "(name:~'Ann',email:~'Ann')" || q.Get("limit") != "20" || q.Get("page") != "2" || q.Get("fields") != "id,uuid,email,name" || q.Get("include") != "" {
			t.Errorf("unexpected bounded search query: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"members": []any{map[string]any{"id": testID, "uuid": testUUID, "email": "ann@example.com", "name": "Ann Other"}}, "meta": map[string]any{"pagination": map[string]any{"page": 2, "pages": 3, "limit": 20, "total": 41, "next": 3, "prev": 1}}})
		return true
	}
	results, pages, err := f.client.SearchMembers(context.Background(), " Ann ", 2)
	if err != nil || pages != 3 || len(results) != 1 || results[0].Email != "ann@example.com" {
		t.Fatalf("search: %+v pages=%d err=%v", results, pages, err)
	}
	if _, _, err := f.client.SearchMembers(context.Background(), "an", 1); !errors.Is(err, ErrMemberNotFound) {
		t.Fatal("short search accepted", err)
	}
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/ghost/api/admin/members/" {
			return false
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"members": []any{}, "meta": map[string]any{"pagination": map[string]any{"page": 1, "pages": 1, "limit": 20, "total": 0, "next": nil, "prev": nil}}})
		return true
	}
	if results, _, err := f.client.SearchMembers(context.Background(), "Nobody", 1); err != nil || len(results) != 0 {
		t.Fatal("empty search unavailable", err)
	}
}

func TestMembershipNormalization(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    string
		state     string
		end       any
		wantError bool
	}{
		{"active", "paid", "active", "2026-10-18T12:00:00.000Z", false},
		{"trial", "paid", "trialing", "2026-10-18T12:00:00.000Z", false},
		{"past due", "paid", "past_due", "2026-10-18T12:00:00.000Z", false},
		{"unpaid", "paid", "unpaid", "2026-10-18T12:00:00.000Z", false},
		{"canceled", "paid", "canceled", "2026-10-18T12:00:00.000Z", false},
		{"expired", "paid", "active", "2026-10-17T12:00:00.000Z", false},
		{"paid missing end", "paid", "active", nil, true},
		{"comped", "comped", "active", "2026-10-18T12:00:00.000Z", false},
		{"lifetime comped", "comped", "active", nil, false},
		{"expired comped", "comped", "active", "2026-10-17T12:00:00.000Z", false},
		{"gift", "gift", "active", "2026-10-18T12:00:00.000Z", false},
		{"expired gift", "gift", "active", "2026-10-17T12:00:00.000Z", false},
		{"gift missing end", "gift", "active", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.member["status"] = tc.status
			subID, priceID := "sub_123", "price_123"
			if tc.status != "paid" {
				subID, priceID = "", ""
			}
			tier := map[string]any{"id": testTier, "expiry_at": tc.end}
			f.member["tiers"] = []any{tier}
			f.member["subscriptions"] = []any{map[string]any{"id": subID, "status": tc.state, "start_date": "2026-10-16T12:00:00.000Z", "current_period_end": tc.end, "tier": tier, "price": map[string]any{"id": priceID, "tier": map[string]any{"tier_id": testTier}}}}
			member, err := f.client.ReadMember(context.Background(), testID, testUUID)
			if tc.wantError {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			m := member.Membership
			if !m.Complete || m.Status != tc.status || len(m.Entitlements) != 1 || m.Entitlements[0].TierID != testTier {
				t.Fatalf("membership = %+v", m)
			}
			if e := m.Entitlements[0]; e.NoExpiry != (tc.end == nil) || (tc.status == "paid" && e.State != tc.state) ||
				(tc.end != nil && e.EndsAt.UTC().Format("2006-01-02T15:04:05.000Z") != tc.end) {
				t.Fatalf("entitlement = %+v", e)
			}
		})
	}
	for _, field := range []string{"id", "uuid", "email", "status", "labels", "subscriptions", "tiers"} {
		t.Run("incomplete "+field, func(t *testing.T) {
			f := newFixture(t)
			delete(f.member, field)
			if _, err := f.client.ReadMember(context.Background(), testID, testUUID); err == nil {
				t.Fatalf("missing %s accepted", field)
			}
		})
	}
}

func TestIntegrationReadPermissions(t *testing.T) {
	for _, failure := range []string{"", "members", "labels", "tiers", "malformed", "version"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			if failure == "version" {
				f.version = "7.0.0"
			}
			reads := 0
			f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				resource := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/ghost/api/admin/"), "/")
				if resource != "members" && resource != "labels" && resource != "tiers" {
					return false
				}
				reads++
				if r.URL.Query().Get("limit") != "1" || r.URL.Query().Get("fields") != "id" || !strings.HasPrefix(r.Header.Get("Authorization"), "Ghost ") {
					t.Error("permission check not bounded/authenticated")
				}
				if failure == resource {
					http.Error(w, "private upstream response", 403)
					return true
				}
				if failure == "malformed" {
					_, _ = w.Write([]byte(`{"members":null}`))
					return true
				}
				_ = json.NewEncoder(w).Encode(map[string]any{resource: []any{}})
				return true
			}
			err := f.client.CheckIntegration(context.Background())
			if (err == nil) != (failure == "") {
				t.Fatalf("permission result %v", err)
			}
			if failure == "" && reads != 3 {
				t.Fatal("missing required read checks")
			}
			if failure == "version" && reads != 0 {
				t.Fatal("read permissions before release qualification")
			}
		})
	}
}

func TestOwnerOptionsCompletePagination(t *testing.T) {
	for _, failure := range []string{"", "missing-meta", "duplicate", "foreign-shape", "next", "too-many"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				resource := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/ghost/api/admin/"), "/")
				if resource != "labels" && resource != "tiers" {
					return false
				}
				if r.URL.Query().Get("fields") != "id,name" || r.URL.Query().Get("limit") != "100" {
					t.Error("options request not bounded")
				}
				options := []map[string]string{{"id": testLabel, "name": "Club"}}
				total := 1
				var next any
				if failure == "duplicate" {
					options = append(options, options[0])
					total = 2
				}
				if failure == "foreign-shape" {
					options[0]["id"] = "invalid"
				}
				if failure == "next" {
					next = 1
				}
				if failure == "too-many" {
					total = 1001
				}
				body := map[string]any{resource: options, "meta": map[string]any{"pagination": map[string]any{"total": total, "next": next}}}
				if failure == "missing-meta" {
					delete(body, "meta")
				}
				_ = json.NewEncoder(w).Encode(body)
				return true
			}
			options, err := f.client.ReadOptions(context.Background())
			if (err == nil) != (failure == "") {
				t.Fatalf("options result: %v", err)
			}
			if failure == "" && (len(options.Labels) != 1 || len(options.Tiers) != 1) {
				t.Fatal("lost available options")
			}
		})
	}
}

func TestAccessGatewayRedirectIsIdentifiedWithoutFollowing(t *testing.T) {
	for _, tc := range []struct {
		location string
		gateway  bool
	}{
		{"https://team.cloudflareaccess.com/cdn-cgi/access/login/publication.example?meta=private-value", true},
		{"https://team.cloudflareaccess.com.attacker.example/cdn-cgi/access/login/publication.example", false},
		{"https://publication.example/signin", false},
	} {
		t.Run(tc.location, func(t *testing.T) {
			f := newFixture(t)
			requests := 0
			f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				requests++
				w.Header().Set("Location", tc.location)
				w.WriteHeader(http.StatusFound)
				return true
			}
			err := f.client.CheckIntegration(context.Background())
			if errors.Is(err, ErrAccessGateway) != tc.gateway || err == nil {
				t.Fatal("incorrect gateway result", err)
			}
			if requests != 1 || strings.Contains(err.Error(), "private-value") {
				t.Fatal("redirect followed or upstream details leaked")
			}
		})
	}
}
