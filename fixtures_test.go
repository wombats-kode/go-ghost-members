package ghost

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestGhostRuntimeFixtures(t *testing.T) {
	fixturePath := os.Getenv("GHOST_RUNTIME_FIXTURE")
	expectedRelease := os.Getenv("GHOST_RUNTIME_RELEASE")
	if fixturePath == "" {
		fixturePath = "testdata/ghost669.json"
		expectedRelease = "6.69.0"
	}
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var captured struct {
		Release     string `json:"release"`
		Issuer      string `json:"issuer"`
		Identity    string `json:"identity"`
		Entitlement string `json:"entitlement"`
		JWKS        struct {
			Keys []map[string]any `json:"keys"`
		} `json:"jwks"`
		Members []map[string]any `json:"members"`
	}
	if err := json.Unmarshal(data, &captured); err != nil {
		t.Fatal(err)
	}
	if captured.Release != expectedRelease || (len(captured.Members) != 5 && len(captured.Members) != 8) {
		t.Fatal("unexpected runtime fixture provenance")
	}
	f := newFixture(t)
	f.client.issuer = captured.Issuer
	f.keys = captured.JWKS.Keys
	member, err := f.client.VerifyIdentity(context.Background(), captured.Identity)
	if err != nil || member.UUID != testUUID {
		t.Fatalf("actual Ghost identity token: %v", err)
	}
	if _, err := f.client.VerifyIdentity(context.Background(), captured.Entitlement); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("actual Ghost entitlement token accepted: %v", err)
	}
	for i, wire := range captured.Members {
		f.member = wire
		m, err := f.client.ReadMember(context.Background(), testID, testUUID)
		if err != nil {
			t.Fatalf("upstream serialized member %d (%s): %v", i, wire["status"], err)
		}
		if !m.Membership.Complete || m.Membership.Status != wire["status"] {
			t.Fatalf("wrong normalized membership: %+v", m.Membership)
		}
		if wire["status"] != "free" {
			if len(m.Membership.Entitlements) != 1 || m.Membership.Entitlements[0].Kind != wire["status"] {
				t.Fatalf("wrong entitlement: %+v", m.Membership)
			}
			tiers, _ := wire["tiers"].([]any)
			tier, _ := tiers[0].(map[string]any)
			wantLifetime := wire["status"] == "comped" && tier["expiry_at"] == nil
			if m.Membership.Entitlements[0].NoExpiry != wantLifetime {
				t.Fatalf("wrong lifetime mapping at member %d", i)
			}
		}
	}
}

func TestSignedEmailWithApostrophe(t *testing.T) {
	f := newFixture(t)
	claims := f.claims()
	claims.Subject = "o'brien@example.com"
	f.member["email"] = claims.Subject
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/ghost/api/admin/members/" && r.URL.Query().Get("filter") != "email:'o\\'brien@example.com'" {
			t.Error("incorrect NQL literal escaping")
		}
		return false
	}
	proof := sign(t, claims, jwt.SigningMethodRS512, testKey(t), nil)
	if _, err := f.client.VerifyIdentity(context.Background(), proof); err != nil {
		t.Fatal(err)
	}
}
