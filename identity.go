package ghost

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/mail"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type identityClaims struct {
	jwt.RegisteredClaims
	Scope string `json:"scope"`
	KeyID string `json:"kid"`
}

// VerifyIdentity validates an identity-scoped proof and independently resolves its
// signed email subject to exactly one current member. The returned stable UUID
// is site-scoped; it must never link to a local account by email. Proof is not saved.
func (c *Client) VerifyIdentity(ctx context.Context, proof string) (Member, error) {
	if len(proof) == 0 || len(proof) > 16<<10 {
		return Member{}, ErrInvalidProof
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.checkRelease(ctx); err != nil {
		return Member{}, err
	}
	claims := &identityClaims{}
	var keyErr error
	now := c.now()
	token, err := jwt.ParseWithClaims(proof, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" || len(kid) > 256 || t.Header["typ"] != "JWT" {
			return nil, ErrInvalidProof
		}
		for _, header := range []string{"jku", "x5u", "jwk", "x5c", "crit"} {
			if _, present := t.Header[header]; present {
				return nil, ErrInvalidProof
			}
		}
		key, err := c.identityKey(ctx, kid)
		keyErr = err
		return key, err
	}, jwt.WithValidMethods([]string{"RS512"}), jwt.WithIssuer(c.issuer), jwt.WithAudience(c.issuer),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }), jwt.WithStrictDecoding())
	if keyErr != nil {
		return Member{}, keyErr
	}
	if err != nil || token == nil || !token.Valid || claims.Scope != "members:identity" || claims.IssuedAt == nil || claims.ExpiresAt == nil ||
		now.Sub(claims.IssuedAt.Time) > 5*time.Minute || !claims.ExpiresAt.After(claims.IssuedAt.Time) ||
		claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 10*time.Minute || len(claims.Audience) != 1 ||
		claims.KeyID != token.Header["kid"] || !emailSubject(claims.Subject) {
		return Member{}, ErrInvalidProof
	}
	return c.memberByEmail(ctx, claims.Subject)
}

func emailSubject(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, "\r\n\x00") {
		return false
	}
	address, err := mail.ParseAddress(s)
	return err == nil && address.Address == s && address.Name == ""
}

// Keys are fetched once per verification from the configured endpoint. No
// token-supplied URL, persistent positive cache, or unknown-kid fallback is used.
// A fresh set naturally includes published previous/next rotation keys.
func (c *Client) identityKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
			D   string `json:"d"`
		} `json:"keys"`
	}
	if err := c.get(ctx, c.jwksURL, false, &set); err != nil {
		return nil, err
	}
	if len(set.Keys) == 0 || len(set.Keys) > 8 {
		return nil, ErrUnavailable
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, nerr := base64.RawURLEncoding.Strict().DecodeString(k.N)
		e, eerr := base64.RawURLEncoding.Strict().DecodeString(k.E)
		// Ghost 6.67 omits the optional JWK "use" member; later
		// releases publish "sig". An explicit non-signature use is rejected.
		if k.Kty != "RSA" || k.Kid == "" || k.Use != "" && k.Use != "sig" || k.Alg != "" && k.Alg != "RS512" || k.D != "" ||
			nerr != nil || eerr != nil || len(n) < 256 || len(n) > 1024 || len(e) > 4 || len(e) == 0 || keys[k.Kid] != nil {
			return nil, ErrUnavailable
		}
		modulus := new(big.Int).SetBytes(n)
		exponent := new(big.Int).SetBytes(e).Int64()
		if modulus.BitLen() < 2048 || modulus.Bit(0) == 0 || exponent != 65537 {
			return nil, ErrUnavailable
		}
		keys[k.Kid] = &rsa.PublicKey{N: modulus, E: int(exponent)}
	}
	key := keys[kid]
	if key == nil {
		return nil, ErrInvalidProof
	}
	return key, nil
}
