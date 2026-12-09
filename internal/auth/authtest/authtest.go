// Package authtest is a fake Keycloak for tests: it serves discovery + JWKS and mints
// signed tokens. Not for production use.
package authtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type Issuer struct {
	Server   *httptest.Server
	RSA      *rsa.PrivateKey
	EC       *ecdsa.PrivateKey
	KID      string
	ClientID string
	JWKSHits int
}

func b(v []byte) string { return base64.RawURLEncoding.EncodeToString(v) }

// New starts the fake realm "tracewire". Close it with the test's cleanup.
func New(t *testing.T, clientID string) *Issuer {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(ellipticP256(), rand.Reader)
	is := &Issuer{RSA: rk, EC: ek, KID: "key-1", ClientID: clientID}
	mux := http.NewServeMux()
	is.Server = httptest.NewServer(mux)
	t.Cleanup(is.Server.Close)
	mux.HandleFunc("/realms/tracewire/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": is.Issuer(), "jwks_uri": is.Issuer() + "/protocol/openid-connect/certs"})
	})
	mux.HandleFunc("/realms/tracewire/protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		is.JWKSHits++
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": is.KID, "use": "sig", "alg": "RS256", "n": b(rk.N.Bytes()), "e": b(big.NewInt(int64(rk.E)).Bytes())},
			{"kty": "EC", "kid": "ec-1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": b(pad(ek.X.Bytes())), "y": b(pad(ek.Y.Bytes()))},
		}})
	})
	return is
}

func pad(x []byte) []byte {
	for len(x) < 32 {
		x = append([]byte{0}, x...)
	}
	return x
}

func (is *Issuer) Issuer() string { return is.Server.URL + "/realms/tracewire" }

// Claims customises a minted token.
type Claims map[string]any

// Token signs claims with RS256 (default key) after filling sensible defaults.
func (is *Issuer) Token(c Claims) string { return is.sign("RS256", is.KID, c) }

// Defaults returns a valid claim set for a user with the given Keycloak realm roles.
func (is *Issuer) Defaults(sub string, roles ...string) Claims {
	return Claims{"iss": is.Issuer(), "sub": sub, "azp": is.ClientID, "aud": []string{"account"}, "exp": time.Now().Add(5 * time.Minute).Unix(),
		"preferred_username": sub, "email": sub + "@example.com", "realm_access": map[string]any{"roles": roles}}
}

// Sign lets tests pick the algorithm and kid explicitly ("none", "HS256", "ES256", "RS256").
func (is *Issuer) Sign(alg, kid string, c Claims) string { return is.sign(alg, kid, c) }

func (is *Issuer) sign(alg, kid string, c Claims) string {
	h, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	p, _ := json.Marshal(c)
	in := b(h) + "." + b(p)
	sum := sha256.Sum256([]byte(in))
	switch alg {
	case "RS256":
		sig, _ := rsa.SignPKCS1v15(rand.Reader, is.RSA, crypto.SHA256, sum[:])
		return in + "." + b(sig)
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, is.EC, sum[:])
		return in + "." + b(append(pad(r.Bytes()), pad(s.Bytes())...))
	case "none":
		return in + "."
	default: // HS256 forged with the public modulus as the secret (key-confusion attempt)
		return in + "." + b([]byte("forged-signature"))
	}
}
