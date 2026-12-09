// Package auth validates Keycloak (OpenID Connect) access tokens. Tracewire is a pure
// resource server: Keycloak authenticates people (passwords, MFA, SSO) and issues JWTs;
// Tracewire checks signature, issuer, expiry and audience and reads roles from the token.
package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Roles, lowest to highest privilege.
const (
	RoleViewer  = "viewer"
	RoleAnalyst = "analyst"
	RoleAdmin   = "admin"
)

// Config describes the Keycloak realm Tracewire trusts.
type Config struct {
	// Issuer is the exact `iss` value in tokens, e.g. https://sso.example.com/realms/tracewire.
	Issuer string
	// DiscoveryBase overrides where the OIDC discovery document is fetched from, for
	// deployments where Tracewire reaches Keycloak at an internal URL (e.g. http://keycloak:8080/realms/tracewire).
	DiscoveryBase string
	// ClientID is the Tracewire client; tokens must carry it in `aud` or `azp`.
	ClientID string
	// RolePrefix maps Keycloak roles "<prefix>admin|analyst|viewer" (default "tracewire-").
	RolePrefix string
	HTTP       *http.Client
	Leeway     time.Duration
}

// Claims are the verified facts about a caller.
type Claims struct {
	Subject  string
	Username string
	Email    string
	Name     string
	Roles    []string // raw Keycloak roles (realm + client)
	Role     string   // effective Tracewire role, "" if none granted
	Expires  time.Time
}

type OIDC struct {
	cfg Config

	mu        sync.Mutex
	jwksURL   string
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

// New validates the config. No network I/O happens until the first token is verified.
func New(cfg Config) (*OIDC, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, errors.New("oidc: issuer and client id are required")
	}
	if cfg.RolePrefix == "" {
		cfg.RolePrefix = "tracewire-"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 60 * time.Second
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	cfg.DiscoveryBase = strings.TrimRight(cfg.DiscoveryBase, "/")
	return &OIDC{cfg: cfg, keys: map[string]crypto.PublicKey{}}, nil
}

func (o *OIDC) Issuer() string   { return o.cfg.Issuer }
func (o *OIDC) ClientID() string { return o.cfg.ClientID }

func (o *OIDC) get(ctx context.Context, url string, v any) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := o.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func b64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	return b
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, e := new(big.Int).SetBytes(b64(k.N)), new(big.Int).SetBytes(b64(k.E))
		if n.BitLen() < 2048 || !e.IsInt64() {
			return nil, errors.New("rsa key too small")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, errors.New("unsupported curve " + k.Crv)
		}
		x, y := new(big.Int).SetBytes(b64(k.X)), new(big.Int).SetBytes(b64(k.Y))
		if !c.IsOnCurve(x, y) {
			return nil, errors.New("point not on curve")
		}
		return &ecdsa.PublicKey{Curve: c, X: x, Y: y}, nil
	}
	return nil, errors.New("unsupported key type " + k.Kty)
}

// refresh fetches the realm's signing keys. force=false honours a 30s minimum interval.
func (o *OIDC) refresh(ctx context.Context, force bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !force && time.Since(o.fetchedAt) < 30*time.Second && len(o.keys) > 0 {
		return nil
	}
	if o.jwksURL == "" {
		base := o.cfg.DiscoveryBase
		if base == "" {
			base = o.cfg.Issuer
		}
		var d struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := o.get(ctx, base+"/.well-known/openid-configuration", &d); err != nil {
			return fmt.Errorf("oidc discovery: %w", err)
		}
		if d.JWKSURI == "" {
			return errors.New("oidc discovery: no jwks_uri")
		}
		o.jwksURL = d.JWKSURI
		if o.cfg.DiscoveryBase != "" { // the advertised host may be the public one; fetch via the internal base
			if i := strings.Index(d.JWKSURI, "/protocol/"); i >= 0 {
				o.jwksURL = o.cfg.DiscoveryBase + d.JWKSURI[i:]
			}
		}
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := o.get(ctx, o.jwksURL, &set); err != nil {
		return fmt.Errorf("oidc jwks: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pk, err := k.public(); err == nil {
			keys[k.Kid] = pk
		}
	}
	if len(keys) == 0 {
		return errors.New("oidc jwks: no usable signing keys")
	}
	o.keys, o.fetchedAt = keys, time.Now()
	return nil
}

func (o *OIDC) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	o.mu.Lock()
	k, ok := o.keys[kid]
	stale := time.Since(o.fetchedAt) > time.Hour
	o.mu.Unlock()
	if ok && !stale {
		return k, nil
	}
	if err := o.refresh(ctx, false); err != nil && !ok {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if k, ok := o.keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

// ErrInvalid wraps every verification failure so callers can answer 401 uniformly.
var ErrInvalid = errors.New("invalid token")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

type rawClaims struct {
	Iss      string          `json:"iss"`
	Sub      string          `json:"sub"`
	Aud      json.RawMessage `json:"aud"`
	Azp      string          `json:"azp"`
	Exp      float64         `json:"exp"`
	Nbf      float64         `json:"nbf"`
	Username string          `json:"preferred_username"`
	Email    string          `json:"email"`
	Name     string          `json:"name"`
	Realm    struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	Resource map[string]struct {
		Roles []string `json:"roles"`
	} `json:"resource_access"`
	Typ string `json:"typ"`
}

func audHas(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

// Verify checks a compact JWT and returns the caller's claims.
func (o *OIDC) Verify(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("not a JWT")
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(b64(parts[0]), &h); err != nil {
		return nil, invalid("bad header")
	}
	if h.Alg != "RS256" && h.Alg != "RS384" && h.Alg != "RS512" && h.Alg != "ES256" && h.Alg != "ES384" {
		return nil, invalid("algorithm %q not accepted", h.Alg) // rejects none and HS* (key-confusion)
	}
	pub, err := o.key(ctx, h.Kid)
	if err != nil {
		return nil, invalid("%v", err)
	}
	signed := []byte(parts[0] + "." + parts[1])
	sig := b64(parts[2])
	var hash crypto.Hash
	switch h.Alg {
	case "RS256", "ES256":
		hash = crypto.SHA256
	case "RS384", "ES384":
		hash = crypto.SHA384
	default:
		hash = crypto.SHA512
	}
	var sum []byte
	switch hash {
	case crypto.SHA256:
		s := sha256.Sum256(signed)
		sum = s[:]
	case crypto.SHA384:
		s := sha512.Sum384(signed)
		sum = s[:]
	default:
		s := sha512.Sum512(signed)
		sum = s[:]
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if !strings.HasPrefix(h.Alg, "RS") || rsa.VerifyPKCS1v15(k, hash, sum, sig) != nil {
			return nil, invalid("bad signature")
		}
	case *ecdsa.PublicKey:
		if !strings.HasPrefix(h.Alg, "ES") || len(sig)%2 != 0 || len(sig) == 0 {
			return nil, invalid("bad signature")
		}
		r, s := new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(k, sum, r, s) {
			return nil, invalid("bad signature")
		}
	default:
		return nil, invalid("unsupported key")
	}
	var c rawClaims
	if err := json.Unmarshal(b64(parts[1]), &c); err != nil {
		return nil, invalid("bad claims")
	}
	now := time.Now()
	if c.Iss != o.cfg.Issuer {
		return nil, invalid("issuer mismatch")
	}
	if c.Exp == 0 || now.After(time.Unix(int64(c.Exp), 0).Add(o.cfg.Leeway)) {
		return nil, invalid("token expired")
	}
	if c.Nbf != 0 && now.Add(o.cfg.Leeway).Before(time.Unix(int64(c.Nbf), 0)) {
		return nil, invalid("token not yet valid")
	}
	if !audHas(c.Aud, o.cfg.ClientID) && c.Azp != o.cfg.ClientID {
		return nil, invalid("token not issued for this client")
	}
	if c.Sub == "" {
		return nil, invalid("no subject")
	}
	roles := append([]string{}, c.Realm.Roles...)
	if rc, ok := c.Resource[o.cfg.ClientID]; ok {
		roles = append(roles, rc.Roles...)
	}
	return &Claims{Subject: c.Sub, Username: c.Username, Email: c.Email, Name: c.Name, Roles: roles, Role: o.effectiveRole(roles), Expires: time.Unix(int64(c.Exp), 0)}, nil
}

// effectiveRole picks the highest Tracewire role among the token's Keycloak roles.
func (o *OIDC) effectiveRole(roles []string) string {
	best := ""
	rank := map[string]int{"": 0, RoleViewer: 1, RoleAnalyst: 2, RoleAdmin: 3}
	for _, r := range roles {
		if !strings.HasPrefix(r, o.cfg.RolePrefix) {
			continue
		}
		name := strings.TrimPrefix(r, o.cfg.RolePrefix)
		if rank[name] > rank[best] {
			best = name
		}
	}
	return best
}
