package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/3tternp/tracewire/internal/auth"
	"github.com/3tternp/tracewire/internal/auth/authtest"
)

func setup(t *testing.T) (*auth.OIDC, *authtest.Issuer) {
	is := authtest.New(t, "tracewire")
	o, err := auth.New(auth.Config{Issuer: is.Issuer(), ClientID: "tracewire"})
	if err != nil {
		t.Fatal(err)
	}
	return o, is
}

func TestValidTokenAndRoles(t *testing.T) {
	o, is := setup(t)
	ctx := context.Background()
	cases := []struct {
		roles []string
		want  string
	}{
		{[]string{"tracewire-viewer"}, "viewer"},
		{[]string{"tracewire-viewer", "tracewire-admin", "offline_access"}, "admin"},
		{[]string{"tracewire-analyst"}, "analyst"},
		{[]string{"offline_access", "uma_authorization"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		cl, err := o.Verify(ctx, is.Token(is.Defaults("alice", c.roles...)))
		if err != nil || cl.Role != c.want || cl.Username != "alice" || cl.Subject != "alice" || cl.Email != "alice@example.com" {
			t.Errorf("roles %v: %+v %v", c.roles, cl, err)
		}
	}
	// roles granted on the client itself (resource_access) count too
	c := is.Defaults("bob")
	c["resource_access"] = map[string]any{"tracewire": map[string]any{"roles": []string{"tracewire-analyst"}}}
	if cl, err := o.Verify(ctx, is.Token(c)); err != nil || cl.Role != "analyst" {
		t.Errorf("client roles: %+v %v", cl, err)
	}
	// ES256 works as well
	if cl, err := o.Verify(ctx, is.Sign("ES256", "ec-1", is.Defaults("eve", "tracewire-viewer"))); err != nil || cl.Role != "viewer" {
		t.Errorf("es256: %+v %v", cl, err)
	}
	// audience may be carried in aud instead of azp
	c = is.Defaults("dan", "tracewire-viewer")
	delete(c, "azp")
	c["aud"] = []string{"account", "tracewire"}
	if _, err := o.Verify(ctx, is.Token(c)); err != nil {
		t.Errorf("aud: %v", err)
	}
}

func TestRejections(t *testing.T) {
	o, is := setup(t)
	ctx := context.Background()
	mut := func(f func(authtest.Claims)) string {
		c := is.Defaults("x", "tracewire-admin")
		f(c)
		return is.Token(c)
	}
	bad := map[string]string{
		"expired":        mut(func(c authtest.Claims) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() }),
		"no exp":         mut(func(c authtest.Claims) { delete(c, "exp") }),
		"not yet valid":  mut(func(c authtest.Claims) { c["nbf"] = time.Now().Add(time.Hour).Unix() }),
		"wrong issuer":   mut(func(c authtest.Claims) { c["iss"] = "https://evil.example/realms/tracewire" }),
		"wrong audience": mut(func(c authtest.Claims) { c["azp"] = "other-app"; c["aud"] = []string{"other-app"} }),
		"no subject":     mut(func(c authtest.Claims) { delete(c, "sub") }),
		"alg none":       is.Sign("none", is.KID, is.Defaults("x", "tracewire-admin")),
		"alg HS256":      is.Sign("HS256", is.KID, is.Defaults("x", "tracewire-admin")),
		"unknown kid":    is.Sign("RS256", "nope", is.Defaults("x", "tracewire-admin")),
		"garbage":        "not.a.jwt.at.all",
		"empty":          "",
	}
	good := is.Token(is.Defaults("x", "tracewire-admin"))
	parts := strings.Split(good, ".")
	bad["tampered payload"] = parts[0] + "." + parts[1][:len(parts[1])-2] + "AA." + parts[2]
	bad["tampered signature"] = parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-4] + "AAAA"
	bad["ec sig under rsa alg"] = parts[0] + "." + parts[1] + "." + strings.Repeat("A", 86)
	for name, tok := range bad {
		if cl, err := o.Verify(ctx, tok); err == nil || !errors.Is(err, auth.ErrInvalid) {
			t.Errorf("%s: accepted or wrong error: %+v %v", name, cl, err)
		}
	}
	if _, err := o.Verify(ctx, good); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
}

func TestJWKSCachingAndRefreshOnRotation(t *testing.T) {
	o, is := setup(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := o.Verify(ctx, is.Token(is.Defaults("a", "tracewire-viewer"))); err != nil {
			t.Fatal(err)
		}
	}
	if is.JWKSHits != 1 {
		t.Errorf("jwks fetched %d times for 5 tokens, want 1", is.JWKSHits)
	}
	// unknown kid must not trigger a refetch storm
	for i := 0; i < 10; i++ {
		o.Verify(ctx, is.Sign("RS256", "ghost", is.Defaults("a")))
	}
	if is.JWKSHits > 2 {
		t.Errorf("unknown kid caused %d jwks fetches", is.JWKSHits)
	}
}

func TestInternalDiscoveryBase(t *testing.T) {
	is := authtest.New(t, "tracewire")
	o, _ := auth.New(auth.Config{Issuer: "https://sso.public.example/realms/tracewire", DiscoveryBase: is.Issuer(), ClientID: "tracewire"})
	c := is.Defaults("a", "tracewire-viewer")
	c["iss"] = "https://sso.public.example/realms/tracewire"
	if _, err := o.Verify(context.Background(), is.Token(c)); err != nil {
		t.Fatalf("public issuer with internal discovery: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := auth.New(auth.Config{}); err == nil {
		t.Error("empty config accepted")
	}
}
