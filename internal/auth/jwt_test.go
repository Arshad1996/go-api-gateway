package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "mock-idp"
	testAudience = "api-gateway"
	testKID      = "test-key-1"
)

type testIDP struct {
	key    *rsa.PrivateKey
	server *httptest.Server
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newTestIDP(t *testing.T) *testIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	jwks := map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": testKID,
			"n":   b64(key.N.Bytes()),
			"e":   b64(big.NewInt(int64(key.E)).Bytes()),
		}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(srv.Close)
	return &testIDP{key: key, server: srv}
}

func (i *testIDP) sign(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return s
}

func baseClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss":   testIssuer,
		"aud":   testAudience,
		"sub":   "user-123",
		"roles": []string{"user"},
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
	}
}

func newTestVerifier(t *testing.T, idp *testIDP, mutate func(*Config)) *Verifier {
	t.Helper()
	cfg := Config{
		Issuer:   testIssuer,
		Audience: testAudience,
		JWKSURL:  idp.server.URL + "/.well-known/jwks.json",
		Leeway:   30 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return v
}

func TestVerifyValidToken(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, nil)
	token := idp.sign(t, idp.key, testKID, baseClaims())

	p, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if p.Subject != "user-123" {
		t.Errorf("subject = %q, want user-123", p.Subject)
	}
	if !p.HasRole("user") || p.HasRole("admin") || p.HasAnyRole([]string{"admin"}) {
		t.Errorf("unexpected role checks for %v", p.Roles)
	}
	if !p.HasAnyRole(nil) || !p.HasAnyRole([]string{"admin", "user"}) {
		t.Errorf("HasAnyRole should accept empty and matching requirements for %v", p.Roles)
	}
}

func TestVerifyCustomRolesClaimAndStringRole(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, func(c *Config) { c.RolesClaim = "permissions" })
	claims := baseClaims()
	delete(claims, "roles")
	claims["permissions"] = "admin"
	token := idp.sign(t, idp.key, testKID, claims)

	p, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if !p.HasRole("admin") {
		t.Errorf("roles = %v, want admin", p.Roles)
	}
}

func TestVerifyLeeway(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, nil)

	claims := baseClaims()
	claims["exp"] = time.Now().Add(-20 * time.Second).Unix()
	if _, err := v.Verify(context.Background(), idp.sign(t, idp.key, testKID, claims)); err != nil {
		t.Fatalf("token expiring 20s ago should pass with 30s leeway: %v", err)
	}
}

func TestVerifyMissingToken(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, nil)
	for _, raw := range []string{"", "   "} {
		_, err := v.Verify(context.Background(), raw)
		if !errors.Is(err, ErrMissingToken) {
			t.Errorf("Verify(%q) error = %v, want ErrMissingToken", raw, err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, nil)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	withClaims := func(mutate func(jwt.MapClaims)) string {
		claims := baseClaims()
		mutate(claims)
		return idp.sign(t, idp.key, testKID, claims)
	}
	hsToken := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		tok.Header["kid"] = testKID
		s, err := tok.SignedString([]byte("not-a-valid-rsa-key-signing-secret-0123456789"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	tests := []struct {
		name  string
		token string
	}{
		{"wrong issuer", withClaims(func(c jwt.MapClaims) { c["iss"] = "someone-else" })},
		{"wrong audience", withClaims(func(c jwt.MapClaims) { c["aud"] = "other-api" })},
		{"missing audience", withClaims(func(c jwt.MapClaims) { delete(c, "aud") })},
		{"expired beyond leeway", withClaims(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-5 * time.Minute).Unix() })},
		{"missing expiration", withClaims(func(c jwt.MapClaims) { delete(c, "exp") })},
		{"not valid yet", withClaims(func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(5 * time.Minute).Unix() })},
		{"issued in the future", withClaims(func(c jwt.MapClaims) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() })},
		{"signed with another key", idp.sign(t, otherKey, testKID, baseClaims())},
		{"unknown key id", idp.sign(t, idp.key, "other-kid", baseClaims())},
		{"algorithm confusion HS256", hsToken(baseClaims())},
		{"malformed", "not.a.jwt"},
		{"missing subject", withClaims(func(c jwt.MapClaims) { delete(c, "sub") })},
		{"blank subject", withClaims(func(c jwt.MapClaims) { c["sub"] = "   " })},
		{"control characters in subject", withClaims(func(c jwt.MapClaims) { c["sub"] = "user\r\nX-Injected: 1" })},
		{"roles wrong type", withClaims(func(c jwt.MapClaims) { c["roles"] = 42 })},
		{"roles array with non-string", withClaims(func(c jwt.MapClaims) { c["roles"] = []any{"user", 7} })},
		{"role with injection characters", withClaims(func(c jwt.MapClaims) { c["roles"] = []string{"admin\r\nX-Injected: 1"} })},
		{"role with space", withClaims(func(c jwt.MapClaims) { c["roles"] = []string{"super admin"} })},
		{"too many roles", withClaims(func(c jwt.MapClaims) {
			roles := make([]string, 0, 65)
			for i := 0; i < 65; i++ {
				roles = append(roles, "role")
			}
			c["roles"] = roles
		})},
	}
	for _, tc := range tests {
		_, err := v.Verify(context.Background(), tc.token)
		if err == nil {
			t.Errorf("%s: Verify() succeeded, want error", tc.name)
			continue
		}
		if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: error = %v, want ErrInvalidToken", tc.name, err)
		}
	}
}

func TestVerifyRolesAreDeduplicatedAndBounded(t *testing.T) {
	idp := newTestIDP(t)
	v := newTestVerifier(t, idp, nil)
	claims := baseClaims()
	claims["roles"] = []string{"user", "admin", "user", "reader:orders"}
	p, err := v.Verify(context.Background(), idp.sign(t, idp.key, testKID, claims))
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	want := []string{"user", "admin", "reader:orders"}
	if len(p.Roles) != len(want) {
		t.Fatalf("roles = %v, want %v", p.Roles, want)
	}
	for i := range want {
		if p.Roles[i] != want[i] {
			t.Errorf("roles = %v, want %v", p.Roles, want)
		}
	}
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header  string
		want    string
		wantErr error
	}{
		{"Bearer abc.def.ghi", "abc.def.ghi", nil},
		{"bearer abc", "abc", nil},
		{"  Bearer   abc  ", "abc", nil},
		{"", "", ErrMissingToken},
		{"   ", "", ErrMissingToken},
		{"Basic dXNlcjpwYXNz", "", ErrInvalidToken},
		{"Bearer", "", ErrInvalidToken},
		{"Bearer    ", "", ErrInvalidToken},
		{"abc.def.ghi", "", ErrInvalidToken},
		{"Bearer abc def", "", ErrInvalidToken},
		{"Bearer abc\r\nX: y", "", ErrInvalidToken},
	}
	for _, tc := range tests {
		got, err := BearerToken(tc.header)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("BearerToken(%q) error = %v, want %v", tc.header, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("BearerToken(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestNewConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{"missing issuer", Config{Audience: "a", JWKSURL: "http://localhost/jwks"}},
		{"missing audience", Config{Issuer: "i", JWKSURL: "http://localhost/jwks"}},
		{"missing jwks", Config{Issuer: "i", Audience: "a"}},
		{"jwks wrong scheme", Config{Issuer: "i", Audience: "a", JWKSURL: "file:///tmp/jwks.json"}},
		{"jwks relative", Config{Issuer: "i", Audience: "a", JWKSURL: "/jwks.json"}},
		{"negative leeway", Config{Issuer: "i", Audience: "a", JWKSURL: "http://localhost/jwks", Leeway: -time.Second}},
		{"excessive leeway", Config{Issuer: "i", Audience: "a", JWKSURL: "http://localhost/jwks", Leeway: time.Hour}},
	}
	for _, tc := range tests {
		if v, err := New(context.Background(), tc.cfg); err == nil {
			t.Errorf("%s: New() succeeded (%v), want error", tc.name, v)
		}
	}
}

func TestPrincipalContext(t *testing.T) {
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Error("empty context must not contain a principal")
	}
	ctx := WithPrincipal(context.Background(), Principal{Subject: "u1", Roles: []string{"admin"}})
	p, ok := PrincipalFromContext(ctx)
	if !ok || p.Subject != "u1" || !p.HasRole("admin") {
		t.Errorf("principal = %+v ok=%v", p, ok)
	}
}
