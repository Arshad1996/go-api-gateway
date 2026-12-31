package mockidp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

func newTestIDP(t *testing.T) *httptest.Server {
	t.Helper()
	idp, err := New(Config{Issuer: "mock-idp", Audience: "api-gateway", TokenTTL: 10 * time.Minute})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	srv := httptest.NewServer(idp.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func postToken(t *testing.T, baseURL, body string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Post(baseURL+"/token", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp, buf.Bytes()
}

func TestJWKSAndHealth(t *testing.T) {
	srv := newTestIDP(t)

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("health status = %d", resp.StatusCode)
	}

	resp, err = http.Get(srv.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jwks status = %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0].Kty != "RSA" || doc.Keys[0].Alg != "RS256" || doc.Keys[0].Kid != DefaultKeyID || doc.Keys[0].N == "" || doc.Keys[0].E == "" {
		t.Fatalf("unexpected JWKS: %+v", doc.Keys)
	}
}

func TestTokenIsVerifiableAgainstJWKS(t *testing.T) {
	srv := newTestIDP(t)

	// The demo token endpoint accepts an empty body and applies defaults.
	resp, body := postToken(t, srv.URL, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token status = %d, body = %s", resp.StatusCode, body)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tr.TokenType != "Bearer" || tr.Subject != "demo-user" || tr.ExpiresIn != 600 || len(tr.Roles) != 1 || tr.Roles[0] != "user" {
		t.Fatalf("unexpected token response: %+v", tr)
	}

	kf, err := keyfunc.NewDefaultCtx(t.Context(), []string{srv.URL + "/.well-known/jwks.json"})
	if err != nil {
		t.Fatalf("keyfunc: %v", err)
	}
	claims := jwt.MapClaims{}
	parsed, err := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer("mock-idp"),
		jwt.WithAudience("api-gateway"),
		jwt.WithExpirationRequired(),
	).ParseWithClaims(tr.Token, claims, kf.KeyfuncCtx(t.Context()))
	if err != nil || !parsed.Valid {
		t.Fatalf("issued token failed verification: %v", err)
	}
	if claims["sub"] != "demo-user" || claims["jti"] == nil {
		t.Errorf("claims = %v", claims)
	}

	resp, body = postToken(t, srv.URL, `{"sub":"alice","roles":["admin","user"],"ttl_seconds":30}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /token with body status = %d, body = %s", resp.StatusCode, body)
	}
	tr = tokenResponse{}
	_ = json.Unmarshal(body, &tr)
	if tr.Subject != "alice" || tr.ExpiresIn != 30 || len(tr.Roles) != 2 {
		t.Errorf("unexpected token response: %+v", tr)
	}
}

func TestTokenRejectsInvalidRequests(t *testing.T) {
	srv := newTestIDP(t)
	tests := []struct {
		name string
		body string
	}{
		{"malformed json", "{not json"},
		{"unknown field", `{"sub":"a","admin":true}`},
		{"two objects", `{"sub":"a"}{"sub":"b"}`},
		{"bad subject", `{"sub":"bad subject!"}`},
		{"subject too long", `{"sub":"` + strings.Repeat("a", 65) + `"}`},
		{"bad role", `{"roles":["admin\r\nX: 1"]}`},
		{"too many roles", `{"roles":["a","b","c","d","e","f","g","h","i","j","k"]}`},
		{"ttl zero explicit negative", `{"ttl_seconds":-5}`},
		{"ttl too long", `{"ttl_seconds":3601}`},
		{"body too large", `{"sub":"` + strings.Repeat("a", 5000) + `"}`},
	}
	for _, tc := range tests {
		resp, body := postToken(t, srv.URL, tc.body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body %s)", tc.name, resp.StatusCode, body)
		}
	}
}
