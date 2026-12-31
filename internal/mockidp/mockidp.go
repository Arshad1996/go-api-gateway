// Package mockidp is a synthetic local identity provider for demos and tests.
// It generates an ephemeral RSA key in memory at startup, publishes it as a
// JWKS and issues RS256 demo tokens. It is NOT a real identity provider and
// must never be exposed publicly.
package mockidp

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	// DefaultIssuer and DefaultAudience match the gateway's local defaults.
	DefaultIssuer   = "mock-idp"
	DefaultAudience = "api-gateway"
	// DefaultKeyID is the kid of the ephemeral signing key.
	DefaultKeyID = "mock-idp-key-1"
	// DefaultTokenTTL is used when the request does not specify ttl_seconds.
	DefaultTokenTTL = 15 * time.Minute
	// MaxTokenTTL caps ttl_seconds accepted by the demo token endpoint.
	MaxTokenTTL = time.Hour

	maxTokenRequestBytes = 4 << 10
	maxRoles             = 10
)

var (
	subjectPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	rolePattern    = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,32}$`)
)

// Config configures the mock identity provider.
type Config struct {
	Issuer   string
	Audience string
	KeyID    string
	TokenTTL time.Duration
	Now      func() time.Time
}

// IDP is the mock identity provider HTTP handler.
type IDP struct {
	cfg     Config
	key     *rsa.PrivateKey
	keyID   string
	handler http.Handler
}

// New generates an ephemeral RSA-2048 key and returns the mock IdP.
func New(cfg Config) (*IDP, error) {
	if cfg.Issuer == "" {
		cfg.Issuer = DefaultIssuer
	}
	if cfg.Audience == "" {
		cfg.Audience = DefaultAudience
	}
	if cfg.KeyID == "" {
		cfg.KeyID = DefaultKeyID
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = DefaultTokenTTL
	}
	if cfg.TokenTTL > MaxTokenTTL {
		return nil, fmt.Errorf("mockidp: token TTL must be <= %s", MaxTokenTTL)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("mockidp: generate RSA key: %w", err)
	}

	idp := &IDP{cfg: cfg, key: key, keyID: cfg.KeyID}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", idp.handleHealth)
	mux.HandleFunc("GET /.well-known/jwks.json", idp.handleJWKS)
	mux.HandleFunc("POST /token", idp.handleToken)
	idp.handler = mux
	return idp, nil
}

// Handler returns the HTTP handler.
func (i *IDP) Handler() http.Handler { return i.handler }

func (i *IDP) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "mock-idp"})
}

func (i *IDP) handleJWKS(w http.ResponseWriter, r *http.Request) {
	pub := i.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": i.keyID,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

type tokenRequest struct {
	Sub        string   `json:"sub"`
	Roles      []string `json:"roles"`
	TTLSeconds int      `json:"ttl_seconds"`
}

type tokenResponse struct {
	Token     string   `json:"token"`
	TokenType string   `json:"token_type"`
	ExpiresIn int      `json:"expires_in"`
	Subject   string   `json:"subject"`
	Roles     []string `json:"roles"`
}

func (i *IDP) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenRequestBytes)
	defer r.Body.Close()

	var req tokenRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request body must be a JSON object with optional sub, roles and ttl_seconds")
		return
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return
	}

	sub := req.Sub
	if sub == "" {
		sub = "demo-user"
	}
	if !subjectPattern.MatchString(sub) {
		writeError(w, http.StatusBadRequest, "sub must match "+subjectPattern.String())
		return
	}

	roles := req.Roles
	if len(roles) == 0 {
		roles = []string{"user"}
	}
	if len(roles) > maxRoles {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("roles must contain at most %d entries", maxRoles))
		return
	}
	for _, role := range roles {
		if !rolePattern.MatchString(role) {
			writeError(w, http.StatusBadRequest, "each role must match "+rolePattern.String())
			return
		}
	}

	ttl := i.cfg.TokenTTL
	if req.TTLSeconds != 0 {
		if req.TTLSeconds < 1 || time.Duration(req.TTLSeconds)*time.Second > MaxTokenTTL {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("ttl_seconds must be between 1 and %d", int(MaxTokenTTL/time.Second)))
			return
		}
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}

	now := i.cfg.Now()
	claims := jwt.MapClaims{
		"iss":   i.cfg.Issuer,
		"aud":   i.cfg.Audience,
		"sub":   sub,
		"roles": roles,
		"iat":   now.Unix(),
		"exp":   now.Add(ttl).Unix(),
		"jti":   uuid.NewString(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = i.keyID
	signed, err := token.SignedString(i.key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not sign token")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		Token:     signed,
		TokenType: "Bearer",
		ExpiresIn: int(ttl / time.Second),
		Subject:   sub,
		Roles:     roles,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": "bad_request", "message": message}})
}
