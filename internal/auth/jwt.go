// Package auth verifies bearer JWTs against a remote JWKS endpoint using
// golang-jwt/jwt and MicahParks/keyfunc. Only RS256-signed tokens with a valid
// signature, issuer, audience and expiration are accepted.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

// DefaultRolesClaim is the claim read for role membership unless configured
// otherwise.
const DefaultRolesClaim = "roles"

const (
	maxSubjectLen = 128
	maxRoles      = 64
	maxRoleLen    = 64
)

var (
	// ErrMissingToken means no bearer token was supplied.
	ErrMissingToken = errors.New("missing bearer token")
	// ErrInvalidToken means a token was supplied but failed verification.
	ErrInvalidToken = errors.New("invalid bearer token")

	roleRegex = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,64}$`)
)

// Config configures a Verifier.
type Config struct {
	Issuer     string
	Audience   string
	JWKSURL    string
	RolesClaim string
	// Leeway is the clock skew tolerated when checking time-based claims.
	Leeway time.Duration
	Logger *slog.Logger
}

// Principal is the authenticated caller extracted from a verified token.
type Principal struct {
	Subject string
	Roles   []string
}

// HasRole reports whether the principal holds the role.
func (p Principal) HasRole(role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// HasAnyRole reports whether the principal holds at least one required role.
// An empty requirement list is satisfied by any authenticated principal.
func (p Principal) HasAnyRole(required []string) bool {
	if len(required) == 0 {
		return true
	}
	for _, want := range required {
		if p.HasRole(want) {
			return true
		}
	}
	return false
}

// Verifier checks JWTs. It is safe for concurrent use.
type Verifier struct {
	issuer     string
	audience   string
	rolesClaim string
	leeway     time.Duration
	kf         keyfunc.Keyfunc
}

// New creates a Verifier backed by the JWKS at cfg.JWKSURL. The initial JWKS
// fetch does not fail startup: keys are refreshed in the background and again
// when a token carries an unknown key ID, while /readyz reports whether the
// JWKS endpoint is currently reachable.
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, errors.New("JWT_ISSUER is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("JWT_AUDIENCE is required")
	}
	if strings.TrimSpace(cfg.JWKSURL) == "" {
		return nil, errors.New("JWT_JWKS_URL is required")
	}
	u, err := url.Parse(cfg.JWKSURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("JWT_JWKS_URL must be an absolute http or https URL")
	}
	if cfg.Leeway < 0 || cfg.Leeway > 5*time.Minute {
		return nil, errors.New("JWT_CLOCK_SKEW must be between 0 and 5m")
	}
	rolesClaim := strings.TrimSpace(cfg.RolesClaim)
	if rolesClaim == "" {
		rolesClaim = DefaultRolesClaim
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	firstRequestMayFail := true
	kf, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{cfg.JWKSURL}, keyfunc.Override{
		HTTPTimeout:               5 * time.Second,
		NoErrorReturnFirstHTTPReq: &firstRequestMayFail,
		RefreshInterval:           5 * time.Minute,
		RefreshErrorHandlerFunc: func(string) func(context.Context, error) {
			return func(ctx context.Context, err error) {
				logger.WarnContext(ctx, "jwks refresh failed", "error", err)
			}
		},
	})
	if err != nil {
		return nil, fmt.Errorf("init JWKS verifier: %w", err)
	}

	return &Verifier{
		issuer:     cfg.Issuer,
		audience:   cfg.Audience,
		rolesClaim: rolesClaim,
		leeway:     cfg.Leeway,
		kf:         kf,
	}, nil
}

// BearerToken extracts the token from an Authorization header value. The
// scheme is matched case-insensitively.
func BearerToken(header string) (string, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", ErrMissingToken
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("%w: authorization header must use the bearer scheme", ErrInvalidToken)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("%w: empty bearer token", ErrInvalidToken)
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("%w: bearer token contains whitespace", ErrInvalidToken)
	}
	return token, nil
}

// Verify validates a compact JWT and returns the caller principal. Errors wrap
// ErrMissingToken or ErrInvalidToken and carry a short reason for logs that is
// safe to surface as a generic client message.
func (v *Verifier) Verify(ctx context.Context, raw string) (Principal, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Principal{}, ErrMissingToken
	}

	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithLeeway(v.leeway),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	token, err := parser.ParseWithClaims(raw, claims, v.kf.KeyfuncCtx(ctx))
	if err != nil || token == nil || !token.Valid {
		return Principal{}, fmt.Errorf("%w: %s", ErrInvalidToken, describeJWTError(err))
	}

	subject, err := claims.GetSubject()
	// A subject must be present, non-blank, free of control characters and
	// without surrounding whitespace so forwarded identity headers stay clean.
	if err != nil || subject == "" || subject != strings.TrimSpace(subject) || len(subject) > maxSubjectLen || strings.ContainsAny(subject, "\r\n\t") {
		return Principal{}, fmt.Errorf("%w: missing or malformed subject", ErrInvalidToken)
	}
	roles, err := extractRoles(claims[v.rolesClaim])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %s", ErrInvalidToken, err.Error())
	}
	return Principal{Subject: subject, Roles: roles}, nil
}

func extractRoles(raw any) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var list []string
	switch typed := raw.(type) {
	case string:
		list = []string{typed}
	case []any:
		list = make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("roles claim must contain only strings")
			}
			list = append(list, s)
		}
	case []string:
		list = typed
	default:
		return nil, errors.New("roles claim must be a string or an array of strings")
	}
	if len(list) > maxRoles {
		return nil, errors.New("roles claim has too many entries")
	}
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, role := range list {
		if len(role) > maxRoleLen || !roleRegex.MatchString(role) {
			return nil, errors.New("roles claim contains an invalid role name")
		}
		if !seen[role] {
			seen[role] = true
			out = append(out, role)
		}
	}
	return out, nil
}

func describeJWTError(err error) string {
	switch {
	case err == nil:
		return "token is not valid"
	case errors.Is(err, jwt.ErrTokenExpired):
		return "token expired"
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return "token not valid yet"
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return "invalid signature"
	case errors.Is(err, jwt.ErrTokenMalformed):
		return "malformed token"
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return "unverifiable token (unknown key or algorithm)"
	default:
		return "token validation failed"
	}
}

type principalKey struct{}

// WithPrincipal attaches an authenticated principal to the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFromContext returns the principal stored by the proxy after
// authentication.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
