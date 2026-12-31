// Package routing defines the declarative gateway route configuration: it
// parses the YAML file, validates it strictly at startup and matches requests
// by path prefix and HTTP method.
package routing

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	yaml "go.yaml.in/yaml/v3"
)

// Limits and defaults for route configuration.
const (
	DefaultTimeout              = 10 * time.Second
	DefaultMaxRequestBodyBytes  = 1 << 20 // 1 MiB
	DefaultMaxResponseBodyBytes = 4 << 20 // 4 MiB
	DefaultRetryMaxAttempts     = 1
	DefaultRetryBaseBackoff     = 50 * time.Millisecond
	DefaultRetryMaxBackoff      = 500 * time.Millisecond
	DefaultBreakerThreshold     = 5
	DefaultBreakerOpenTimeout   = 10 * time.Second
	DefaultBreakerHalfOpenMax   = 1

	MaxRetryMaxAttempts = 5
	MaxBodyBytesLimit   = 64 << 20 // 64 MiB
	MaxConfigTimeout    = 10 * time.Minute
)

// Auth modes.
const (
	AuthModeNone = "none"
	AuthModeJWT  = "jwt"
)

// MatchStatus is the outcome of routing a request.
type MatchStatus int

const (
	MatchOK MatchStatus = iota
	MatchNoRoute
	MatchMethodNotAllowed
)

// Config is the validated, resolved route table.
type Config struct {
	Version int
	Routes  []Route
}

// Route is a single validated route with defaults resolved.
type Route struct {
	ID          string
	Description string
	PathPrefix  string
	Methods     []string
	Upstream    Upstream
	Auth        Auth
	RateLimit   RateLimit
	Timeout     time.Duration

	MaxRequestBodyBytes  int64
	MaxResponseBodyBytes int64

	Retry   Retry
	Breaker BreakerConfig
	Headers Headers
}

// Upstream is the validated target of a route.
type Upstream struct {
	RawURL        string
	URL           *url.URL
	BasePath      string
	RewritePrefix bool
}

// Auth controls the authentication boundary for a route.
type Auth struct {
	Mode            string
	RequiredRoles   []string
	ForwardToken    bool
	ForwardIdentity bool
}

// RateLimit holds the optional per-client and per-route limits.
type RateLimit struct {
	PerClient *Limit
	PerRoute  *Limit
}

// Limit is a fixed-window rate limit.
type Limit struct {
	Requests int64
	Window   time.Duration
}

// Retry bounds automatic retries for safe, idempotent requests.
type Retry struct {
	MaxAttempts int
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
}

// BreakerConfig configures the per-route circuit breaker.
type BreakerConfig struct {
	Enabled             bool
	FailureThreshold    int
	OpenTimeout         time.Duration
	HalfOpenMaxRequests int
}

// Headers lists extra header names to strip in each direction.
type Headers struct {
	RemoveRequest  []string
	RemoveResponse []string
}

// MatchResult is the outcome of Config.Match.
type MatchResult struct {
	Status         MatchStatus
	Route          *Route
	AllowedMethods []string
}

var (
	idPattern       = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")
	rolePattern     = regexp.MustCompile("^[A-Za-z0-9_-]{1,32}$")
	methodPattern   = regexp.MustCompile("^[A-Z]+$")
	headerNameRegex = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	validMethods    = map[string]bool{
		"GET": true, "POST": true, "PUT": true, "PATCH": true,
		"DELETE": true, "HEAD": true, "OPTIONS": true,
	}
)

// Duration is a time.Duration that unmarshals from Go duration strings such as
// "5s" or "1m30s" in YAML.
type Duration time.Duration

// UnmarshalYAML parses a duration string.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return fmt.Errorf("duration must be a string such as \"5s\": %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// raw types mirror the YAML document. Pointer fields distinguish "not set"
// (inherit the default) from an explicit zero value, which validation rejects.
type rawConfig struct {
	Version  int          `yaml:"version"`
	Defaults *rawDefaults `yaml:"defaults"`
	Routes   []rawRoute   `yaml:"routes"`
}

type rawDefaults struct {
	Timeout              *Duration   `yaml:"timeout"`
	MaxRequestBodyBytes  *int64      `yaml:"max_request_body_bytes"`
	MaxResponseBodyBytes *int64      `yaml:"max_response_body_bytes"`
	Retry                *rawRetry   `yaml:"retry"`
	CircuitBreaker       *rawBreaker `yaml:"circuit_breaker"`
}

type rawRetry struct {
	MaxAttempts *int      `yaml:"max_attempts"`
	BaseBackoff *Duration `yaml:"base_backoff"`
	MaxBackoff  *Duration `yaml:"max_backoff"`
}

type rawBreaker struct {
	Enabled             *bool     `yaml:"enabled"`
	FailureThreshold    *int      `yaml:"failure_threshold"`
	OpenTimeout         *Duration `yaml:"open_timeout"`
	HalfOpenMaxRequests *int      `yaml:"half_open_max_requests"`
}

type rawLimit struct {
	Requests *int64    `yaml:"requests"`
	Window   *Duration `yaml:"window"`
}

type rawRoute struct {
	ID          string `yaml:"id"`
	Description string `yaml:"description"`
	Match       struct {
		PathPrefix string   `yaml:"path_prefix"`
		Methods    []string `yaml:"methods"`
	} `yaml:"match"`
	Upstream struct {
		URL           string `yaml:"url"`
		RewritePrefix bool   `yaml:"rewrite_prefix"`
	} `yaml:"upstream"`
	Auth struct {
		Mode            string   `yaml:"mode"`
		RequiredRoles   []string `yaml:"required_roles"`
		ForwardToken    bool     `yaml:"forward_token"`
		ForwardIdentity bool     `yaml:"forward_identity"`
	} `yaml:"auth"`
	RateLimit struct {
		PerClient *rawLimit `yaml:"per_client"`
		PerRoute  *rawLimit `yaml:"per_route"`
	} `yaml:"rate_limit"`
	Timeout              *Duration   `yaml:"timeout"`
	MaxRequestBodyBytes  *int64      `yaml:"max_request_body_bytes"`
	MaxResponseBodyBytes *int64      `yaml:"max_response_body_bytes"`
	Retry                *rawRetry   `yaml:"retry"`
	CircuitBreaker       *rawBreaker `yaml:"circuit_breaker"`
	Headers              struct {
		RemoveRequest  []string `yaml:"remove_request"`
		RemoveResponse []string `yaml:"remove_response"`
	} `yaml:"headers"`
}

// Load reads and validates a route configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read route config %q: %w", path, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("route config %q: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a YAML route configuration. Unknown fields are
// rejected so typos fail at startup instead of being silently ignored.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw rawConfig
	// An empty document is treated as an empty configuration so the caller
	// gets the actionable "version must be 1" error instead of "EOF".
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse YAML: %w", err)
	}
	return resolve(raw)
}

func resolve(raw rawConfig) (*Config, error) {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	def := rawDefaults{}
	if raw.Defaults != nil {
		def = *raw.Defaults
	}
	// Defaults themselves are validated once; routes inherit the values.
	defaultTimeout := DefaultTimeout
	if def.Timeout != nil {
		defaultTimeout = time.Duration(*def.Timeout)
	}
	if defaultTimeout <= 0 || defaultTimeout > MaxConfigTimeout {
		add("defaults.timeout must be > 0 and <= %s", MaxConfigTimeout)
	}
	defaultReq := int64(DefaultMaxRequestBodyBytes)
	if def.MaxRequestBodyBytes != nil {
		defaultReq = *def.MaxRequestBodyBytes
	}
	if defaultReq < 1 || defaultReq > MaxBodyBytesLimit {
		add("defaults.max_request_body_bytes must be between 1 and %d", MaxBodyBytesLimit)
	}
	defaultResp := int64(DefaultMaxResponseBodyBytes)
	if def.MaxResponseBodyBytes != nil {
		defaultResp = *def.MaxResponseBodyBytes
	}
	if defaultResp < 1 || defaultResp > MaxBodyBytesLimit {
		add("defaults.max_response_body_bytes must be between 1 and %d", MaxBodyBytesLimit)
	}
	defaultRetry := Retry{MaxAttempts: DefaultRetryMaxAttempts, BaseBackoff: DefaultRetryBaseBackoff, MaxBackoff: DefaultRetryMaxBackoff}
	if def.Retry != nil {
		defaultRetry = mergeRetry(defaultRetry, def.Retry)
	}
	validateRetry("defaults.retry", defaultRetry, add)
	defaultBreaker := BreakerConfig{
		Enabled:             false,
		FailureThreshold:    DefaultBreakerThreshold,
		OpenTimeout:         DefaultBreakerOpenTimeout,
		HalfOpenMaxRequests: DefaultBreakerHalfOpenMax,
	}
	if def.CircuitBreaker != nil {
		if def.CircuitBreaker.Enabled != nil {
			defaultBreaker.Enabled = *def.CircuitBreaker.Enabled
		}
		if def.CircuitBreaker.FailureThreshold != nil {
			defaultBreaker.FailureThreshold = *def.CircuitBreaker.FailureThreshold
		}
		if def.CircuitBreaker.OpenTimeout != nil {
			defaultBreaker.OpenTimeout = time.Duration(*def.CircuitBreaker.OpenTimeout)
		}
		if def.CircuitBreaker.HalfOpenMaxRequests != nil {
			defaultBreaker.HalfOpenMaxRequests = *def.CircuitBreaker.HalfOpenMaxRequests
		}
	}
	validateBreaker("defaults.circuit_breaker", defaultBreaker, add)

	if raw.Version != 1 {
		add("version must be 1")
	}
	if len(raw.Routes) == 0 {
		add("routes must contain at least one route")
	}

	cfg := &Config{Version: raw.Version}
	seenIDs := map[string]bool{}
	type routeMethod struct{ prefix, method string }
	seenRouteMethods := map[routeMethod]string{}

	for i, rr := range raw.Routes {
		where := fmt.Sprintf("routes[%d]", i)
		id := strings.TrimSpace(rr.ID)
		if id == "" {
			add("%s: id is required", where)
		} else {
			where = fmt.Sprintf("routes[%d] (%s)", i, id)
			if !idPattern.MatchString(id) {
				add("%s: id must match %s", where, idPattern.String())
			}
			if seenIDs[id] {
				add("%s: duplicate route id", where)
			}
			seenIDs[id] = true
		}

		prefix, perr := validatePrefix(rr.Match.PathPrefix)
		if perr != "" {
			add("%s: match.path_prefix %s", where, perr)
		}

		methods, merr := normalizeMethods(rr.Match.Methods)
		if merr != "" {
			add("%s: match.methods %s", where, merr)
		}
		for _, m := range methods {
			key := routeMethod{prefix, m}
			if other, ok := seenRouteMethods[key]; ok {
				add("%s: %s %s is already handled by route %q", where, m, prefix, other)
			} else {
				seenRouteMethods[key] = id
			}
		}

		up, uerr := parseUpstream(rr.Upstream.URL, rr.Upstream.RewritePrefix)
		if uerr != "" {
			add("%s: upstream %s", where, uerr)
		}

		// auth.mode defaults to "none" when omitted; routes that need
		// authentication must opt in explicitly with "jwt".
		mode := strings.TrimSpace(rr.Auth.Mode)
		if mode == "" {
			mode = AuthModeNone
		}
		auth := Auth{
			Mode:            mode,
			RequiredRoles:   append([]string(nil), rr.Auth.RequiredRoles...),
			ForwardToken:    rr.Auth.ForwardToken,
			ForwardIdentity: rr.Auth.ForwardIdentity,
		}
		switch auth.Mode {
		case AuthModeNone:
			if len(auth.RequiredRoles) > 0 {
				add("%s: auth.required_roles requires auth.mode jwt", where)
			}
			if auth.ForwardToken || auth.ForwardIdentity {
				add("%s: auth.forward_token and auth.forward_identity require auth.mode jwt", where)
			}
		case AuthModeJWT:
			for _, role := range auth.RequiredRoles {
				if !rolePattern.MatchString(role) {
					add("%s: auth.required_roles entry %q must match %s", where, role, rolePattern.String())
				}
			}
		default:
			add("%s: auth.mode must be %q or %q (got %q)", where, AuthModeNone, AuthModeJWT, auth.Mode)
		}

		rate := RateLimit{}
		if rr.RateLimit.PerClient != nil {
			rate.PerClient = resolveLimit(rr.RateLimit.PerClient)
			validateLimit(where+".rate_limit.per_client", rate.PerClient, add)
		}
		if rr.RateLimit.PerRoute != nil {
			rate.PerRoute = resolveLimit(rr.RateLimit.PerRoute)
			validateLimit(where+".rate_limit.per_route", rate.PerRoute, add)
		}

		timeout := defaultTimeout
		if rr.Timeout != nil {
			timeout = time.Duration(*rr.Timeout)
		}
		if timeout <= 0 || timeout > MaxConfigTimeout {
			add("%s: timeout must be > 0 and <= %s", where, MaxConfigTimeout)
		}
		reqBytes := defaultReq
		if rr.MaxRequestBodyBytes != nil {
			reqBytes = *rr.MaxRequestBodyBytes
		}
		if reqBytes < 1 || reqBytes > MaxBodyBytesLimit {
			add("%s: max_request_body_bytes must be between 1 and %d", where, MaxBodyBytesLimit)
		}
		respBytes := defaultResp
		if rr.MaxResponseBodyBytes != nil {
			respBytes = *rr.MaxResponseBodyBytes
		}
		if respBytes < 1 || respBytes > MaxBodyBytesLimit {
			add("%s: max_response_body_bytes must be between 1 and %d", where, MaxBodyBytesLimit)
		}

		retry := defaultRetry
		if rr.Retry != nil {
			retry = mergeRetry(defaultRetry, rr.Retry)
		}
		validateRetry(where+".retry", retry, add)

		breaker := defaultBreaker
		if rr.CircuitBreaker != nil {
			if rr.CircuitBreaker.Enabled != nil {
				breaker.Enabled = *rr.CircuitBreaker.Enabled
			}
			if rr.CircuitBreaker.FailureThreshold != nil {
				breaker.FailureThreshold = *rr.CircuitBreaker.FailureThreshold
			}
			if rr.CircuitBreaker.OpenTimeout != nil {
				breaker.OpenTimeout = time.Duration(*rr.CircuitBreaker.OpenTimeout)
			}
			if rr.CircuitBreaker.HalfOpenMaxRequests != nil {
				breaker.HalfOpenMaxRequests = *rr.CircuitBreaker.HalfOpenMaxRequests
			}
		}
		validateBreaker(where+".circuit_breaker", breaker, add)

		headers := Headers{}
		for _, h := range rr.Headers.RemoveRequest {
			if !headerNameRegex.MatchString(h) {
				add("%s: headers.remove_request entry %q is not a valid header name", where, h)
			}
		}
		for _, h := range rr.Headers.RemoveResponse {
			if !headerNameRegex.MatchString(h) {
				add("%s: headers.remove_response entry %q is not a valid header name", where, h)
			}
		}
		headers.RemoveRequest = append([]string(nil), rr.Headers.RemoveRequest...)
		headers.RemoveResponse = append([]string(nil), rr.Headers.RemoveResponse...)

		cfg.Routes = append(cfg.Routes, Route{
			ID:                   id,
			Description:          strings.TrimSpace(rr.Description),
			PathPrefix:           prefix,
			Methods:              methods,
			Upstream:             up,
			Auth:                 auth,
			RateLimit:            rate,
			Timeout:              timeout,
			MaxRequestBodyBytes:  reqBytes,
			MaxResponseBodyBytes: respBytes,
			Retry:                retry,
			Breaker:              breaker,
			Headers:              headers,
		})
	}

	if len(problems) > 0 {
		return nil, fmt.Errorf("invalid route configuration: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

func mergeRetry(base Retry, raw *rawRetry) Retry {
	out := base
	if raw.MaxAttempts != nil {
		out.MaxAttempts = *raw.MaxAttempts
	}
	if raw.BaseBackoff != nil {
		out.BaseBackoff = time.Duration(*raw.BaseBackoff)
	}
	if raw.MaxBackoff != nil {
		out.MaxBackoff = time.Duration(*raw.MaxBackoff)
	}
	return out
}

func resolveLimit(raw *rawLimit) *Limit {
	l := &Limit{}
	if raw.Requests != nil {
		l.Requests = *raw.Requests
	}
	if raw.Window != nil {
		l.Window = time.Duration(*raw.Window)
	}
	return l
}

func validateLimit(where string, l *Limit, add func(string, ...any)) {
	if l.Requests < 1 || l.Requests > 1_000_000 {
		add("%s.requests must be between 1 and 1000000", where)
	}
	if l.Window < time.Second || l.Window > 24*time.Hour {
		add("%s.window must be between 1s and 24h", where)
	}
}

func validateRetry(where string, r Retry, add func(string, ...any)) {
	if r.MaxAttempts < 1 || r.MaxAttempts > MaxRetryMaxAttempts {
		add("%s.max_attempts must be between 1 and %d", where, MaxRetryMaxAttempts)
	}
	if r.BaseBackoff < 0 || r.BaseBackoff > 10*time.Second {
		add("%s.base_backoff must be between 0 and 10s", where)
	}
	if r.MaxBackoff < r.BaseBackoff || r.MaxBackoff > 30*time.Second {
		add("%s.max_backoff must be >= base_backoff and <= 30s", where)
	}
}

func validateBreaker(where string, b BreakerConfig, add func(string, ...any)) {
	if b.FailureThreshold < 1 || b.FailureThreshold > 1000 {
		add("%s.failure_threshold must be between 1 and 1000", where)
	}
	if b.OpenTimeout < time.Millisecond || b.OpenTimeout > MaxConfigTimeout {
		add("%s.open_timeout must be between 1ms and %s", where, MaxConfigTimeout)
	}
	if b.HalfOpenMaxRequests < 1 || b.HalfOpenMaxRequests > 100 {
		add("%s.half_open_max_requests must be between 1 and 100", where)
	}
}

func validatePrefix(prefix string) (string, string) {
	if prefix == "" {
		return "", "is required"
	}
	if !strings.HasPrefix(prefix, "/") {
		return "", "must start with /"
	}
	if prefix != "/" && strings.HasSuffix(prefix, "/") {
		return "", "must not end with / (except the root prefix /)"
	}
	if strings.Contains(prefix, "//") {
		return "", "must not contain empty segments"
	}
	if strings.ContainsAny(prefix, "?# \t\r\n") {
		return "", "must be a plain path without whitespace, query or fragment"
	}
	for _, seg := range strings.Split(prefix, "/") {
		if seg == "." || seg == ".." {
			return "", "must not contain . or .. segments"
		}
	}
	return prefix, ""
}

func normalizeMethods(in []string) ([]string, string) {
	if len(in) == 0 {
		return nil, "must contain at least one HTTP method"
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, m := range in {
		u := strings.ToUpper(strings.TrimSpace(m))
		if !methodPattern.MatchString(u) || !validMethods[u] {
			return nil, fmt.Sprintf("contains unsupported method %q (allowed: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)", m)
		}
		if seen[u] {
			return nil, fmt.Sprintf("contains duplicate method %q", u)
		}
		seen[u] = true
		out = append(out, u)
	}
	return out, ""
}

func parseUpstream(rawURL string, rewrite bool) (Upstream, string) {
	if strings.TrimSpace(rawURL) == "" {
		return Upstream{}, "url is required"
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return Upstream{}, fmt.Sprintf("url %q is invalid: %v", rawURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return Upstream{}, fmt.Sprintf("url %q must use http or https", rawURL)
	}
	if u.Host == "" {
		return Upstream{}, fmt.Sprintf("url %q must include a host", rawURL)
	}
	if u.User != nil {
		return Upstream{}, "url must not contain credentials (user:password@host)"
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return Upstream{}, "url must not contain a query string or fragment"
	}
	if strings.HasSuffix(u.Path, "/") && u.Path != "/" {
		return Upstream{}, "url path must not end with /"
	}
	basePath := u.Path
	if basePath == "/" {
		basePath = ""
		u.Path = ""
	}
	if strings.Contains(basePath, "//") || strings.Contains(basePath, "..") {
		return Upstream{}, "url path must not contain empty or .. segments"
	}
	return Upstream{RawURL: rawURL, URL: u, BasePath: basePath, RewritePrefix: rewrite}, ""
}

// Match finds the route for a method and path. The longest matching
// path_prefix owns the path; methods are then checked among routes that share
// that longest prefix.
func (c *Config) Match(method, path string) MatchResult {
	bestLen := -1
	var best []*Route
	for i := range c.Routes {
		r := &c.Routes[i]
		if !prefixMatches(r.PathPrefix, path) {
			continue
		}
		switch {
		case len(r.PathPrefix) > bestLen:
			bestLen = len(r.PathPrefix)
			best = append(best[:0], r)
		case len(r.PathPrefix) == bestLen:
			best = append(best, r)
		}
	}
	if len(best) == 0 {
		return MatchResult{Status: MatchNoRoute}
	}
	var allowed []string
	var matched *Route
	for _, r := range best {
		for _, m := range r.Methods {
			if m == method {
				matched = r
			}
			if !containsString(allowed, m) {
				allowed = append(allowed, m)
			}
		}
	}
	if matched == nil {
		sort.Strings(allowed)
		return MatchResult{Status: MatchMethodNotAllowed, AllowedMethods: allowed}
	}
	return MatchResult{Status: MatchOK, Route: matched}
}

func prefixMatches(prefix, path string) bool {
	if prefix == "/" {
		return true
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// NeedsRateLimiter reports whether any route declares a rate limit.
func (c *Config) NeedsRateLimiter() bool {
	for i := range c.Routes {
		if c.Routes[i].RateLimit.PerClient != nil || c.Routes[i].RateLimit.PerRoute != nil {
			return true
		}
	}
	return false
}

// UsesJWT reports whether any route requires JWT authentication.
func (c *Config) UsesJWT() bool {
	for i := range c.Routes {
		if c.Routes[i].Auth.Mode == AuthModeJWT {
			return true
		}
	}
	return false
}
