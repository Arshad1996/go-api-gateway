package routing

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const validYAML = `version: 1
defaults:
  timeout: 5s
routes:
  - id: echo
    description: Echo service
    match:
      path_prefix: /api/echo
      methods: [GET, POST]
    upstream:
      url: http://localhost:9001
  - id: orders
    match:
      path_prefix: /api/orders
      methods: [GET]
    upstream:
      url: http://localhost:9001/orders
      rewrite_prefix: true
    auth:
      mode: jwt
      required_roles: [user, admin]
      forward_identity: true
    rate_limit:
      per_client: {requests: 5, window: 1m}
      per_route: {requests: 100, window: 1m}
    timeout: 2s
    max_request_body_bytes: 1024
    max_response_body_bytes: 2048
    retry: {max_attempts: 3, base_backoff: 20ms, max_backoff: 200ms}
    circuit_breaker: {enabled: true, failure_threshold: 4, open_timeout: 3s, half_open_max_requests: 2}
    headers:
      remove_request: [X-Internal]
      remove_response: [X-Debug]
  - id: limited
    match:
      path_prefix: /api/limited
      methods: [GET]
    upstream:
      url: http://localhost:9001/echo
    rate_limit:
      per_client: {requests: 3, window: 1m}
`

func TestParseValidConfigAndDefaults(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.Version != 1 || len(cfg.Routes) != 3 {
		t.Fatalf("version=%d routes=%d, want 1 and 3", cfg.Version, len(cfg.Routes))
	}

	echo := cfg.Routes[0]
	if echo.ID != "echo" || echo.PathPrefix != "/api/echo" || echo.Description != "Echo service" {
		t.Errorf("unexpected echo route: %+v", echo)
	}
	if !reflect.DeepEqual(echo.Methods, []string{"GET", "POST"}) {
		t.Errorf("methods = %v", echo.Methods)
	}
	if echo.Upstream.URL.String() != "http://localhost:9001" || echo.Upstream.BasePath != "" {
		t.Errorf("upstream = %+v", echo.Upstream)
	}
	if echo.Auth.Mode != AuthModeNone {
		t.Errorf("auth mode = %q, want none", echo.Auth.Mode)
	}
	if echo.Timeout != 5*time.Second {
		t.Errorf("timeout = %s, want 5s (default)", echo.Timeout)
	}
	if echo.MaxRequestBodyBytes != DefaultMaxRequestBodyBytes || echo.MaxResponseBodyBytes != DefaultMaxResponseBodyBytes {
		t.Errorf("body limits = %d/%d, want defaults", echo.MaxRequestBodyBytes, echo.MaxResponseBodyBytes)
	}
	if echo.Retry.MaxAttempts != 1 || echo.Retry.BaseBackoff != DefaultRetryBaseBackoff || echo.Retry.MaxBackoff != DefaultRetryMaxBackoff {
		t.Errorf("retry = %+v, want defaults", echo.Retry)
	}
	if echo.Breaker.Enabled {
		t.Error("breaker must be disabled by default")
	}
	if echo.RateLimit.PerClient != nil || echo.RateLimit.PerRoute != nil {
		t.Error("echo route must not have rate limits")
	}

	orders := cfg.Routes[1]
	if !orders.Upstream.RewritePrefix || orders.Upstream.BasePath != "/orders" {
		t.Errorf("orders upstream = %+v", orders.Upstream)
	}
	if orders.Auth.Mode != AuthModeJWT || !reflect.DeepEqual(orders.Auth.RequiredRoles, []string{"user", "admin"}) || !orders.Auth.ForwardIdentity {
		t.Errorf("orders auth = %+v", orders.Auth)
	}
	if orders.RateLimit.PerClient == nil || orders.RateLimit.PerClient.Requests != 5 || orders.RateLimit.PerClient.Window != time.Minute {
		t.Errorf("per_client = %+v", orders.RateLimit.PerClient)
	}
	if orders.RateLimit.PerRoute == nil || orders.RateLimit.PerRoute.Requests != 100 {
		t.Errorf("per_route = %+v", orders.RateLimit.PerRoute)
	}
	if orders.Timeout != 2*time.Second || orders.MaxRequestBodyBytes != 1024 || orders.MaxResponseBodyBytes != 2048 {
		t.Errorf("overrides not applied: timeout=%s req=%d resp=%d", orders.Timeout, orders.MaxRequestBodyBytes, orders.MaxResponseBodyBytes)
	}
	if orders.Retry.MaxAttempts != 3 || orders.Retry.BaseBackoff != 20*time.Millisecond || orders.Retry.MaxBackoff != 200*time.Millisecond {
		t.Errorf("retry = %+v", orders.Retry)
	}
	if !orders.Breaker.Enabled || orders.Breaker.FailureThreshold != 4 || orders.Breaker.OpenTimeout != 3*time.Second || orders.Breaker.HalfOpenMaxRequests != 2 {
		t.Errorf("breaker = %+v", orders.Breaker)
	}
	if !reflect.DeepEqual(orders.Headers.RemoveRequest, []string{"X-Internal"}) || !reflect.DeepEqual(orders.Headers.RemoveResponse, []string{"X-Debug"}) {
		t.Errorf("headers = %+v", orders.Headers)
	}
	if !cfg.NeedsRateLimiter() || !cfg.UsesJWT() {
		t.Error("config flags not detected")
	}
}

func TestParseDefaultsRoundTrip(t *testing.T) {
	cfg, err := Parse([]byte(`version: 1
routes:
  - id: a
    match: {path_prefix: /a, methods: [get]}
    upstream: {url: https://example.com/}
`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	r := cfg.Routes[0]
	if !reflect.DeepEqual(r.Methods, []string{"GET"}) {
		t.Errorf("methods = %v, want [GET]", r.Methods)
	}
	if r.Upstream.BasePath != "" || r.Upstream.URL.String() != "https://example.com" {
		t.Errorf("upstream = %+v url=%s", r.Upstream, r.Upstream.URL.String())
	}
	if r.Timeout != DefaultTimeout {
		t.Errorf("timeout = %s, want %s", r.Timeout, DefaultTimeout)
	}
	if r.Auth.Mode != AuthModeNone || r.Retry.MaxAttempts != 1 || r.Breaker.Enabled {
		t.Errorf("defaults not applied: %+v", r)
	}
	if cfg.NeedsRateLimiter() || cfg.UsesJWT() {
		t.Error("flags should be false")
	}
}

// oneRoute builds a single-route document from the parts under test.
func oneRoute(prefix, methods, upstreamURL string, extra string) string {
	return fmt.Sprintf(`version: 1
routes:
  - id: r1
    match: {path_prefix: %q, methods: %s}
    upstream: {url: %q}
%s`, prefix, methods, upstreamURL, extra)
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"empty document", "", "version must be 1"},
		{"bad version", "version: 2\nroutes: []\n", "version must be 1"},
		{"no routes", "version: 1\nroutes: []\n", "routes must contain at least one route"},
		{"unknown top-level field", "version: 1\nroutess: []\n", "parse YAML"},
		{"unknown route field", oneRoute("/a", "[GET]", "http://localhost:9001", "    timout: 1s\n"), "parse YAML"},
		{"missing id", "version: 1\nroutes:\n  - match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://localhost:9001}\n", "id is required"},
		{"bad id", "version: 1\nroutes:\n  - id: Bad_ID\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://localhost:9001}\n", "id must match"},
		{"duplicate id", "version: 1\nroutes:\n  - id: r1\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://localhost:9001}\n  - id: r1\n    match: {path_prefix: /b, methods: [GET]}\n    upstream: {url: http://localhost:9001}\n", "duplicate route id"},
		{"prefix without slash", oneRoute("api", "[GET]", "http://localhost:9001", ""), "must start with /"},
		{"prefix trailing slash", oneRoute("/api/", "[GET]", "http://localhost:9001", ""), "must not end with /"},
		{"prefix dot segment", oneRoute("/api/../x", "[GET]", "http://localhost:9001", ""), "must not contain . or .. segments"},
		{"prefix with query", oneRoute("/api?x=1", "[GET]", "http://localhost:9001", ""), "plain path"},
		{"no methods", oneRoute("/a", "[]", "http://localhost:9001", ""), "at least one HTTP method"},
		{"bad method", oneRoute("/a", "[FETCH]", "http://localhost:9001", ""), "unsupported method"},
		{"duplicate method", oneRoute("/a", "[GET, get]", "http://localhost:9001", ""), "duplicate method"},
		{"missing upstream", oneRoute("/a", "[GET]", "", ""), "url is required"},
		{"ftp upstream", oneRoute("/a", "[GET]", "ftp://example.com", ""), "must use http or https"},
		{"upstream credentials", oneRoute("/a", "[GET]", "http://user:pass@example.com", ""), "must not contain credentials"},
		{"upstream query", oneRoute("/a", "[GET]", "http://example.com/a?b=c", ""), "query string or fragment"},
		{"upstream trailing slash path", oneRoute("/a", "[GET]", "http://example.com/base/", ""), "must not end with /"},
		{"same prefix duplicate method", "version: 1\nroutes:\n  - id: r1\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://example.com}\n  - id: r2\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://example.com}\n", "already handled by route"},
		{"auth mode invalid", oneRoute("/a", "[GET]", "http://localhost:9001", "    auth: {mode: oauth}\n"), "auth.mode must be"},
		{"roles without auth mode", oneRoute("/a", "[GET]", "http://localhost:9001", "    auth: {required_roles: [admin]}\n"), "requires auth.mode jwt"},
		{"roles without jwt", oneRoute("/a", "[GET]", "http://localhost:9001", "    auth: {mode: none, required_roles: [admin]}\n"), "requires auth.mode jwt"},
		{"forward token without jwt", oneRoute("/a", "[GET]", "http://localhost:9001", "    auth: {mode: none, forward_token: true}\n"), "require auth.mode jwt"},
		{"bad role", oneRoute("/a", "[GET]", "http://localhost:9001", "    auth: {mode: jwt, required_roles: [\"bad role\"]}\n"), "required_roles entry"},
		{"relative timeout", oneRoute("/a", "[GET]", "http://localhost:9001", "    timeout: 0s\n"), "timeout must be > 0"},
		{"timeout too large", oneRoute("/a", "[GET]", "http://localhost:9001", "    timeout: 11m\n"), "timeout must be > 0 and <="},
		{"request body zero", oneRoute("/a", "[GET]", "http://localhost:9001", "    max_request_body_bytes: 0\n"), "max_request_body_bytes must be"},
		{"response body too large", oneRoute("/a", "[GET]", "http://localhost:9001", "    max_response_body_bytes: 100000000\n"), "max_response_body_bytes must be"},
		{"retry attempts zero", oneRoute("/a", "[GET]", "http://localhost:9001", "    retry: {max_attempts: 0}\n"), "max_attempts must be between 1 and 5"},
		{"retry attempts too high", oneRoute("/a", "[GET]", "http://localhost:9001", "    retry: {max_attempts: 6}\n"), "max_attempts must be between 1 and 5"},
		{"retry backoff inverted", oneRoute("/a", "[GET]", "http://localhost:9001", "    retry: {base_backoff: 500ms, max_backoff: 100ms}\n"), "max_backoff must be >= base_backoff"},
		{"per client zero requests", oneRoute("/a", "[GET]", "http://localhost:9001", "    rate_limit: {per_client: {requests: 0, window: 1m}}\n"), "per_client.requests must be"},
		{"per route short window", oneRoute("/a", "[GET]", "http://localhost:9001", "    rate_limit: {per_route: {requests: 5, window: 100ms}}\n"), "per_route.window must be"},
		{"per client missing window", oneRoute("/a", "[GET]", "http://localhost:9001", "    rate_limit: {per_client: {requests: 5}}\n"), "per_client.window must be"},
		{"breaker threshold zero", oneRoute("/a", "[GET]", "http://localhost:9001", "    circuit_breaker: {enabled: true, failure_threshold: 0}\n"), "failure_threshold must be"},
		{"breaker open timeout zero", oneRoute("/a", "[GET]", "http://localhost:9001", "    circuit_breaker: {enabled: true, open_timeout: 0s}\n"), "open_timeout must be"},
		{"breaker half open zero", oneRoute("/a", "[GET]", "http://localhost:9001", "    circuit_breaker: {enabled: true, half_open_max_requests: 0}\n"), "half_open_max_requests must be"},
		{"bad request header name", oneRoute("/a", "[GET]", "http://localhost:9001", "    headers: {remove_request: [\"Bad Header\"]}\n"), "not a valid header name"},
		{"bad response header name", oneRoute("/a", "[GET]", "http://localhost:9001", "    headers: {remove_response: [\"X-Bad\\r\\nInjected\"]}\n"), "not a valid header name"},
		{"bad duration", oneRoute("/a", "[GET]", "http://localhost:9001", "    timeout: soon\n"), "parse YAML"},
		{"multiple problems all reported", "version: 2\nroutes:\n  - id: r1\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: ftp://x}\n", "version must be 1"},
	}
	for _, tc := range tests {
		_, err := Parse([]byte(tc.yaml))
		if err == nil {
			t.Errorf("%s: Parse() succeeded, want error containing %q", tc.name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want substring %q", tc.name, err.Error(), tc.want)
		}
	}
}

func TestParseReportsAllProblems(t *testing.T) {
	_, err := Parse([]byte("version: 2\nroutes:\n  - id: r1\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: ftp://x}\n  - id: r2\n    match: {path_prefix: /a, methods: [GET]}\n    upstream: {url: http://ok}\n"))
	if err == nil {
		t.Fatal("Parse() succeeded, want error")
	}
	for _, want := range []string{"version must be 1", "must use http or https"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "routes.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cfg.Routes) != 3 {
		t.Fatalf("routes = %d, want 3", len(cfg.Routes))
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("Load() of missing file succeeded, want error")
	}
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "invalid route configuration") {
		t.Fatalf("Load(bad) error = %v, want invalid route configuration", err)
	}
}

func TestMatch(t *testing.T) {
	cfg, err := Parse([]byte(`version: 1
routes:
  - id: echo
    match: {path_prefix: /api/echo, methods: [GET, POST]}
    upstream: {url: http://localhost:9001}
  - id: echo-admin
    match: {path_prefix: /api/echo/admin, methods: [GET]}
    upstream: {url: http://localhost:9001}
  - id: orders-get
    match: {path_prefix: /api/orders, methods: [GET]}
    upstream: {url: http://localhost:9001}
  - id: orders-post
    match: {path_prefix: /api/orders, methods: [POST]}
    upstream: {url: http://localhost:9001}
`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	tests := []struct {
		name        string
		method      string
		path        string
		wantStatus  MatchStatus
		wantRoute   string
		wantAllowed []string
	}{
		{"exact prefix", "GET", "/api/echo", MatchOK, "echo", nil},
		{"nested path", "POST", "/api/echo/deep/path", MatchOK, "echo", nil},
		{"longest prefix wins", "GET", "/api/echo/admin", MatchOK, "echo-admin", nil},
		{"longest prefix nested", "GET", "/api/echo/admin/users", MatchOK, "echo-admin", nil},
		{"longest prefix owns 405", "POST", "/api/echo/admin", MatchMethodNotAllowed, "", []string{"GET"}},
		{"method not allowed on shared prefix", "DELETE", "/api/orders", MatchMethodNotAllowed, "", []string{"GET", "POST"}},
		{"prefix boundary is respected", "GET", "/api/echoo", MatchNoRoute, "", nil},
		{"unknown path", "GET", "/nope", MatchNoRoute, "", nil},
		{"post orders", "POST", "/api/orders/1", MatchOK, "orders-post", nil},
	}
	for _, tc := range tests {
		res := cfg.Match(tc.method, tc.path)
		if res.Status != tc.wantStatus {
			t.Errorf("%s: status = %v, want %v", tc.name, res.Status, tc.wantStatus)
			continue
		}
		switch tc.wantStatus {
		case MatchOK:
			if res.Route == nil || res.Route.ID != tc.wantRoute {
				t.Errorf("%s: route = %+v, want %s", tc.name, res.Route, tc.wantRoute)
			}
		case MatchMethodNotAllowed:
			if !reflect.DeepEqual(res.AllowedMethods, tc.wantAllowed) {
				t.Errorf("%s: allowed = %v, want %v", tc.name, res.AllowedMethods, tc.wantAllowed)
			}
		}
	}
}

func TestRootPrefixFallback(t *testing.T) {
	cfg, err := Parse([]byte(`version: 1
routes:
  - id: root
    match: {path_prefix: /, methods: [GET]}
    upstream: {url: http://localhost:9001}
  - id: echo
    match: {path_prefix: /api/echo, methods: [POST]}
    upstream: {url: http://localhost:9001}
`))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if res := cfg.Match("GET", "/anything/here"); res.Status != MatchOK || res.Route.ID != "root" {
		t.Errorf("GET /anything/here = %+v, want root route", res)
	}
	if res := cfg.Match("POST", "/api/echo/x"); res.Status != MatchOK || res.Route.ID != "echo" {
		t.Errorf("POST /api/echo/x = %+v, want echo route", res)
	}
	// The longest matching prefix owns the path even when it lacks the method:
	// the catch-all route does not mask a 405 on a more specific prefix.
	if res := cfg.Match("GET", "/api/echo/x"); res.Status != MatchMethodNotAllowed || !reflect.DeepEqual(res.AllowedMethods, []string{"POST"}) {
		t.Errorf("GET /api/echo/x = %+v, want 405 with allowed [POST]", res)
	}
}
