package server_test

import (
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"github.com/Arshad1996/go-api-gateway/internal/server"
)

func allowedMethods(t *testing.T, details map[string]any) []string {
	t.Helper()
	raw, ok := details["allowed_methods"].([]any)
	if !ok {
		t.Fatalf("details.allowed_methods = %#v, want an array", details["allowed_methods"])
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("allowed_methods entry is not a string: %#v", v)
		}
		out = append(out, s)
	}
	return out
}

func TestHealthz(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	r := h.do(http.MethodGet, "/healthz", "", nil)
	if r.Status != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200; body=%s", r.Status, r.Body)
	}
	var body map[string]string
	r.decode(t, &body)
	if body["status"] != "ok" {
		t.Errorf("body = %v, want status ok", body)
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", r.Header.Get("Cache-Control"))
	}
	if r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("security headers missing: %v", r.Header)
	}
	if !httpx.ValidRequestID(r.Header.Get("X-Request-Id")) {
		t.Errorf("X-Request-Id = %q, want a generated correlation ID", r.Header.Get("X-Request-Id"))
	}
	if n := h.upstream.requestCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}

	// A well-formed inbound correlation ID is echoed on operational endpoints.
	r = h.do(http.MethodGet, "/healthz", "", map[string]string{"X-Request-ID": "ops-check-0001"})
	if got := r.Header.Get("X-Request-Id"); got != "ops-check-0001" {
		t.Errorf("X-Request-Id = %q, want ops-check-0001", got)
	}

	// Operational endpoints never accept other methods.
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		r := h.do(http.MethodPost, path, "", nil)
		errBody := r.expectError(t, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed)
		if got := r.Header.Get("Allow"); got != http.MethodGet {
			t.Errorf("POST %s: Allow = %q, want GET", path, got)
		}
		if got := allowedMethods(t, errBody.Details); !reflect.DeepEqual(got, []string{http.MethodGet}) {
			t.Errorf("POST %s: allowed_methods = %v, want [GET]", path, got)
		}
	}
}

func TestReadyz(t *testing.T) {
	t.Run("all dependencies healthy", func(t *testing.T) {
		h := newHarness(t, harnessOpts{})
		r := h.do(http.MethodGet, "/readyz", "", nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", r.Header.Get("Cache-Control"))
		}
		var body server.ReadyResponse
		r.decode(t, &body)
		if body.Status != "ready" {
			t.Errorf("status = %q, want ready", body.Status)
		}
		for _, name := range []string{"config", "jwks", "redis"} {
			c, ok := body.Checks[name]
			if !ok {
				t.Fatalf("checks missing %q: %+v", name, body.Checks)
			}
			if !c.OK {
				t.Errorf("checks[%q].OK = false (%s), want true", name, c.Detail)
			}
		}
		if !body.Checks["config"].Critical || !body.Checks["jwks"].Critical {
			t.Errorf("config and jwks must be critical checks: %+v", body.Checks)
		}
		if body.Checks["redis"].Critical {
			t.Errorf("redis must not be critical when the fallback policy is allow: %+v", body.Checks["redis"])
		}
	})

	t.Run("jwks outage is critical and recovers", func(t *testing.T) {
		h := newHarness(t, harnessOpts{})
		h.jwksDown.Store(true)
		r := h.do(http.MethodGet, "/readyz", "", nil)
		if r.Status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%s", r.Status, r.Body)
		}
		var body server.ReadyResponse
		r.decode(t, &body)
		if body.Status != "not_ready" {
			t.Errorf("status = %q, want not_ready", body.Status)
		}
		if j := body.Checks["jwks"]; j.OK || !j.Critical || j.Detail != "unexpected status" {
			t.Errorf("jwks check = %+v, want not ok, critical, unexpected status", j)
		}
		if !body.Checks["config"].OK || !body.Checks["redis"].OK {
			t.Errorf("other checks should stay healthy: %+v", body.Checks)
		}

		h.jwksDown.Store(false)
		r = h.do(http.MethodGet, "/readyz", "", nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status after recovery = %d, want 200; body=%s", r.Status, r.Body)
		}
	})

	t.Run("redis outage with allow fallback stays ready", func(t *testing.T) {
		h := newHarness(t, harnessOpts{})
		h.redis.SetError("ERR simulated outage")
		r := h.do(http.MethodGet, "/readyz", "", nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		var body server.ReadyResponse
		r.decode(t, &body)
		if body.Status != "ready" {
			t.Errorf("status = %q, want ready", body.Status)
		}
		if rc := body.Checks["redis"]; rc.OK || rc.Critical || rc.Detail != "unavailable" {
			t.Errorf("redis check = %+v, want not ok, non-critical, unavailable", rc)
		}
	})

	t.Run("redis outage with deny fallback is not ready", func(t *testing.T) {
		h := newHarness(t, harnessOpts{fallback: ratelimit.FallbackDeny})
		h.redis.SetError("ERR simulated outage")
		r := h.do(http.MethodGet, "/readyz", "", nil)
		if r.Status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%s", r.Status, r.Body)
		}
		var body server.ReadyResponse
		r.decode(t, &body)
		if body.Status != "not_ready" {
			t.Errorf("status = %q, want not_ready", body.Status)
		}
		if rc := body.Checks["redis"]; rc.OK || !rc.Critical {
			t.Errorf("redis check = %+v, want not ok and critical", rc)
		}

		h.redis.SetError("")
		if r := h.do(http.MethodGet, "/readyz", "", nil); r.Status != http.StatusOK {
			t.Fatalf("status after redis recovery = %d, want 200; body=%s", r.Status, r.Body)
		}
	})

	t.Run("redis not configured", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			fallback ratelimit.Fallback
			status   int
			critical bool
		}{
			{"allow fallback keeps the gateway ready", ratelimit.FallbackAllow, http.StatusOK, false},
			{"deny fallback reports not ready", ratelimit.FallbackDeny, http.StatusServiceUnavailable, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newHarness(t, harnessOpts{noRedis: true, fallback: tc.fallback})
				r := h.do(http.MethodGet, "/readyz", "", nil)
				if r.Status != tc.status {
					t.Fatalf("status = %d, want %d; body=%s", r.Status, tc.status, r.Body)
				}
				var body server.ReadyResponse
				r.decode(t, &body)
				rc := body.Checks["redis"]
				if rc.OK || rc.Critical != tc.critical || rc.Detail != "not configured" {
					t.Errorf("redis check = %+v, want ok=false critical=%v detail=not configured", rc, tc.critical)
				}
				wantStatus := "ready"
				if tc.status != http.StatusOK {
					wantStatus = "not_ready"
				}
				if body.Status != wantStatus {
					t.Errorf("status = %q, want %q", body.Status, wantStatus)
				}
			})
		}
	})
}

func TestMetricsEndpoint(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	// Generate one proxied request so the instruments have recorded a sample.
	if r := h.do(http.MethodGet, "/api/echo", "", nil); r.Status != http.StatusOK {
		t.Fatalf("GET /api/echo status = %d, want 200; body=%s", r.Status, r.Body)
	}

	r := h.do(http.MethodGet, "/metrics", "", nil)
	if r.Status != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", r.Status)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}
	text := string(r.Body)
	for _, want := range []string{
		"gateway_http_server_requests_total",
		"gateway_http_server_duration",
		"gateway_upstream_requests_total",
		"gateway_upstream_duration",
		"go_goroutines",
		`gateway_route="echo"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics output missing %q", want)
		}
	}
	if strings.Contains(text, "Authorization") {
		t.Error("metrics output unexpectedly mentions Authorization")
	}
}

func TestUnknownAdminPathsAreNotRouted(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin"},
		{http.MethodGet, "/admin/"},
		{http.MethodGet, "/admin/unknown"},
		{http.MethodPost, "/admin/routes/extra"},
		{http.MethodDelete, "/admin/config"},
	} {
		r := h.do(tc.method, tc.path, "", nil)
		r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
		if got := r.Header.Get("X-Request-Id"); !httpx.ValidRequestID(got) {
			t.Errorf("%s %s: X-Request-Id = %q", tc.method, tc.path, got)
		}
	}
	if n := h.upstream.requestCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

type adminLimitView struct {
	Requests int64  `json:"requests"`
	Window   string `json:"window"`
}

type adminRouteView struct {
	ID                   string   `json:"id"`
	Description          string   `json:"description"`
	PathPrefix           string   `json:"path_prefix"`
	Methods              []string `json:"methods"`
	UpstreamURL          string   `json:"upstream_url"`
	AuthMode             string   `json:"auth_mode"`
	RequiredRoles        []string `json:"required_roles"`
	ForwardToken         bool     `json:"forward_token"`
	ForwardIdentity      bool     `json:"forward_identity"`
	Timeout              string   `json:"timeout"`
	MaxRequestBodyBytes  int64    `json:"max_request_body_bytes"`
	MaxResponseBodyBytes int64    `json:"max_response_body_bytes"`
	Retry                struct {
		MaxAttempts int    `json:"max_attempts"`
		BaseBackoff string `json:"base_backoff"`
		MaxBackoff  string `json:"max_backoff"`
	} `json:"retry"`
	CircuitBreaker struct {
		Enabled             bool   `json:"enabled"`
		FailureThreshold    int    `json:"failure_threshold"`
		OpenTimeout         string `json:"open_timeout"`
		HalfOpenMaxRequests int    `json:"half_open_max_requests"`
		State               string `json:"state"`
	} `json:"circuit_breaker"`
	RateLimit struct {
		PerClient *adminLimitView `json:"per_client"`
		PerRoute  *adminLimitView `json:"per_route"`
	} `json:"rate_limit"`
	Headers struct {
		RemoveRequest  []string `json:"remove_request"`
		RemoveResponse []string `json:"remove_response"`
	} `json:"headers"`
}

type adminRoutesBody struct {
	ConfigVersion   int              `json:"config_version"`
	DynamicMutation bool             `json:"dynamic_mutation"`
	Routes          []adminRouteView `json:"routes"`
}

func (b adminRoutesBody) route(t *testing.T, id string) adminRouteView {
	t.Helper()
	for _, r := range b.Routes {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("admin response has no route %q", id)
	return adminRouteView{}
}

func (h *harness) adminRoutes(token string) (response, adminRoutesBody) {
	h.t.Helper()
	r := h.do(http.MethodGet, "/admin/routes", "", bearer(token))
	var body adminRoutesBody
	if r.Status == http.StatusOK {
		r.decode(h.t, &body)
	}
	return r, body
}

func TestAdminRoutesAuthorization(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	userToken := h.token("alice", "user")
	adminToken := h.token("root-admin", "admin")

	t.Run("missing token is 401", func(t *testing.T) {
		r := h.do(http.MethodGet, "/admin/routes", "", nil)
		errBody := r.expectError(t, http.StatusUnauthorized, httpx.CodeUnauthorized)
		if errBody.Message != "missing Bearer token" {
			t.Errorf("message = %q", errBody.Message)
		}
		if got := r.Header.Get("WWW-Authenticate"); got != `Bearer realm="gateway-admin"` {
			t.Errorf("WWW-Authenticate = %q", got)
		}
		if errBody.RequestID == "" || errBody.RequestID != r.Header.Get("X-Request-Id") {
			t.Errorf("envelope request_id = %q, header = %q", errBody.RequestID, r.Header.Get("X-Request-Id"))
		}
	})

	t.Run("invalid token is 401 and never echoed", func(t *testing.T) {
		for _, header := range []string{"Bearer not-a-jwt", "Basic YWRtaW46YWRtaW4=", "Bearer " + tamperToken(adminToken)} {
			r := h.do(http.MethodGet, "/admin/routes", "", map[string]string{"Authorization": header})
			errBody := r.expectError(t, http.StatusUnauthorized, httpx.CodeUnauthorized)
			if strings.Contains(string(r.Body), strings.TrimPrefix(header, "Bearer ")) && len(header) > 30 {
				t.Error("error response echoed the presented credential")
			}
			if errBody.Message != "invalid or expired Bearer token" {
				t.Errorf("message = %q", errBody.Message)
			}
		}
	})

	t.Run("non-admin token is 403", func(t *testing.T) {
		r := h.do(http.MethodGet, "/admin/routes", "", bearer(userToken))
		errBody := r.expectError(t, http.StatusForbidden, httpx.CodeForbidden)
		if !strings.Contains(errBody.Message, "admin role") {
			t.Errorf("message = %q, want it to mention the admin role", errBody.Message)
		}
	})

	t.Run("admin token lists the resolved route table", func(t *testing.T) {
		r, body := h.adminRoutes(adminToken)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", r.Header.Get("Cache-Control"))
		}
		if body.ConfigVersion != 1 || body.DynamicMutation {
			t.Errorf("config_version = %d, dynamic_mutation = %v; want 1 and false", body.ConfigVersion, body.DynamicMutation)
		}
		if len(body.Routes) != testRouteCount {
			t.Fatalf("routes = %d, want %d", len(body.Routes), testRouteCount)
		}

		echo := body.route(t, "echo")
		if echo.PathPrefix != "/api/echo" || echo.UpstreamURL != h.upstream.srv.URL+"/echo" || echo.AuthMode != "none" {
			t.Errorf("echo route = %+v", echo)
		}
		if echo.Description != "Echo upstream without gateway authentication" {
			t.Errorf("echo description = %q", echo.Description)
		}
		if !reflect.DeepEqual(echo.Methods, []string{"GET", "POST", "PUT", "PATCH", "DELETE"}) {
			t.Errorf("echo methods = %v", echo.Methods)
		}
		if echo.Timeout != "2s" || echo.MaxRequestBodyBytes != routing.DefaultMaxRequestBodyBytes || echo.MaxResponseBodyBytes != routing.DefaultMaxResponseBodyBytes {
			t.Errorf("echo defaults not reflected: timeout=%q req=%d resp=%d", echo.Timeout, echo.MaxRequestBodyBytes, echo.MaxResponseBodyBytes)
		}
		if echo.Retry.MaxAttempts != 1 || echo.Retry.BaseBackoff != "50ms" || echo.Retry.MaxBackoff != "500ms" {
			t.Errorf("echo retry defaults = %+v", echo.Retry)
		}
		if echo.CircuitBreaker.Enabled || echo.CircuitBreaker.State != "" {
			t.Errorf("echo breaker = %+v, want disabled without state", echo.CircuitBreaker)
		}
		if !reflect.DeepEqual(echo.Headers.RemoveRequest, []string{"X-Remove-Me"}) || !reflect.DeepEqual(echo.Headers.RemoveResponse, []string{"X-Debug-Header"}) {
			t.Errorf("echo header policy = %+v", echo.Headers)
		}
		if echo.RateLimit.PerClient != nil || echo.RateLimit.PerRoute != nil {
			t.Errorf("echo rate limit = %+v, want none", echo.RateLimit)
		}

		orders := body.route(t, "orders")
		if orders.AuthMode != "jwt" || !orders.ForwardIdentity || orders.ForwardToken {
			t.Errorf("orders auth = %+v", orders)
		}
		if !reflect.DeepEqual(orders.RequiredRoles, []string{"user", "admin"}) {
			t.Errorf("orders required_roles = %v", orders.RequiredRoles)
		}
		if orders.RateLimit.PerClient != nil || orders.RateLimit.PerRoute != nil {
			t.Errorf("orders rate limit = %+v", orders.RateLimit)
		}

		lc := body.route(t, "limited-client")
		if lc.RateLimit.PerClient == nil || lc.RateLimit.PerClient.Requests != 2 || lc.RateLimit.PerClient.Window != "1m0s" || lc.RateLimit.PerRoute != nil {
			t.Errorf("limited-client rate limit = %+v", lc.RateLimit)
		}
		lr := body.route(t, "limited-route")
		if lr.RateLimit.PerRoute == nil || lr.RateLimit.PerRoute.Requests != 3 || lr.RateLimit.PerRoute.Window != "1m0s" || lr.RateLimit.PerClient != nil {
			t.Errorf("limited-route rate limit = %+v", lr.RateLimit)
		}

		breaker := body.route(t, "breaker")
		if !breaker.CircuitBreaker.Enabled || breaker.CircuitBreaker.FailureThreshold != 2 || breaker.CircuitBreaker.OpenTimeout != "150ms" ||
			breaker.CircuitBreaker.HalfOpenMaxRequests != 1 || breaker.CircuitBreaker.State != "closed" {
			t.Errorf("breaker circuit = %+v", breaker.CircuitBreaker)
		}
		retry := body.route(t, "retry")
		if retry.Retry.MaxAttempts != 3 || retry.Retry.BaseBackoff != "1ms" || retry.Retry.MaxBackoff != "5ms" {
			t.Errorf("retry route = %+v", retry.Retry)
		}
		if sr := body.route(t, "small-req"); sr.MaxRequestBodyBytes != 16 {
			t.Errorf("small-req max_request_body_bytes = %d, want 16", sr.MaxRequestBodyBytes)
		}
		if sr := body.route(t, "small-resp"); sr.MaxResponseBodyBytes != 100 {
			t.Errorf("small-resp max_response_body_bytes = %d, want 100", sr.MaxResponseBodyBytes)
		}
	})
}

func TestAdminRoutesRejectMutations(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	userToken := h.token("alice", "user")
	adminToken := h.token("root-admin", "admin")
	body := `{"routes":[{"id":"injected","match":{"path_prefix":"/api/injected"},"upstream":{"url":"http://example.invalid"}}]}`

	// Authentication and authorization are enforced before the method check.
	r := h.do(http.MethodPost, "/admin/routes", body, nil)
	r.expectError(t, http.StatusUnauthorized, httpx.CodeUnauthorized)

	r = h.do(http.MethodPost, "/admin/routes", body, bearer(userToken))
	r.expectError(t, http.StatusForbidden, httpx.CodeForbidden)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		r := h.do(method, "/admin/routes", body, bearer(adminToken))
		errBody := r.expectError(t, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed)
		if got := r.Header.Get("Allow"); got != http.MethodGet {
			t.Errorf("%s /admin/routes: Allow = %q, want GET", method, got)
		}
		if !strings.Contains(errBody.Message, "not implemented") {
			t.Errorf("%s /admin/routes: message = %q, want it to say dynamic mutation is not implemented", method, errBody.Message)
		}
		if got := allowedMethods(t, errBody.Details); !reflect.DeepEqual(got, []string{http.MethodGet}) {
			t.Errorf("%s /admin/routes: allowed_methods = %v, want [GET]", method, got)
		}
	}

	// Nothing was mutated: the route table is unchanged and the injected
	// prefix is not routed.
	_, routes := h.adminRoutes(adminToken)
	if len(routes.Routes) != testRouteCount {
		t.Fatalf("routes after rejected mutations = %d, want %d", len(routes.Routes), testRouteCount)
	}
	r = h.do(http.MethodGet, "/api/injected", "", nil)
	r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
	if n := h.upstream.requestCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestAdminRoleIsConfigurable(t *testing.T) {
	h := newHarness(t, harnessOpts{adminRole: "platform-admin"})

	r, _ := h.adminRoutes(h.token("default-admin", "admin"))
	r.expectError(t, http.StatusForbidden, httpx.CodeForbidden)

	r, body := h.adminRoutes(h.token("platform-root", "platform-admin"))
	if r.Status != http.StatusOK {
		t.Fatalf("status with configured admin role = %d, want 200; body=%s", r.Status, r.Body)
	}
	if len(body.Routes) != testRouteCount {
		t.Errorf("routes = %d, want %d", len(body.Routes), testRouteCount)
	}

	// A route that explicitly requires the configured admin role accepts it
	// and still rejects a caller holding only the default "admin" role name.
	if r := h.do(http.MethodGet, "/api/admin-echo", "", bearer(h.token("platform-root", "platform-admin"))); r.Status != http.StatusOK {
		t.Errorf("platform-admin on /api/admin-echo status = %d, want 200; body=%s", r.Status, r.Body)
	}
	if r := h.do(http.MethodGet, "/api/admin-echo", "", bearer(h.token("default-admin", "admin"))); r.Status != http.StatusForbidden {
		t.Errorf("admin on /api/admin-echo status = %d, want 403", r.Status)
	}
}

func TestAdminPathsCannotBeShadowedByRoutes(t *testing.T) {
	h := newHarness(t, harnessOpts{
		extraRoutes: func(upstream string) string {
			return fmt.Sprintf(`  - id: admin-shadow
    match:
      path_prefix: /admin
      methods: [GET, POST]
    upstream:
      url: %s/echo
`, upstream)
		},
	})
	adminToken := h.token("root-admin", "admin")

	// The shadowing route can never serve /admin or /admin/* paths.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin"},
		{http.MethodGet, "/admin/shadowed"},
		{http.MethodPost, "/admin/shadowed"},
	} {
		r := h.do(tc.method, tc.path, "", nil)
		r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
	}
	if n := h.upstream.requestCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}

	// /admin/routes still serves the admin view, including the extra route.
	r, body := h.adminRoutes(adminToken)
	if r.Status != http.StatusOK {
		t.Fatalf("GET /admin/routes status = %d, want 200; body=%s", r.Status, r.Body)
	}
	if len(body.Routes) != testRouteCount+1 {
		t.Errorf("routes = %d, want %d", len(body.Routes), testRouteCount+1)
	}
	body.route(t, "admin-shadow")
	if strings.Contains(string(r.Body), "test-upstream") {
		t.Error("admin response looks like it was proxied to the upstream")
	}
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRequestIDOnGatewayErrors(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	// Invalid inbound correlation IDs are replaced with a generated UUID.
	for _, inbound := range []string{"", "short", "bad id with spaces", strings.Repeat("a", 129), "idéntifier-123"} {
		headers := map[string]string{}
		if inbound != "" {
			headers["X-Request-Id"] = inbound
		}
		r := h.do(http.MethodGet, "/api/does-not-exist", "", headers)
		errBody := r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
		got := r.Header.Get("X-Request-Id")
		if !uuidPattern.MatchString(got) {
			t.Errorf("inbound %q: X-Request-Id = %q, want a generated UUID", inbound, got)
		}
		if errBody.RequestID != got {
			t.Errorf("inbound %q: envelope request_id = %q, header = %q", inbound, errBody.RequestID, got)
		}
	}

	// A valid inbound ID is preserved.
	r := h.do(http.MethodGet, "/api/does-not-exist", "", map[string]string{"X-Request-Id": "client.correlation:0001"})
	errBody := r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
	if got := r.Header.Get("X-Request-Id"); got != "client.correlation:0001" || errBody.RequestID != "client.correlation:0001" {
		t.Errorf("X-Request-Id = %q, envelope = %q", got, errBody.RequestID)
	}
}

func tamperToken(token string) string {
	if len(token) < 12 {
		return token + "x"
	}
	i := len(token) - 10
	repl := byte('A')
	if token[i] == 'A' {
		repl = 'B'
	}
	return token[:i] + string(repl) + token[i+1:]
}
