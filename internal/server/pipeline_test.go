package server_test

import (
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
)

const inboundTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func intHeader(t *testing.T, r response, name string) int64 {
	t.Helper()
	raw := r.Header.Get(name)
	if raw == "" {
		t.Fatalf("response is missing header %s", name)
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatalf("header %s = %q, want an integer", name, raw)
	}
	return v
}

func TestEchoForwardingAndHeaderPolicy(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	headers := map[string]string{
		"Authorization":        "Bearer passthrough-token",
		"X-Remove-Me":          "internal-secret",
		"X-Custom":             "kept",
		"X-Request-Id":         "client-req-12345",
		"X-Forwarded-For":      "203.0.113.9",
		"X-Forwarded-Host":     "evil.example",
		"X-Forwarded-Proto":    "https",
		"X-Forwarded-Port":     "443",
		"X-Forwarded-Prefix":   "/evil",
		"Forwarded":            "for=203.0.113.9",
		"X-Real-Ip":            "203.0.113.9",
		"X-User-Id":            "mallory",
		"X-User-Roles":         "admin",
		"X-Authenticated-User": "mallory",
		"X-Original-Url":       "/admin/routes",
		"X-Rewrite-Url":        "/admin/routes",
		"X-Correlation-Id":     "spoofed-correlation",
		"Traceparent":          inboundTraceparent,
		"Tracestate":           "spoof=1",
		"Baggage":              "spoof=1",
		"Proxy-Authorization":  "Basic c2VjcmV0",
		"Host":                 "gateway.example",
	}
	r := h.do(http.MethodPost, "/api/echo/items?x=1&x=2&debug=yes", `{"hello":"world"}`, headers)
	if r.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
	}

	// --- Response header policy ---
	if got := r.Header.Get("X-Keep-Header"); got != "keep" {
		t.Errorf("X-Keep-Header = %q, want keep", got)
	}
	for _, name := range []string{"X-Debug-Header", "X-Powered-By", "Server", "Proxy-Authenticate", "Keep-Alive", "Upgrade"} {
		if got := r.Header.Get(name); got != "" {
			t.Errorf("response header %s = %q, want it stripped", name, got)
		}
	}
	if strings.Contains(string(r.Body), "test-upstream/1.0") || strings.Contains(string(r.Body), "debug-internal") {
		t.Error("response body contains stripped upstream header values")
	}
	if got := r.Header.Get("X-Request-Id"); got != "client-req-12345" {
		t.Errorf("response X-Request-Id = %q, want the gateway correlation ID", got)
	}
	if r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("security headers missing: %v", r.Header)
	}

	// --- What the upstream actually received ---
	rec := h.upstream.lastRequest(t)
	if rec.Method != http.MethodPost || rec.Path != "/echo/items" || rec.RawQuery != "x=1&x=2&debug=yes" || rec.Body != `{"hello":"world"}` {
		t.Errorf("upstream request = %s %s?%s body=%q", rec.Method, rec.Path, rec.RawQuery, rec.Body)
	}
	if got := rec.Header.Get("X-Custom"); got != "kept" {
		t.Errorf("X-Custom = %q, want kept", got)
	}
	if got := rec.Header.Get("Authorization"); got != "Bearer passthrough-token" {
		t.Errorf("Authorization on an auth:none route = %q, want it passed through", got)
	}
	if got := rec.Header.Get("X-Request-Id"); got != "client-req-12345" {
		t.Errorf("upstream X-Request-Id = %q, want client-req-12345", got)
	}
	if got := rec.Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("upstream X-Forwarded-For = %q, want the resolved client 127.0.0.1", got)
	}
	if got := rec.Header.Get("X-Forwarded-Host"); got != "gateway.example" {
		t.Errorf("upstream X-Forwarded-Host = %q, want gateway.example", got)
	}
	if got := rec.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Errorf("upstream X-Forwarded-Proto = %q, want http (untrusted peer value ignored)", got)
	}
	for _, name := range []string{
		"X-Remove-Me", "X-Forwarded-Port", "X-Forwarded-Prefix", "Forwarded", "X-Real-Ip",
		"X-User-Id", "X-User-Roles", "X-Authenticated-User", "X-Original-Url", "X-Rewrite-Url",
		"X-Correlation-Id", "Tracestate", "Baggage", "Proxy-Authorization", "Keep-Alive", "Upgrade",
	} {
		if got := rec.Header.Get(name); got != "" {
			t.Errorf("upstream received %s = %q, which must be stripped or gateway-owned", name, got)
		}
	}

	// Trace context continues the inbound trace with a fresh span ID.
	parts := strings.Split(rec.Header.Get("Traceparent"), "-")
	if len(parts) != 4 {
		t.Fatalf("upstream Traceparent = %q, want 4 dash-separated parts", rec.Header.Get("Traceparent"))
	}
	if parts[0] != "00" || parts[1] != "4bf92f3577b34da6a3ce929d0e0e4736" || parts[3] != "01" {
		t.Errorf("upstream Traceparent = %q, want version 00, inbound trace ID and sampled flag", rec.Header.Get("Traceparent"))
	}
	if len(parts[2]) != 16 || parts[2] == "00f067aa0ba902b7" {
		t.Errorf("upstream parent span ID = %q, want a new 16-hex span ID that differs from the inbound one", parts[2])
	}

	// --- Echo body reflects the same gateway-processed request ---
	var echo echoPayload
	r.decode(t, &echo)
	if echo.Method != http.MethodPost || echo.Path != "/echo/items" || echo.Body != `{"hello":"world"}` {
		t.Errorf("echo = %+v", echo)
	}
	if got := echo.Query["x"]; len(got) != 2 || got[0] != "1" || got[1] != "2" {
		t.Errorf("echo query x = %v, want [1 2]", got)
	}
	if echo.RequestID != "client-req-12345" || echo.UserID != "" {
		t.Errorf("echo request_id = %q user_id = %q", echo.RequestID, echo.UserID)
	}
	if echo.Headers.Get("X-Forwarded-For") != "127.0.0.1" || echo.Headers.Get("Authorization") != "Bearer passthrough-token" {
		t.Errorf("echo headers = %v", echo.Headers)
	}
	if echo.Headers.Get("Traceparent") == inboundTraceparent {
		t.Error("echo Traceparent equals the inbound value; the gateway must start its own span")
	}

	// A malformed inbound correlation ID is replaced with a generated one that
	// both the upstream and the client see.
	r = h.do(http.MethodDelete, "/api/echo/x", "", map[string]string{"X-Request-Id": "bad id!"})
	if r.Status != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200; body=%s", r.Status, r.Body)
	}
	generated := r.Header.Get("X-Request-Id")
	if !uuidPattern.MatchString(generated) {
		t.Fatalf("generated X-Request-Id = %q, want a UUID", generated)
	}
	rec = h.upstream.lastRequest(t)
	if got := rec.Header.Get("X-Request-Id"); got != generated {
		t.Errorf("upstream X-Request-Id = %q, want generated %q", got, generated)
	}
	if rec.Method != http.MethodDelete || rec.Body != "" {
		t.Errorf("upstream request = %s body=%q", rec.Method, rec.Body)
	}
	echo = echoPayload{}
	r.decode(t, &echo)
	if echo.RequestID != generated {
		t.Errorf("echo request_id = %q, want %q", echo.RequestID, generated)
	}

	// Path without a sub-path and with no body.
	r = h.do(http.MethodGet, "/api/echo", "", nil)
	if r.Status != http.StatusOK {
		t.Fatalf("GET /api/echo status = %d, want 200", r.Status)
	}
	rec = h.upstream.lastRequest(t)
	if rec.Path != "/echo" || rec.RawQuery != "" || rec.Body != "" || rec.Method != http.MethodGet {
		t.Errorf("upstream request = %s %s?%s body=%q", rec.Method, rec.Path, rec.RawQuery, rec.Body)
	}
}

func TestTrustedProxyClientIdentity(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}
	h := newHarness(t, harnessOpts{trusted: trusted})

	// Right-to-left walk: 10.1.2.3 is a trusted hop, 198.51.100.4 is the
	// first untrusted address and therefore the client.
	r := h.do(http.MethodGet, "/api/echo", "", map[string]string{
		"X-Forwarded-For":   "203.0.113.7, 198.51.100.4, 10.1.2.3",
		"X-Forwarded-Proto": "https",
	})
	if r.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
	}
	rec := h.upstream.lastRequest(t)
	if got := rec.Header.Get("X-Forwarded-For"); got != "198.51.100.4" {
		t.Errorf("X-Forwarded-For = %q, want 198.51.100.4", got)
	}
	if got := rec.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto = %q, want https from a trusted proxy", got)
	}

	// The access log reports the resolved client, not the TCP peer.
	found := false
	for _, entry := range h.requestLogs() {
		if entry["path"] == "/api/echo" && entry["route"] == "echo" {
			found = true
			if entry["client_ip"] != "198.51.100.4" {
				t.Errorf("access log client_ip = %v, want 198.51.100.4", entry["client_ip"])
			}
		}
	}
	if !found {
		t.Fatal("no access-log entry found for /api/echo")
	}

	// An invalid proto value from a trusted proxy falls back to the scheme of
	// the gateway connection.
	r = h.do(http.MethodGet, "/api/echo", "", map[string]string{
		"X-Forwarded-For":   "198.51.100.5",
		"X-Forwarded-Proto": "ftp",
	})
	if r.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", r.Status)
	}
	rec = h.upstream.lastRequest(t)
	if got := rec.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Errorf("X-Forwarded-Proto = %q, want http when the inbound value is not http/https", got)
	}
	if got := rec.Header.Get("X-Forwarded-For"); got != "198.51.100.5" {
		t.Errorf("X-Forwarded-For = %q, want 198.51.100.5", got)
	}
}

func TestJWTAuthentication(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	userToken := h.token("alice", "user")
	adminToken := h.token("root-admin", "admin")

	countBefore := h.upstream.requestCount()
	expectRejected := func(name string, r response, wantStatus int, wantCode, wantMessage string) {
		t.Helper()
		errBody := r.expectError(t, wantStatus, wantCode)
		if errBody.Message != wantMessage {
			t.Errorf("%s: message = %q, want %q", name, errBody.Message, wantMessage)
		}
		if n := h.upstream.requestCount(); n != countBefore {
			t.Fatalf("%s: upstream received %d requests, want none", name, n-countBefore)
		}
	}

	t.Run("missing token", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders", "", nil)
		expectRejected("missing", r, http.StatusUnauthorized, httpx.CodeUnauthorized, "missing Bearer token")
		if got := r.Header.Get("WWW-Authenticate"); got != `Bearer realm="gateway"` {
			t.Errorf("WWW-Authenticate = %q", got)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", r.Header.Get("Cache-Control"))
		}
	})

	t.Run("malformed and invalid credentials", func(t *testing.T) {
		cases := map[string]string{
			"wrong scheme":       "Basic dXNlcjpwYXNzd29yZA==",
			"scheme only":        "Bearer",
			"empty token":        "Bearer    ",
			"not a jwt":          "Bearer not-a-jwt",
			"tampered signature": "Bearer " + tamperToken(userToken),
			"token with suffix":  "Bearer " + userToken + " extra",
			"lowercase scheme is accepted but token is junk": "bearer junk",
		}
		for name, header := range cases {
			r := h.do(http.MethodGet, "/api/orders", "", map[string]string{"Authorization": header})
			expectRejected(name, r, http.StatusUnauthorized, httpx.CodeUnauthorized, "invalid or expired Bearer token")
		}
		// The tampered token itself must never be reflected back.
		r := h.do(http.MethodGet, "/api/orders", "", map[string]string{"Authorization": "Bearer " + tamperToken(userToken)})
		if strings.Contains(string(r.Body), tamperToken(userToken)) {
			t.Error("response body echoed the presented token")
		}
	})

	t.Run("authenticated but lacks the required role", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders", "", bearer(h.token("bob", "viewer")))
		expectRejected("wrong role", r, http.StatusForbidden, httpx.CodeForbidden, "token does not grant a role required for this route")
	})

	t.Run("valid user token forwards identity and strips the token", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders?status=open", "", bearer(userToken))
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		rec := h.upstream.lastRequest(t)
		if rec.Method != http.MethodGet || rec.Path != "/orders-api" || rec.RawQuery != "status=open" {
			t.Errorf("upstream request = %s %s?%s", rec.Method, rec.Path, rec.RawQuery)
		}
		if got := rec.Header.Get("Authorization"); got != "" {
			t.Errorf("upstream Authorization = %q, want it stripped for JWT routes without forward_token", got)
		}
		if got := rec.Header.Get("X-User-Id"); got != "alice" {
			t.Errorf("upstream X-User-Id = %q, want alice", got)
		}
		if got := rec.Header.Get("X-User-Roles"); got != "user" {
			t.Errorf("upstream X-User-Roles = %q, want user", got)
		}
		if strings.Contains(string(r.Body), userToken) {
			t.Error("upstream response body contains the bearer token")
		}
		var out struct {
			UserID        string `json:"user_id"`
			UserRoles     string `json:"user_roles"`
			Authorization string `json:"authorization"`
			Path          string `json:"path"`
		}
		r.decode(t, &out)
		if out.UserID != "alice" || out.UserRoles != "user" || out.Authorization != "" || out.Path != "/orders-api" {
			t.Errorf("upstream saw %+v", out)
		}
	})

	t.Run("spoofed identity headers are replaced", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders", "", map[string]string{
			"Authorization":        "Bearer " + userToken,
			"X-User-Id":            "mallory",
			"X-User-Roles":         "admin,platform-admin",
			"X-Authenticated-User": "mallory",
		})
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		rec := h.upstream.lastRequest(t)
		if got := rec.Header.Get("X-User-Id"); got != "alice" {
			t.Errorf("upstream X-User-Id = %q, want alice", got)
		}
		if got := rec.Header.Get("X-User-Roles"); got != "user" {
			t.Errorf("upstream X-User-Roles = %q, want user", got)
		}
		if got := rec.Header.Get("X-Authenticated-User"); got != "" {
			t.Errorf("upstream X-Authenticated-User = %q, want it stripped", got)
		}
	})

	t.Run("admin role satisfies the route and multiple roles are joined", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders", "", bearer(adminToken))
		if r.Status != http.StatusOK {
			t.Fatalf("admin status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if got := h.upstream.lastRequest(t).Header.Get("X-User-Roles"); got != "admin" {
			t.Errorf("X-User-Roles = %q, want admin", got)
		}

		r = h.do(http.MethodGet, "/api/orders", "", bearer(h.token("carol", "viewer", "user", "editor")))
		if r.Status != http.StatusOK {
			t.Fatalf("multi-role status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if got := h.upstream.lastRequest(t).Header.Get("X-User-Roles"); got != "viewer,user,editor" {
			t.Errorf("X-User-Roles = %q, want viewer,user,editor", got)
		}
	})

	t.Run("POST body is forwarded and the token is still stripped", func(t *testing.T) {
		body := `{"customer":"Test Buyer","total_cents":2500}`
		r := h.do(http.MethodPost, "/api/orders", body, bearer(userToken))
		if r.Status != http.StatusCreated {
			t.Fatalf("status = %d, want 201; body=%s", r.Status, r.Body)
		}
		rec := h.upstream.lastRequest(t)
		if rec.Method != http.MethodPost || rec.Path != "/orders-api" || rec.Body != body {
			t.Errorf("upstream request = %s %s body=%q", rec.Method, rec.Path, rec.Body)
		}
		if got := rec.Header.Get("Authorization"); got != "" {
			t.Errorf("upstream Authorization = %q, want stripped", got)
		}
		if got := rec.Header.Get("X-User-Id"); got != "alice" {
			t.Errorf("upstream X-User-Id = %q, want alice", got)
		}
	})

	t.Run("forward_token forwards the bearer token without identity headers", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/orders-token", "", bearer(userToken))
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		rec := h.upstream.lastRequest(t)
		if got := rec.Header.Get("Authorization"); got != "Bearer "+userToken {
			t.Errorf("upstream Authorization = %q, want the caller's bearer token", got)
		}
		if got := rec.Header.Get("X-User-Id"); got != "" {
			t.Errorf("upstream X-User-Id = %q, want absent when forward_identity is false", got)
		}
		if got := rec.Header.Get("X-User-Roles"); got != "" {
			t.Errorf("upstream X-User-Roles = %q, want absent when forward_identity is false", got)
		}
	})

	t.Run("required_roles is enforced per route", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/admin-echo", "", bearer(userToken))
		r.expectError(t, http.StatusForbidden, httpx.CodeForbidden)

		r = h.do(http.MethodGet, "/api/admin-echo", "", bearer(h.token("ops-root", "platform-admin")))
		if r.Status != http.StatusOK {
			t.Fatalf("platform-admin status = %d, want 200; body=%s", r.Status, r.Body)
		}
		rec := h.upstream.lastRequest(t)
		if got := rec.Header.Get("X-User-Id"); got != "ops-root" {
			t.Errorf("upstream X-User-Id = %q, want ops-root", got)
		}
	})

	t.Run("tokens never reach the logs", func(t *testing.T) {
		logs := h.logsText()
		for _, secret := range []string{userToken, adminToken, "Bearer ", "eyJ"} {
			if strings.Contains(logs, secret) {
				t.Errorf("logs contain credential material %q", secret)
			}
		}
	})
}

func TestRateLimitPerClient(t *testing.T) {
	h := newHarness(t, harnessOpts{trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	clientA := map[string]string{"X-Forwarded-For": "203.0.113.10"}
	clientB := map[string]string{"X-Forwarded-For": "203.0.113.11"}

	// First two requests from client A pass and decrement the remaining quota.
	for i, wantRemaining := range []string{"1", "0"} {
		r := h.do(http.MethodGet, "/api/limited-client", "", clientA)
		if r.Status != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200; body=%s", i+1, r.Status, r.Body)
		}
		if got := r.Header.Get("X-RateLimit-Limit"); got != "2" {
			t.Errorf("request %d X-RateLimit-Limit = %q, want 2", i+1, got)
		}
		if got := r.Header.Get("X-RateLimit-Remaining"); got != wantRemaining {
			t.Errorf("request %d X-RateLimit-Remaining = %q, want %s", i+1, got, wantRemaining)
		}
		if reset := intHeader(t, r, "X-RateLimit-Reset"); reset <= time.Now().Unix() || reset > time.Now().Add(61*time.Second).Unix() {
			t.Errorf("request %d X-RateLimit-Reset = %d, want shortly in the future", i+1, reset)
		}
	}

	// Boundary: the third request is rejected deterministically.
	for i := 0; i < 2; i++ {
		r := h.do(http.MethodGet, "/api/limited-client", "", clientA)
		errBody := r.expectError(t, http.StatusTooManyRequests, httpx.CodeRateLimited)
		retryAfter := intHeader(t, r, "Retry-After")
		if retryAfter < 1 || retryAfter > 60 {
			t.Errorf("Retry-After = %d, want 1..60", retryAfter)
		}
		if got := r.Header.Get("X-RateLimit-Limit"); got != "2" {
			t.Errorf("X-RateLimit-Limit = %q, want 2", got)
		}
		if got := r.Header.Get("X-RateLimit-Remaining"); got != "0" {
			t.Errorf("X-RateLimit-Remaining = %q, want 0", got)
		}
		if errBody.Details["scope"] != "per_client" {
			t.Errorf("details.scope = %v, want per_client", errBody.Details["scope"])
		}
		if errBody.Details["limit"] != float64(2) {
			t.Errorf("details.limit = %v, want 2", errBody.Details["limit"])
		}
		if errBody.Details["retry_after_seconds"] != float64(retryAfter) {
			t.Errorf("details.retry_after_seconds = %v, want %d", errBody.Details["retry_after_seconds"], retryAfter)
		}
	}

	// Another client has an independent bucket.
	r := h.do(http.MethodGet, "/api/limited-client", "", clientB)
	if r.Status != http.StatusOK {
		t.Fatalf("client B status = %d, want 200; body=%s", r.Status, r.Body)
	}
	if got := r.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("client B X-RateLimit-Remaining = %q, want 1", got)
	}
	if n := h.upstream.requestCount(); n != 3 {
		t.Errorf("upstream received %d requests, want 3 (rejected requests must not reach it)", n)
	}

	// Denied requests are visible in the access log with the stable code.
	var denied map[string]any
	for _, entry := range h.requestLogs() {
		if entry["status"] == float64(http.StatusTooManyRequests) {
			denied = entry
		}
	}
	if denied == nil {
		t.Fatal("no access-log entry for the rate-limited request")
	}
	if denied["error_code"] != httpx.CodeRateLimited || denied["route"] != "limited-client" {
		t.Errorf("denied access log = %v", denied)
	}

	// After the window expires the bucket starts fresh.
	h.redis.FastForward(61 * time.Second)
	r = h.do(http.MethodGet, "/api/limited-client", "", clientA)
	if r.Status != http.StatusOK {
		t.Fatalf("after window status = %d, want 200; body=%s", r.Status, r.Body)
	}
	if got := r.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("after window X-RateLimit-Remaining = %q, want 1", got)
	}
}

func TestRateLimitPerRoute(t *testing.T) {
	h := newHarness(t, harnessOpts{trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})

	// Three different clients share the per-route bucket of 3/minute.
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		r := h.do(http.MethodGet, "/api/limited-route", "", map[string]string{"X-Forwarded-For": ip})
		if r.Status != http.StatusOK {
			t.Fatalf("request %d from %s status = %d, want 200; body=%s", i+1, ip, r.Status, r.Body)
		}
		wantRemaining := []string{"2", "1", "0"}[i]
		if got := r.Header.Get("X-RateLimit-Remaining"); got != wantRemaining {
			t.Errorf("request %d X-RateLimit-Remaining = %q, want %s", i+1, got, wantRemaining)
		}
	}

	// A fourth, previously unseen client is rejected by the route-wide limit.
	r := h.do(http.MethodGet, "/api/limited-route", "", map[string]string{"X-Forwarded-For": "203.0.113.4"})
	errBody := r.expectError(t, http.StatusTooManyRequests, httpx.CodeRateLimited)
	if errBody.Details["scope"] != "per_route" {
		t.Errorf("details.scope = %v, want per_route", errBody.Details["scope"])
	}
	if errBody.Details["limit"] != float64(3) {
		t.Errorf("details.limit = %v, want 3", errBody.Details["limit"])
	}
	if intHeader(t, r, "Retry-After") < 1 {
		t.Error("Retry-After missing or not positive")
	}
	if n := h.upstream.requestCount(); n != 3 {
		t.Errorf("upstream received %d requests, want 3", n)
	}
}

func TestRateLimitPerRouteIsCheckedBeforePerClient(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	const (
		routeKey  = "gateway:test:route:limited-both:60000"
		clientKey = "gateway:test:client:limited-both:127.0.0.1:60000"
	)

	for i := 0; i < 2; i++ {
		if r := h.do(http.MethodGet, "/api/limited-both", "", nil); r.Status != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200; body=%s", i+1, r.Status, r.Body)
		}
	}
	// The route bucket (2/min) rejects the third request before the client
	// bucket (5/min) is consulted, so the client counter stays at 2.
	r := h.do(http.MethodGet, "/api/limited-both", "", nil)
	errBody := r.expectError(t, http.StatusTooManyRequests, httpx.CodeRateLimited)
	if errBody.Details["scope"] != "per_route" {
		t.Errorf("details.scope = %v, want per_route", errBody.Details["scope"])
	}
	routeCount, err := h.redis.Get(routeKey)
	if err != nil {
		t.Fatalf("route counter %q: %v (keys: %v)", routeKey, err, h.redis.Keys())
	}
	clientCount, err := h.redis.Get(clientKey)
	if err != nil {
		t.Fatalf("client counter %q: %v (keys: %v)", clientKey, err, h.redis.Keys())
	}
	if routeCount != "3" || clientCount != "2" {
		t.Errorf("counters route=%s client=%s, want route=3 client=2", routeCount, clientCount)
	}
	if n := h.upstream.requestCount(); n != 2 {
		t.Errorf("upstream received %d requests, want 2", n)
	}
}

func TestRateLimitRedisFallback(t *testing.T) {
	t.Run("allow fallback fails open while redis is down and recovers", func(t *testing.T) {
		h := newHarness(t, harnessOpts{})
		h.redis.SetError("ERR simulated outage")

		for i := 0; i < 5; i++ {
			r := h.do(http.MethodGet, "/api/limited-client", "", nil)
			if r.Status != http.StatusOK {
				t.Fatalf("request %d during outage status = %d, want 200 (fail open); body=%s", i+1, r.Status, r.Body)
			}
			if got := r.Header.Get("X-RateLimit-Limit"); got != "" {
				t.Errorf("X-RateLimit-Limit = %q during outage, want absent", got)
			}
		}
		if n := h.upstream.requestCount(); n != 5 {
			t.Errorf("upstream received %d requests, want 5", n)
		}
		foundWarn := false
		for _, entry := range h.logEntries() {
			if entry["msg"] == "rate limit store unavailable" && entry["fallback"] == "allow" && entry["route"] == "limited-client" {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Error("expected a structured warning about the unavailable rate limit store")
		}

		// When Redis recovers the configured limits apply again.
		h.redis.SetError("")
		for i := 0; i < 2; i++ {
			if r := h.do(http.MethodGet, "/api/limited-client", "", nil); r.Status != http.StatusOK {
				t.Fatalf("recovered request %d status = %d, want 200", i+1, r.Status)
			}
		}
		r := h.do(http.MethodGet, "/api/limited-client", "", nil)
		r.expectError(t, http.StatusTooManyRequests, httpx.CodeRateLimited)
	})

	t.Run("deny fallback fails closed with 503", func(t *testing.T) {
		h := newHarness(t, harnessOpts{fallback: ratelimit.FallbackDeny})
		h.redis.SetError("ERR simulated outage")

		for _, path := range []string{"/api/limited-client", "/api/limited-route", "/api/limited-both"} {
			r := h.do(http.MethodGet, path, "", nil)
			errBody := r.expectError(t, http.StatusServiceUnavailable, httpx.CodeRateLimiterUnavailable)
			if !strings.Contains(errBody.Message, "fail-closed") {
				t.Errorf("%s: message = %q, want it to mention the fail-closed fallback", path, errBody.Message)
			}
			if got := r.Header.Get("Retry-After"); got != "" {
				t.Errorf("%s: Retry-After = %q, want absent", path, got)
			}
		}
		if n := h.upstream.requestCount(); n != 0 {
			t.Errorf("upstream received %d requests, want 0 while failing closed", n)
		}

		h.redis.SetError("")
		if r := h.do(http.MethodGet, "/api/limited-client", "", nil); r.Status != http.StatusOK {
			t.Fatalf("after recovery status = %d, want 200; body=%s", r.Status, r.Body)
		}

		// Routes without rate limits are unaffected by the fallback policy.
		h.redis.SetError("ERR simulated outage")
		if r := h.do(http.MethodGet, "/api/echo", "", nil); r.Status != http.StatusOK {
			t.Errorf("unlimited route during redis outage status = %d, want 200", r.Status)
		}
	})

	t.Run("redis not configured uses the fallback policy", func(t *testing.T) {
		allow := newHarness(t, harnessOpts{noRedis: true})
		for i := 0; i < 4; i++ {
			if r := allow.do(http.MethodGet, "/api/limited-client", "", nil); r.Status != http.StatusOK {
				t.Fatalf("no-redis allow fallback request %d status = %d, want 200; body=%s", i+1, r.Status, r.Body)
			}
		}

		deny := newHarness(t, harnessOpts{noRedis: true, fallback: ratelimit.FallbackDeny})
		r := deny.do(http.MethodGet, "/api/limited-client", "", nil)
		r.expectError(t, http.StatusServiceUnavailable, httpx.CodeRateLimiterUnavailable)
		if n := deny.upstream.requestCount(); n != 0 {
			t.Errorf("upstream received %d requests, want 0", n)
		}
	})
}

func TestRetrySafety(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	t.Run("safe GET is retried after a transient 503", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/retry?key=get-retry", "", nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		var out struct {
			OK   bool `json:"ok"`
			Call int  `json:"call"`
		}
		r.decode(t, &out)
		if !out.OK || out.Call != 2 {
			t.Errorf("upstream payload = %+v, want ok on call 2", out)
		}
		if got := h.upstream.flakyCallsFor("get-retry"); got != 2 {
			t.Errorf("upstream attempts = %d, want 2", got)
		}
	})

	t.Run("safe GET gives up after max_attempts", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/retry?key=always-503&fail_first=9", "", nil)
		// The final upstream response is passed through unchanged.
		if r.Status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 passthrough; body=%s", r.Status, r.Body)
		}
		if got := h.upstream.flakyCallsFor("always-503"); got != 3 {
			t.Errorf("upstream attempts = %d, want 3 (max_attempts)", got)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("Content-Type = %q, want the upstream JSON content type", ct)
		}
		var out struct {
			Error string `json:"error"`
			Call  int    `json:"call"`
		}
		r.decode(t, &out)
		if out.Call != 3 || out.Error == "" {
			t.Errorf("body = %+v, want the upstream 503 body from call 3", out)
		}
	})

	t.Run("POST is never retried", func(t *testing.T) {
		r := h.do(http.MethodPost, "/api/retry?key=post-no-retry", "", nil)
		if r.Status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 passthrough; body=%s", r.Status, r.Body)
		}
		if got := h.upstream.flakyCallsFor("post-no-retry"); got != 1 {
			t.Errorf("upstream attempts = %d, want 1 (unsafe method must not be retried)", got)
		}
	})

	t.Run("access log records the number of attempts", func(t *testing.T) {
		var attempts []any
		for _, entry := range h.requestLogs() {
			if entry["path"] == "/api/retry" && entry["method"] == http.MethodGet {
				attempts = append(attempts, entry["attempts"])
			}
		}
		// Two GET requests: one succeeded on attempt 2, one exhausted 3 attempts.
		if len(attempts) != 2 || attempts[0] != float64(2) || attempts[1] != float64(3) {
			t.Errorf("logged attempts = %v, want [2 3]", attempts)
		}
	})
}

func TestUpstreamTimeout(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	start := time.Now()
	r := h.do(http.MethodGet, "/api/slow?ms=400", "", nil)
	elapsed := time.Since(start)

	errBody := r.expectError(t, http.StatusGatewayTimeout, httpx.CodeUpstreamTimeout)
	if !strings.Contains(errBody.Message, "timeout") {
		t.Errorf("message = %q", errBody.Message)
	}
	if elapsed < 70*time.Millisecond {
		t.Errorf("response returned after %s, before the 80ms route timeout", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("response returned after %s; the 80ms route timeout was not enforced promptly", elapsed)
	}
	if r.Header.Get("X-Request-Id") == "" {
		t.Error("timeout response is missing X-Request-Id")
	}

	// An upstream that answers inside the timeout succeeds and leaves no
	// error code in the access log.
	r = h.do(http.MethodGet, "/api/slow?ms=5", "", nil)
	if r.Status != http.StatusOK {
		t.Fatalf("fast response status = %d, want 200; body=%s", r.Status, r.Body)
	}
	last := h.requestLogs()[len(h.requestLogs())-1]
	if last["error_code"] != nil {
		t.Errorf("successful request logged error_code = %v", last["error_code"])
	}
	var timedOut map[string]any
	for _, entry := range h.requestLogs() {
		if entry["status"] == float64(http.StatusGatewayTimeout) {
			timedOut = entry
		}
	}
	if timedOut == nil || timedOut["error_code"] != httpx.CodeUpstreamTimeout || timedOut["route"] != "slow" {
		t.Errorf("timeout access log = %v", timedOut)
	}
}

func TestUpstreamUnavailable(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	h.upstream.srv.Close()

	// GET is retried on transport errors, then reported as 502.
	r := h.do(http.MethodGet, "/api/echo", "", nil)
	r.expectError(t, http.StatusBadGateway, httpx.CodeUpstreamUnavailable)

	last := h.requestLogs()[len(h.requestLogs())-1]
	if last["error_code"] != httpx.CodeUpstreamUnavailable || last["route"] != "echo" {
		t.Errorf("access log = %v", last)
	}
	// The error envelope is generic and does not leak the upstream address.
	if strings.Contains(string(r.Body), "127.0.0.1") || strings.Contains(string(r.Body), "connect") {
		t.Errorf("error envelope leaks transport details: %s", r.Body)
	}
}

func TestRequestBodyLimits(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	t.Run("body within the limit is forwarded", func(t *testing.T) {
		body := strings.Repeat("a", 16)
		r := h.do(http.MethodPost, "/api/small-req", body, nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if got := h.upstream.lastRequest(t).Body; got != body {
			t.Errorf("upstream body length = %d, want 16", len(got))
		}
	})

	t.Run("known Content-Length over the limit is rejected before reading", func(t *testing.T) {
		before := h.upstream.requestCount()
		r := h.do(http.MethodPost, "/api/small-req", strings.Repeat("b", 17), nil)
		errBody := r.expectError(t, http.StatusRequestEntityTooLarge, httpx.CodePayloadTooLarge)
		if errBody.Details["max_request_body_bytes"] != float64(16) {
			t.Errorf("details = %v, want max_request_body_bytes 16", errBody.Details)
		}
		if n := h.upstream.requestCount(); n != before {
			t.Errorf("upstream received %d requests, want none for an oversized body", n-before)
		}
	})

	t.Run("chunked body over the limit is rejected while reading", func(t *testing.T) {
		before := h.upstream.requestCount()
		// Hide the length so the gateway cannot rely on Content-Length and
		// must enforce the limit with MaxBytesReader.
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write([]byte(strings.Repeat("c", 64)))
			_ = pw.Close()
		}()
		req, err := http.NewRequest(http.MethodPost, h.gateway.URL+"/api/small-req", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = -1
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		r := response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: b}
		errBody := r.expectError(t, http.StatusRequestEntityTooLarge, httpx.CodePayloadTooLarge)
		if errBody.Details["max_request_body_bytes"] != float64(16) {
			t.Errorf("details = %v, want max_request_body_bytes 16", errBody.Details)
		}
		if n := h.upstream.requestCount(); n != before {
			t.Errorf("upstream received %d requests, want none for an oversized chunked body", n-before)
		}
	})
}

func TestResponseBodyLimits(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	t.Run("response within the limit passes", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/small-resp?bytes=100", "", nil)
		if r.Status != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
		}
		if len(r.Body) != 100 {
			t.Errorf("body length = %d, want 100", len(r.Body))
		}
	})

	t.Run("known Content-Length over the limit returns 502", func(t *testing.T) {
		r := h.do(http.MethodGet, "/api/small-resp?bytes=101", "", nil)
		errBody := r.expectError(t, http.StatusBadGateway, httpx.CodeResponseTooLarge)
		if errBody.Details["max_response_body_bytes"] != float64(100) {
			t.Errorf("details = %v, want max_response_body_bytes 100", errBody.Details)
		}
		if strings.Contains(string(r.Body), "xxxxxxxx") {
			t.Error("error response contains upstream body bytes")
		}
	})

	t.Run("chunked response over the limit returns 502", func(t *testing.T) {
		// 60 bytes fits, 120 bytes does not, without any Content-Length.
		ok := h.do(http.MethodGet, "/api/small-resp?bytes=60&chunked=1", "", nil)
		if ok.Status != http.StatusOK || len(ok.Body) != 60 {
			t.Fatalf("chunked response within limit: status = %d, length = %d; want 200 and 60", ok.Status, len(ok.Body))
		}
		r := h.do(http.MethodGet, "/api/small-resp?bytes=120&chunked=1", "", nil)
		r.expectError(t, http.StatusBadGateway, httpx.CodeResponseTooLarge)
	})
}

func TestCircuitBreaker(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	adminToken := h.token("root-admin", "admin")

	// Two consecutive upstream failures reach the threshold of 2 and open it.
	h.upstream.failAll.Store(true)
	for i := 0; i < 2; i++ {
		r := h.do(http.MethodGet, "/api/breaker", "", nil)
		if r.Status != http.StatusInternalServerError {
			t.Fatalf("failure %d status = %d, want the upstream 500 passed through; body=%s", i+1, r.Status, r.Body)
		}
	}
	callsWhenOpen := h.upstream.requestCount()

	// While open, requests are rejected without contacting the upstream.
	r := h.do(http.MethodGet, "/api/breaker", "", nil)
	errBody := r.expectError(t, http.StatusServiceUnavailable, httpx.CodeCircuitOpen)
	if retryAfter := intHeader(t, r, "Retry-After"); retryAfter < 1 {
		t.Errorf("Retry-After = %d, want >= 1", retryAfter)
	}
	// The open timeout is 150ms, so Retry-After rounds up to 1 second.
	if errBody.Details["retry_after_seconds"] != float64(1) {
		t.Errorf("details.retry_after_seconds = %v, want 1", errBody.Details["retry_after_seconds"])
	}
	if n := h.upstream.requestCount(); n != callsWhenOpen {
		t.Errorf("upstream received %d requests while the circuit was open, want none", n-callsWhenOpen)
	}

	// The admin view reports the open circuit.
	_, body := h.adminRoutes(adminToken)
	if got := body.route(t, "breaker").CircuitBreaker.State; got != "open" {
		t.Errorf("admin circuit state = %q, want open", got)
	}

	// After the open timeout a single probe is allowed through; a healthy
	// response closes the circuit again.
	h.upstream.failAll.Store(false)
	time.Sleep(200 * time.Millisecond)
	r = h.do(http.MethodGet, "/api/breaker", "", nil)
	if r.Status != http.StatusOK {
		t.Fatalf("probe status = %d, want 200 after the open timeout; body=%s", r.Status, r.Body)
	}
	_, body = h.adminRoutes(adminToken)
	if got := body.route(t, "breaker").CircuitBreaker.State; got != "closed" {
		t.Errorf("admin circuit state after probe = %q, want closed", got)
	}
	if n := h.upstream.requestCount(); n != callsWhenOpen+1 {
		t.Errorf("upstream received %d requests, want exactly one probe", n-callsWhenOpen)
	}
}

func TestRouteNotFoundAndMethodNotAllowed(t *testing.T) {
	h := newHarness(t, harnessOpts{})

	r := h.do(http.MethodGet, "/api/unknown", "", nil)
	errBody := r.expectError(t, http.StatusNotFound, httpx.CodeRouteNotFound)
	if errBody.Details != nil {
		t.Errorf("404 details = %v, want none", errBody.Details)
	}

	// /api/echo is GET-only; /api/slow is GET-only; /api/orders is GET+POST.
	r = h.do(http.MethodDelete, "/api/slow", "", nil)
	errBody = r.expectError(t, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed)
	if got := r.Header.Get("Allow"); got != "GET" {
		t.Errorf("Allow = %q, want GET", got)
	}
	if got := allowedMethods(t, errBody.Details); len(got) != 1 || got[0] != "GET" {
		t.Errorf("allowed_methods = %v, want [GET]", got)
	}

	r = h.do(http.MethodDelete, "/api/orders", "", nil)
	errBody = r.expectError(t, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed)
	if got := r.Header.Get("Allow"); got != "GET, POST" {
		t.Errorf("Allow = %q, want %q", got, "GET, POST")
	}
	if got := allowedMethods(t, errBody.Details); len(got) != 2 || got[0] != "GET" || got[1] != "POST" {
		t.Errorf("allowed_methods = %v, want [GET POST]", got)
	}

	if n := h.upstream.requestCount(); n != 0 {
		t.Errorf("upstream received %d requests, want 0", n)
	}
}

func TestAccessLogs(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	userToken := h.token("alice", "user")

	// 1. Successful anonymous call with sensitive-looking query parameters.
	r := h.do(http.MethodGet, "/api/echo?access_token="+userToken+"&debug=yes", "", map[string]string{"X-Request-Id": "log-check-0001"})
	if r.Status != http.StatusOK {
		t.Fatalf("echo status = %d, want 200; body=%s", r.Status, r.Body)
	}
	// 2. Successful authenticated call.
	if r := h.do(http.MethodGet, "/api/orders", "", map[string]string{"Authorization": "Bearer " + userToken, "X-Request-Id": "log-check-0002"}); r.Status != http.StatusOK {
		t.Fatalf("orders status = %d, want 200; body=%s", r.Status, r.Body)
	}
	// 3. Unmatched route.
	h.do(http.MethodGet, "/api/unknown?secret=query-secret-value", "", map[string]string{"X-Request-Id": "log-check-0003"})
	// 4. Upstream timeout.
	h.do(http.MethodGet, "/api/slow?ms=300", "", map[string]string{"X-Request-Id": "log-check-0004"})

	// Every log line is valid JSON with a message and level.
	lines := strings.Split(strings.TrimSpace(h.logsText()), "\n")
	if len(h.logEntries()) != len(lines) {
		t.Fatalf("only %d of %d log lines are valid JSON", len(h.logEntries()), len(lines))
	}

	byID := map[string]map[string]any{}
	for _, entry := range h.requestLogs() {
		id, _ := entry["request_id"].(string)
		byID[id] = entry
		for _, key := range []string{"request_id", "method", "path", "route", "status", "duration_ms", "bytes", "client_ip"} {
			if _, ok := entry[key]; !ok {
				t.Errorf("access log %q is missing %q: %v", id, key, entry)
			}
		}
		if level, _ := entry["level"].(string); level != "INFO" && level != "DEBUG" {
			t.Errorf("access log %q level = %v", id, entry["level"])
		}
	}

	echo := byID["log-check-0001"]
	if echo == nil {
		t.Fatal("missing access log for the echo request")
	}
	if echo["msg"] != "request" || echo["method"] != "GET" || echo["path"] != "/api/echo" || echo["route"] != "echo" ||
		echo["status"] != float64(200) || echo["upstream_status"] != float64(200) || echo["attempts"] != float64(1) ||
		echo["client_ip"] != "127.0.0.1" {
		t.Errorf("echo access log = %v", echo)
	}
	if _, hasUser := echo["user_id"]; hasUser {
		t.Errorf("anonymous request logged user_id: %v", echo["user_id"])
	}
	if _, hasErr := echo["error_code"]; hasErr {
		t.Errorf("successful request logged error_code: %v", echo["error_code"])
	}

	orders := byID["log-check-0002"]
	if orders == nil {
		t.Fatal("missing access log for the orders request")
	}
	if orders["route"] != "orders" || orders["user_id"] != "alice" || orders["status"] != float64(200) || orders["path"] != "/api/orders" {
		t.Errorf("orders access log = %v", orders)
	}

	unmatched := byID["log-check-0003"]
	if unmatched == nil {
		t.Fatal("missing access log for the unmatched request")
	}
	if unmatched["route"] != "" || unmatched["status"] != float64(404) || unmatched["error_code"] != httpx.CodeRouteNotFound {
		t.Errorf("unmatched access log = %v", unmatched)
	}

	slow := byID["log-check-0004"]
	if slow == nil {
		t.Fatal("missing access log for the timeout request")
	}
	if slow["route"] != "slow" || slow["status"] != float64(504) || slow["error_code"] != httpx.CodeUpstreamTimeout {
		t.Errorf("timeout access log = %v", slow)
	}
	if _, hasUpstream := slow["upstream_status"]; hasUpstream {
		t.Errorf("timeout access log claims an upstream status: %v", slow["upstream_status"])
	}

	// Query strings and credentials never reach the logs.
	logs := h.logsText()
	for _, secret := range []string{"access_token", "super-secret-query", "query-secret-value", "debug=yes", userToken, "Bearer ", "eyJ"} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain %q, which must never be logged", secret)
		}
	}
}

// TestQueryStringsAreNotLoggedInVerboseMode guards the case where query-string
// logging would be most tempting: an authenticated request with a query.
func TestAuthenticatedQueryStringIsNotLogged(t *testing.T) {
	h := newHarness(t, harnessOpts{})
	token := h.token("alice", "user")
	r := h.do(http.MethodGet, "/api/orders?filter=email%3Dalice%40example.test", "", bearer(token))
	if r.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", r.Status, r.Body)
	}
	// The upstream must receive the query string...
	if got := h.upstream.lastRequest(t).RawQuery; got != "filter=email%3Dalice%40example.test" {
		t.Errorf("upstream RawQuery = %q, want the original query string", got)
	}
	// ...but the gateway logs must not contain it.
	if strings.Contains(h.logsText(), "alice%40example.test") || strings.Contains(h.logsText(), "email=") {
		t.Error("gateway logs contain query-string data")
	}
}
