package server_test

// Shared end-to-end harness: a synthetic upstream, the mock identity provider,
// a miniredis-backed rate limiter, and the real server handler behind
// httptest.Server.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/auth"
	"github.com/Arshad1996/go-api-gateway/internal/config"
	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/mockidp"
	"github.com/Arshad1996/go-api-gateway/internal/observability"
	"github.com/Arshad1996/go-api-gateway/internal/proxy"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"github.com/Arshad1996/go-api-gateway/internal/server"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	testIssuer    = "test-idp"
	testAudience  = "test-gateway"
	testAdminRole = "admin"
)

// testRoutesYAML is the route table used by the end-to-end tests. %[1]s is the
// upstream base URL.
const testRoutesYAML = `version: 1
routes:
  - id: echo
    description: Echo upstream without gateway authentication
    match:
      path_prefix: /api/echo
      methods: [GET, POST, PUT, PATCH, DELETE]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    headers:
      remove_request: [X-Remove-Me]
      remove_response: [X-Debug-Header]
    timeout: 2s
  - id: orders
    match:
      path_prefix: /api/orders
      methods: [GET, POST]
    upstream:
      url: %[1]s/orders-api
      rewrite_prefix: true
    auth:
      mode: jwt
      required_roles: [user, admin]
      forward_identity: true
    timeout: 2s
  - id: orders-token
    match:
      path_prefix: /api/orders-token
      methods: [GET]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    auth:
      mode: jwt
      forward_token: true
    timeout: 2s
  - id: admin-echo
    match:
      path_prefix: /api/admin-echo
      methods: [GET]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    auth:
      mode: jwt
      required_roles: [platform-admin]
      forward_identity: true
    timeout: 2s
  - id: limited-client
    match:
      path_prefix: /api/limited-client
      methods: [GET]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    rate_limit:
      per_client: {requests: 2, window: 1m}
    timeout: 2s
  - id: limited-route
    match:
      path_prefix: /api/limited-route
      methods: [GET]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    rate_limit:
      per_route: {requests: 3, window: 1m}
    timeout: 2s
  - id: limited-both
    match:
      path_prefix: /api/limited-both
      methods: [GET]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    rate_limit:
      per_route: {requests: 2, window: 1m}
      per_client: {requests: 5, window: 1m}
    timeout: 2s
  - id: retry
    match:
      path_prefix: /api/retry
      methods: [GET, POST]
    upstream:
      url: %[1]s/flaky
      rewrite_prefix: true
    retry: {max_attempts: 3, base_backoff: 1ms, max_backoff: 5ms}
    timeout: 2s
  - id: slow
    match:
      path_prefix: /api/slow
      methods: [GET]
    upstream:
      url: %[1]s/slow
      rewrite_prefix: true
    timeout: 80ms
  - id: breaker
    match:
      path_prefix: /api/breaker
      methods: [GET]
    upstream:
      url: %[1]s/maybe-fail
      rewrite_prefix: true
    circuit_breaker: {enabled: true, failure_threshold: 2, open_timeout: 150ms, half_open_max_requests: 1}
    timeout: 2s
  - id: small-req
    match:
      path_prefix: /api/small-req
      methods: [POST]
    upstream:
      url: %[1]s/echo
      rewrite_prefix: true
    max_request_body_bytes: 16
    timeout: 2s
  - id: small-resp
    match:
      path_prefix: /api/small-resp
      methods: [GET]
    upstream:
      url: %[1]s/large
      rewrite_prefix: true
    max_response_body_bytes: 100
    timeout: 2s
`

const testRouteCount = 12

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type recordedRequest struct {
	Method   string
	Path     string
	RawQuery string
	Header   http.Header
	Body     string
}

// testUpstream is a deterministic upstream with recording, noisy response
// headers and endpoints for every failure mode the gateway handles.
type testUpstream struct {
	srv        *httptest.Server
	mu         sync.Mutex
	requests   []recordedRequest
	flakyCalls map[string]int
	failAll    atomic.Bool
}

func newTestUpstream(t *testing.T) *testUpstream {
	t.Helper()
	u := &testUpstream{flakyCalls: make(map[string]int)}
	u.srv = httptest.NewServer(http.HandlerFunc(u.handle))
	t.Cleanup(u.srv.Close)
	return u
}

type echoPayload struct {
	Method    string              `json:"method"`
	Path      string              `json:"path"`
	Query     map[string][]string `json:"query,omitempty"`
	Headers   http.Header         `json:"headers"`
	Body      string              `json:"body,omitempty"`
	RequestID string              `json:"request_id"`
	UserID    string              `json:"user_id,omitempty"`
	UserRoles string              `json:"user_roles,omitempty"`
}

func writeUpstreamJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func queryInt(r *http.Request, name string, def int) int {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

func (u *testUpstream) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	u.mu.Lock()
	u.requests = append(u.requests, recordedRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Header: r.Header.Clone(), Body: string(body),
	})
	u.mu.Unlock()

	// Noise that the gateway must strip, plus headers it must keep.
	w.Header().Set("Server", "test-upstream/1.0")
	w.Header().Set("X-Powered-By", "test-upstream")
	w.Header().Set("X-Debug-Header", "debug-internal")
	w.Header().Set("X-Keep-Header", "keep")
	w.Header().Set("X-Request-Id", "upstream-generated-id")

	switch {
	case r.URL.Path == "/echo" || strings.HasPrefix(r.URL.Path, "/echo/"):
		writeUpstreamJSON(w, http.StatusOK, echoPayload{
			Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Headers: r.Header.Clone(), Body: string(body),
			RequestID: r.Header.Get("X-Request-Id"), UserID: r.Header.Get("X-User-Id"), UserRoles: r.Header.Get("X-User-Roles"),
		})
	case r.URL.Path == "/orders-api" && r.Method == http.MethodGet:
		writeUpstreamJSON(w, http.StatusOK, map[string]any{
			"service": "test-upstream", "path": r.URL.Path,
			"user_id": r.Header.Get("X-User-Id"), "user_roles": r.Header.Get("X-User-Roles"),
			"authorization": r.Header.Get("Authorization"),
			"orders":        []map[string]any{{"id": "ord-demo-1001", "status": "processing"}},
		})
	case r.URL.Path == "/orders-api" && r.Method == http.MethodPost:
		writeUpstreamJSON(w, http.StatusCreated, map[string]any{
			"service": "test-upstream", "id": "ord-demo-new", "body_bytes": len(body), "path": r.URL.Path,
		})
	case r.URL.Path == "/flaky":
		key := r.URL.Query().Get("key")
		if key == "" {
			key = "default"
		}
		failFirst := queryInt(r, "fail_first", 1)
		u.mu.Lock()
		u.flakyCalls[key]++
		call := u.flakyCalls[key]
		u.mu.Unlock()
		if call <= failFirst {
			writeUpstreamJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "synthetic temporary failure", "call": call})
			return
		}
		writeUpstreamJSON(w, http.StatusOK, map[string]any{"ok": true, "call": call})
	case r.URL.Path == "/slow":
		ms := queryInt(r, "ms", 500)
		timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			writeUpstreamJSON(w, http.StatusOK, map[string]any{"delayed_ms": ms})
		case <-r.Context().Done():
			// The gateway gave up waiting.
		}
	case r.URL.Path == "/maybe-fail":
		if u.failAll.Load() {
			writeUpstreamJSON(w, http.StatusInternalServerError, map[string]any{"error": "synthetic failure"})
			return
		}
		writeUpstreamJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.URL.Path == "/fail":
		writeUpstreamJSON(w, http.StatusInternalServerError, map[string]any{"error": "synthetic failure"})
	case r.URL.Path == "/large":
		n := queryInt(r, "bytes", 1000)
		if n < 0 {
			n = 0
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if r.URL.Query().Get("chunked") == "1" {
			// Flush before the first byte so net/http uses chunked encoding
			// and the gateway cannot rely on Content-Length.
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			if flusher != nil {
				flusher.Flush()
			}
			for remaining := n; remaining > 0; {
				size := min(37, remaining)
				if _, err := w.Write(bytes.Repeat([]byte("x"), size)); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				remaining -= size
			}
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), n))
	default:
		writeUpstreamJSON(w, http.StatusNotFound, map[string]any{"error": "no such upstream endpoint", "path": r.URL.Path})
	}
}

func (u *testUpstream) allRequests() []recordedRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]recordedRequest(nil), u.requests...)
}

func (u *testUpstream) lastRequest(t *testing.T) recordedRequest {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		t.Fatal("upstream received no requests")
	}
	return u.requests[len(u.requests)-1]
}

func (u *testUpstream) requestCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func (u *testUpstream) flakyCallsFor(key string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.flakyCalls[key]
}

type harnessOpts struct {
	noRedis     bool
	fallback    ratelimit.Fallback
	adminRole   string
	trusted     []netip.Prefix
	extraRoutes func(upstreamURL string) string
}

type harness struct {
	t        *testing.T
	upstream *testUpstream
	idp      *httptest.Server
	gateway  *httptest.Server
	logs     *syncBuffer
	redis    *miniredis.Miniredis // nil when opts.noRedis
	jwksDown atomic.Bool
	cfg      config.Config
	client   *http.Client
}

func newHarness(t *testing.T, opts harnessOpts) *harness {
	t.Helper()
	if opts.fallback == "" {
		opts.fallback = ratelimit.FallbackAllow
	}
	if opts.adminRole == "" {
		opts.adminRole = testAdminRole
	}

	h := &harness{t: t, upstream: newTestUpstream(t), logs: &syncBuffer{}}

	idpCore, err := mockidp.New(mockidp.Config{Issuer: testIssuer, Audience: testAudience, TokenTTL: 10 * time.Minute})
	if err != nil {
		t.Fatalf("mockidp.New: %v", err)
	}
	h.idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.jwksDown.Load() && r.URL.Path == "/.well-known/jwks.json" {
			http.Error(w, "simulated JWKS outage", http.StatusServiceUnavailable)
			return
		}
		idpCore.Handler().ServeHTTP(w, r)
	}))
	t.Cleanup(h.idp.Close)

	extra := ""
	if opts.extraRoutes != nil {
		extra = opts.extraRoutes(h.upstream.srv.URL)
	}
	routes, err := routing.Parse([]byte(fmt.Sprintf(testRoutesYAML, h.upstream.srv.URL) + extra))
	if err != nil {
		t.Fatalf("routing.Parse: %v", err)
	}

	logger := slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	tel, err := observability.Setup(ctx, observability.Options{ServiceName: "gateway-test"}, logger)
	if err != nil {
		t.Fatalf("observability.Setup: %v", err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })
	// The default SDK provider samples parented spans, so a sampled inbound
	// traceparent is continued and injected into the upstream request.
	tp := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tel.Tracer = tp.Tracer("gateway-test")

	jwksURL := h.idp.URL + "/.well-known/jwks.json"
	h.cfg = config.Config{
		AppEnv:            "test",
		RouteConfigPath:   "in-memory",
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		ShutdownTimeout:   15 * time.Second,
		RateLimitFallback: opts.fallback,
		TrustedProxies:    opts.trusted,
		JWT: config.JWTConfig{
			Issuer: testIssuer, Audience: testAudience, JWKSURL: jwksURL,
			RolesClaim: "roles", AdminRole: opts.adminRole, ClockSkew: 30 * time.Second,
		},
		OTel: config.OTelConfig{ServiceName: "gateway-test", TraceSampleRatio: 1},
	}

	verifier, err := auth.New(ctx, auth.Config{
		Issuer: testIssuer, Audience: testAudience, JWKSURL: jwksURL,
		RolesClaim: "roles", Leeway: 30 * time.Second, Logger: logger,
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}

	var (
		limiter        ratelimit.Limiter
		redisForChecks redis.UniversalClient
	)
	if !opts.noRedis {
		h.redis = miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{
			Addr: h.redis.Addr(), MaxRetries: -1,
			DialTimeout: 500 * time.Millisecond, ReadTimeout: 500 * time.Millisecond, WriteTimeout: 500 * time.Millisecond,
		})
		t.Cleanup(func() { _ = client.Close() })
		limiter = ratelimit.NewRedisLimiter(client, "gateway:test")
		redisForChecks = client
	}

	gw, err := proxy.New(proxy.Options{
		Routes: routes, Client: proxy.NewHTTPClient(), Verifier: verifier, Limiter: limiter,
		Fallback: opts.fallback, AdminRole: opts.adminRole, TrustedProxies: opts.trusted,
		Logger: logger, Telemetry: tel,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	srv, err := server.New(server.Options{
		Config: h.cfg, Routes: routes, Verifier: verifier, Gateway: gw, Telemetry: tel,
		RedisClient: redisForChecks, Logger: logger,
		JWKSClient: &http.Client{Timeout: 2 * time.Second}, RedisPingTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	h.gateway = httptest.NewServer(srv.Handler())
	t.Cleanup(h.gateway.Close)
	h.client = &http.Client{Timeout: 10 * time.Second}
	return h
}

// response is a fully read HTTP response.
type response struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r response) envelope(t *testing.T) httpx.ErrorBody {
	t.Helper()
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("error response Content-Type = %q, want application/json; body=%s", ct, r.Body)
	}
	var env httpx.ErrorEnvelope
	if err := json.Unmarshal(r.Body, &env); err != nil {
		t.Fatalf("decode error envelope: %v; body=%s", err, r.Body)
	}
	if env.Error.Code == "" || env.Error.Message == "" {
		t.Fatalf("error envelope missing code/message: %+v", env.Error)
	}
	return env.Error
}

func (r response) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode response body: %v; body=%s", err, r.Body)
	}
}

// expectError asserts the status and stable error code of a gateway error.
func (r response) expectError(t *testing.T, wantStatus int, wantCode string) httpx.ErrorBody {
	t.Helper()
	if r.Status != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", r.Status, wantStatus, r.Body)
	}
	errBody := r.envelope(t)
	if errBody.Code != wantCode {
		t.Errorf("error code = %q, want %q; message=%q", errBody.Code, wantCode, errBody.Message)
	}
	return errBody
}

func (h *harness) do(method, path, body string, headers map[string]string) response {
	h.t.Helper()
	return h.doWith(h.client, method, path, body, headers)
}

func (h *harness) doWith(client *http.Client, method, path, body string, headers map[string]string) response {
	h.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, h.gateway.URL+path, reader)
	if err != nil {
		h.t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatalf("read response body: %v", err)
	}
	return response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: b}
}

// token requests a demo access token from the mock identity provider.
func (h *harness) token(sub string, roles ...string) string {
	h.t.Helper()
	if roles == nil {
		roles = []string{"user"}
	}
	payload, err := json.Marshal(map[string]any{"sub": sub, "roles": roles})
	if err != nil {
		h.t.Fatalf("marshal token request: %v", err)
	}
	resp, err := http.Post(h.idp.URL+"/token", "application/json", bytes.NewReader(payload))
	if err != nil {
		h.t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("POST /token status = %d: %s", resp.StatusCode, b)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		h.t.Fatalf("decode token response: %v", err)
	}
	if out.Token == "" {
		h.t.Fatal("mock identity provider returned an empty token")
	}
	return out.Token
}

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// logsText returns everything written to the harness logger.
func (h *harness) logsText() string { return h.logs.String() }

// logEntries parses the JSON log lines emitted so far.
func (h *harness) logEntries() []map[string]any {
	var out []map[string]any
	dec := json.NewDecoder(strings.NewReader(h.logsText()))
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			break
		}
		out = append(out, m)
	}
	return out
}

// requestLogs returns the access-log entries ("msg":"request").
func (h *harness) requestLogs() []map[string]any {
	var out []map[string]any
	for _, m := range h.logEntries() {
		if m["msg"] == "request" {
			out = append(out, m)
		}
	}
	return out
}
