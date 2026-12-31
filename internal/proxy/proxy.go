// Package proxy implements the gateway request pipeline: route matching,
// JWT authentication, rate limiting, circuit breaking and bounded forwarding
// to the configured upstream.
package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/auth"
	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/observability"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
	"github.com/Arshad1996/go-api-gateway/internal/resilience"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Options configures a Gateway.
type Options struct {
	Routes         *routing.Config
	Client         *http.Client
	Verifier       *auth.Verifier
	Limiter        ratelimit.Limiter // nil when Redis is not configured
	Fallback       ratelimit.Fallback
	AdminRole      string // role required by /admin/routes; defaults to "admin"
	TrustedProxies []netip.Prefix
	Logger         *slog.Logger
	Telemetry      *observability.Telemetry
	Now            func() time.Time
	Sleep          func(ctx context.Context, d time.Duration) error
}

// Gateway is the HTTP handler for configured routes. Operational endpoints
// (/healthz, /readyz, /admin/routes, /metrics) are served by the server mux in
// front of it.
type Gateway struct {
	opts     Options
	logger   *slog.Logger
	tel      *observability.Telemetry
	tracer   trace.Tracer
	breakers map[string]*resilience.Breaker
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
}

// New builds a Gateway and its per-route circuit breakers.
func New(opts Options) (*Gateway, error) {
	if opts.Routes == nil {
		return nil, errors.New("proxy: routes config is required")
	}
	if opts.Client == nil {
		return nil, errors.New("proxy: HTTP client is required")
	}
	if opts.Verifier == nil {
		return nil, errors.New("proxy: JWT verifier is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Fallback == "" {
		opts.Fallback = ratelimit.FallbackAllow
	}
	if opts.AdminRole == "" {
		opts.AdminRole = defaultAdminRole
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Sleep == nil {
		opts.Sleep = sleepContext
	}

	g := &Gateway{
		opts:     opts,
		logger:   opts.Logger,
		tel:      opts.Telemetry,
		breakers: make(map[string]*resilience.Breaker),
		now:      opts.Now,
		sleep:    opts.Sleep,
	}
	if opts.Telemetry != nil && opts.Telemetry.Tracer != nil {
		g.tracer = opts.Telemetry.Tracer
	} else {
		g.tracer = otel.Tracer("gateway")
	}
	for i := range opts.Routes.Routes {
		route := &opts.Routes.Routes[i]
		if !route.Breaker.Enabled {
			continue
		}
		g.breakers[route.ID] = resilience.NewBreaker(resilience.Config{
			FailureThreshold:    route.Breaker.FailureThreshold,
			OpenTimeout:         route.Breaker.OpenTimeout,
			HalfOpenMaxRequests: route.Breaker.HalfOpenMaxRequests,
			Now:                 g.now,
		})
	}
	return g, nil
}

// CircuitState returns the current state of a route's circuit breaker for
// the admin view. It returns resilience.StateClosed for routes without a
// breaker.
const defaultAdminRole = "admin"

// AdminRole returns the role required for /admin/routes. A route can require
// this role by listing it in auth.required_roles; the endpoint always checks
// the configured admin role. It is exported for the server's admin handler.
func (g *Gateway) AdminRole() string { return g.opts.AdminRole }

func (g *Gateway) CircuitState(routeID string) (resilience.State, bool) {
	b, ok := g.breakers[routeID]
	if !ok {
		return resilience.StateClosed, false
	}
	return b.State(), true
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ServeHTTP routes the request and applies the route pipeline.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	info := httpx.RequestLogFromContext(r.Context())
	clientIP := httpx.ClientIPString(r, g.opts.TrustedProxies)
	if info != nil && clientIP != "" {
		info.ClientIP = clientIP
	}

	match := g.opts.Routes.Match(r.Method, r.URL.Path)
	switch match.Status {
	case routing.MatchNoRoute:
		g.fail(w, r, info, http.StatusNotFound, httpx.CodeRouteNotFound, "no route matches this path", nil, nil)
		return
	case routing.MatchMethodNotAllowed:
		w.Header().Set("Allow", strings.Join(match.AllowedMethods, ", "))
		g.fail(w, r, info, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed,
			"method not allowed for this path", map[string]any{"allowed_methods": match.AllowedMethods}, nil)
		return
	}
	route := match.Route
	if info != nil {
		info.Route = route.ID
	}
	// The service contract reserves /admin/* for the gateway's own admin
	// endpoints, so a configured route can never shadow them.
	if r.URL.Path == "/admin" || strings.HasPrefix(r.URL.Path, "/admin/") {
		g.fail(w, r, info, http.StatusNotFound, httpx.CodeRouteNotFound, "no route matches this path", nil, nil)
		return
	}

	// Continue an inbound W3C trace, then start the gateway's server span.
	ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	ctx, span := g.tracer.Start(ctx, "gateway.request",
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("http.request.method", r.Method),
			attribute.String("url.path", r.URL.Path),
			attribute.String("gateway.route", route.ID),
			attribute.String("server.address", route.Upstream.URL.Host),
		),
	)
	defer span.End()
	r = r.WithContext(ctx)

	// 1. Authentication.
	var principal *auth.Principal
	if route.Auth.Mode == routing.AuthModeJWT {
		token, err := auth.BearerToken(r.Header.Get("Authorization"))
		if err != nil {
			g.unauthorized(w, r, info, span, route, err)
			return
		}
		p, err := g.opts.Verifier.Verify(ctx, token)
		if err != nil {
			g.unauthorized(w, r, info, span, route, err)
			return
		}
		if !p.HasAnyRole(route.Auth.RequiredRoles) {
			span.SetAttributes(attribute.String("gateway.error_code", httpx.CodeForbidden))
			g.fail(w, r, info, http.StatusForbidden, httpx.CodeForbidden, "token does not grant a role required for this route", nil, span)
			return
		}
		principal = &p
		ctx = auth.WithPrincipal(ctx, p)
		r = r.WithContext(ctx)
		if info != nil {
			info.UserID = p.Subject
		}
		span.SetAttributes(attribute.String("enduser.id", p.Subject))
	}

	// 2. Rate limits: the per-route bucket is checked before the per-client
	// bucket so a route-wide limit does not consume client quota when denied.
	if route.RateLimit.PerRoute != nil {
		if g.rateLimited(ctx, w, r, info, route, "per_route", "route:"+route.ID, route.RateLimit.PerRoute, span) {
			return
		}
	}
	if route.RateLimit.PerClient != nil {
		if g.rateLimited(ctx, w, r, info, route, "per_client", "client:"+route.ID+":"+clientIP, route.RateLimit.PerClient, span) {
			return
		}
	}

	// 3. Circuit breaker: one permit per client request covers all attempts.
	var permit *resilience.Permit
	if b, ok := g.breakers[route.ID]; ok {
		p, retryAfter := b.Acquire()
		if p == nil {
			seconds := ratelimit.RetryAfterSeconds(retryAfter)
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			if g.tel != nil && g.tel.CircuitOpen != nil {
				g.tel.CircuitOpen.Add(ctx, 1, metric.WithAttributes(attribute.String("gateway.route", route.ID)))
			}
			g.failDetails(w, r, info, http.StatusServiceUnavailable, httpx.CodeCircuitOpen,
				"upstream circuit breaker is open; retry later",
				map[string]any{"retry_after_seconds": seconds}, span)
			return
		}
		permit = p
	}

	// 4. Read the request body within the route limit.
	body, ok := g.readRequestBody(w, r, info, route, span)
	if !ok {
		if permit != nil {
			permit.Neutral()
		}
		return
	}

	// 5. Forward with bounded retries and classify the result.
	out := g.forward(ctx, route, r, body, clientIP, principal, permit, span, info)
	switch out.kind {
	case outcomeResponse:
		g.writeUpstreamResponse(w, r, info, route, out.resp, out.body, span)
	case outcomeTimeout:
		g.fail(w, r, info, http.StatusGatewayTimeout, httpx.CodeUpstreamTimeout, "upstream did not respond within the route timeout", nil, span)
	case outcomeUnavailable:
		g.fail(w, r, info, http.StatusBadGateway, httpx.CodeUpstreamUnavailable, "upstream service is unavailable", nil, span)
	case outcomeResponseTooLarge:
		g.failDetails(w, r, info, http.StatusBadGateway, httpx.CodeResponseTooLarge,
			"upstream response exceeds the route limit", map[string]any{"max_response_body_bytes": out.maxBytes}, span)
	case outcomeClientGone:
		// The caller went away; there is nobody to write a response to.
		g.logger.DebugContext(ctx, "client canceled request before an upstream response was written",
			"route", route.ID, "request_id", httpx.RequestIDFromContext(ctx))
	}
}

func (g *Gateway) unauthorized(w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, span trace.Span, route *routing.Route, err error) {
	message := "invalid or expired Bearer token"
	if errors.Is(err, auth.ErrMissingToken) {
		message = "missing Bearer token"
	}
	g.logger.WarnContext(r.Context(), "jwt authentication failed",
		"route", route.ID,
		"request_id", httpx.RequestIDFromContext(r.Context()),
		"error", err.Error(),
	)
	span.SetAttributes(attribute.String("gateway.error_code", httpx.CodeUnauthorized))
	w.Header().Set("WWW-Authenticate", `Bearer realm="gateway"`)
	g.fail(w, r, info, http.StatusUnauthorized, httpx.CodeUnauthorized, message, nil, span)
}

var errNoRateLimitStore = errors.New("rate limit store is not configured")

func (g *Gateway) rateLimited(ctx context.Context, w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, route *routing.Route, scope, key string, limit *routing.Limit, span trace.Span) bool {
	var (
		d   ratelimit.Decision
		err error
	)
	if g.opts.Limiter == nil {
		err = errNoRateLimitStore
	} else {
		d, err = g.opts.Limiter.Allow(ctx, key, limit.Requests, limit.Window, g.now())
	}
	if err != nil {
		g.logger.WarnContext(ctx, "rate limit store unavailable",
			"route", route.ID, "scope", scope, "fallback", string(g.opts.Fallback),
			"request_id", httpx.RequestIDFromContext(ctx), "error", err.Error())
		if g.opts.Fallback == ratelimit.FallbackDeny {
			g.fail(w, r, info, http.StatusServiceUnavailable, httpx.CodeRateLimiterUnavailable,
				"rate limiter is unavailable; request rejected by the fail-closed fallback policy", nil, span)
			return true
		}
		return false
	}
	w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(d.Limit, 10))
	w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(d.Remaining, 10))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(d.ResetAt.Unix(), 10))
	if d.Allowed {
		return false
	}
	seconds := ratelimit.RetryAfterSeconds(d.RetryAfter)
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	if g.tel != nil && g.tel.RateLimited != nil {
		g.tel.RateLimited.Add(ctx, 1, metric.WithAttributes(
			attribute.String("gateway.route", route.ID),
			attribute.String("gateway.rate_limit.scope", scope),
		))
	}
	g.failDetails(w, r, info, http.StatusTooManyRequests, httpx.CodeRateLimited, "rate limit exceeded",
		map[string]any{"scope": scope, "limit": d.Limit, "retry_after_seconds": seconds}, span)
	return true
}

func (g *Gateway) readRequestBody(w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, route *routing.Route, span trace.Span) ([]byte, bool) {
	limit := route.MaxRequestBodyBytes
	if r.ContentLength > limit {
		g.failDetails(w, r, info, http.StatusRequestEntityTooLarge, httpx.CodePayloadTooLarge,
			"request body exceeds the route limit", map[string]any{"max_request_body_bytes": limit}, span)
		return nil, false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	reader := http.MaxBytesReader(w, r.Body, limit)
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			g.failDetails(w, r, info, http.StatusRequestEntityTooLarge, httpx.CodePayloadTooLarge,
				"request body exceeds the route limit", map[string]any{"max_request_body_bytes": limit}, span)
			return nil, false
		}
		if r.Context().Err() != nil {
			return nil, false
		}
		g.fail(w, r, info, http.StatusBadRequest, httpx.CodeBadRequest, "could not read request body", nil, span)
		return nil, false
	}
	return body, true
}

// fail writes an error envelope and records the error code for logs and spans.
func (g *Gateway) fail(w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, status int, code, message string, details map[string]any, span trace.Span) {
	g.failDetails(w, r, info, status, code, message, details, span)
}

func (g *Gateway) failDetails(w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, status int, code, message string, details map[string]any, span trace.Span) {
	if info != nil {
		info.ErrorCode = code
	}
	if span != nil {
		span.SetAttributes(attribute.String("gateway.error_code", code))
	}
	httpx.WriteError(w, r, status, code, message, details)
}
