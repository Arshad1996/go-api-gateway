// Package server wires the gateway's HTTP surface: operational endpoints
// (/healthz, /readyz, /metrics, /admin/routes) and the proxied routes.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/auth"
	"github.com/Arshad1996/go-api-gateway/internal/config"
	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/observability"
	"github.com/Arshad1996/go-api-gateway/internal/proxy"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
	"github.com/Arshad1996/go-api-gateway/internal/resilience"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"github.com/redis/go-redis/v9"
)

// Options are the dependencies of the gateway HTTP server.
type Options struct {
	Config           config.Config
	Routes           *routing.Config
	Verifier         *auth.Verifier
	Gateway          *proxy.Gateway
	Telemetry        *observability.Telemetry
	RedisClient      redis.UniversalClient // nil when Redis is not configured
	Logger           *slog.Logger
	JWKSClient       *http.Client // defaults to a client with a 2s timeout
	RedisPingTimeout time.Duration
}

// Server owns the HTTP handler and lifecycle.
type Server struct {
	opts    Options
	logger  *slog.Logger
	handler http.Handler
}

// New validates the dependencies and builds the handler chain.
func New(opts Options) (*Server, error) {
	if opts.Routes == nil || opts.Verifier == nil || opts.Gateway == nil {
		return nil, errors.New("server: routes, verifier and gateway are required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.JWKSClient == nil {
		opts.JWKSClient = &http.Client{Timeout: 2 * time.Second}
	}
	if opts.RedisPingTimeout <= 0 {
		opts.RedisPingTimeout = 2 * time.Second
	}
	s := &Server{opts: opts, logger: opts.Logger}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) buildHandler() http.Handler {
	var tel *observability.Telemetry
	if s.opts.Telemetry != nil {
		tel = s.opts.Telemetry
	}
	var h http.Handler = http.HandlerFunc(s.dispatch)
	h = httpx.SecurityHeaders(h)
	h = httpx.Recoverer(s.logger)(h)
	h = httpx.AccessLog(s.logger, tel)(h)
	h = httpx.RequestIDMiddleware(h)
	return h
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/healthz":
		s.onlyGet(w, r, s.handleHealth)
	case path == "/readyz":
		s.onlyGet(w, r, s.handleReady)
	case path == "/metrics":
		s.onlyGet(w, r, s.handleMetrics)
	case path == "/admin/routes":
		s.handleAdminRoutes(w, r)
	case path == "/admin" || strings.HasPrefix(path, "/admin/"):
		s.fail(w, r, http.StatusNotFound, httpx.CodeRouteNotFound, "no route matches this path", nil)
	default:
		s.opts.Gateway.ServeHTTP(w, r)
	}
}

func (s *Server) onlyGet(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.fail(w, r, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed, "method not allowed for this endpoint", map[string]any{"allowed_methods": []string{http.MethodGet}})
		return
	}
	next(w, r)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, code, message string, details map[string]any) {
	if info := httpx.RequestLogFromContext(r.Context()); info != nil {
		info.ErrorCode = code
	}
	httpx.WriteError(w, r, status, code, message, details)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.opts.Telemetry == nil || s.opts.Telemetry.Prometheus == nil {
		s.fail(w, r, http.StatusServiceUnavailable, httpx.CodeInternal, "metrics are not configured", nil)
		return
	}
	s.opts.Telemetry.Prometheus.ServeHTTP(w, r)
}

// ReadyCheck is the readiness result of one dependency.
type ReadyCheck struct {
	OK       bool   `json:"ok"`
	Critical bool   `json:"critical"`
	Detail   string `json:"detail"`
}

// ReadyResponse is the body of GET /readyz.
type ReadyResponse struct {
	Status string                `json:"status"`
	Checks map[string]ReadyCheck `json:"checks"`
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	checks := map[string]ReadyCheck{
		"config": {OK: true, Critical: true, Detail: "loaded"},
	}
	checks["jwks"] = s.checkJWKS(ctx)
	if s.opts.Routes.NeedsRateLimiter() {
		checks["redis"] = s.checkRedis(ctx)
	}

	ready := true
	for _, c := range checks {
		if c.Critical && !c.OK {
			ready = false
		}
	}
	status := "ready"
	code := http.StatusOK
	if !ready {
		status = "not_ready"
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, code, ReadyResponse{Status: status, Checks: checks})
}

func (s *Server) checkJWKS(ctx context.Context) ReadyCheck {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.opts.Config.JWT.JWKSURL, nil)
	if err != nil {
		return ReadyCheck{OK: false, Critical: true, Detail: "invalid JWKS URL"}
	}
	resp, err := s.opts.JWKSClient.Do(req)
	if err != nil {
		return ReadyCheck{OK: false, Critical: true, Detail: "unreachable"}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return ReadyCheck{OK: false, Critical: true, Detail: "unexpected status"}
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil || len(doc.Keys) == 0 {
		return ReadyCheck{OK: false, Critical: true, Detail: "no usable keys"}
	}
	return ReadyCheck{OK: true, Critical: true, Detail: "reachable"}
}

func (s *Server) checkRedis(ctx context.Context) ReadyCheck {
	critical := s.opts.Config.RateLimitFallback != ratelimit.FallbackAllow
	if s.opts.RedisClient == nil {
		return ReadyCheck{OK: false, Critical: critical, Detail: "not configured"}
	}
	pingCtx, cancel := context.WithTimeout(ctx, s.opts.RedisPingTimeout)
	defer cancel()
	if err := s.opts.RedisClient.Ping(pingCtx).Err(); err != nil {
		return ReadyCheck{OK: false, Critical: critical, Detail: "unavailable"}
	}
	return ReadyCheck{OK: true, Critical: critical, Detail: "ok"}
}

// adminRoute is the admin representation of one configured route.
type adminRoute struct {
	ID                   string         `json:"id"`
	Description          string         `json:"description,omitempty"`
	PathPrefix           string         `json:"path_prefix"`
	Methods              []string       `json:"methods"`
	UpstreamURL          string         `json:"upstream_url"`
	AuthMode             string         `json:"auth_mode"`
	RequiredRoles        []string       `json:"required_roles,omitempty"`
	ForwardToken         bool           `json:"forward_token"`
	ForwardIdentity      bool           `json:"forward_identity"`
	Timeout              string         `json:"timeout"`
	MaxRequestBodyBytes  int64          `json:"max_request_body_bytes"`
	MaxResponseBodyBytes int64          `json:"max_response_body_bytes"`
	Retry                adminRetry     `json:"retry"`
	CircuitBreaker       adminBreaker   `json:"circuit_breaker"`
	RateLimit            adminRateLimit `json:"rate_limit"`
	Headers              adminHeaders   `json:"headers"`
}

type adminRetry struct {
	MaxAttempts int    `json:"max_attempts"`
	BaseBackoff string `json:"base_backoff"`
	MaxBackoff  string `json:"max_backoff"`
}

type adminBreaker struct {
	Enabled             bool   `json:"enabled"`
	FailureThreshold    int    `json:"failure_threshold"`
	OpenTimeout         string `json:"open_timeout"`
	HalfOpenMaxRequests int    `json:"half_open_max_requests"`
	State               string `json:"state,omitempty"`
}

type adminLimit struct {
	Requests int64  `json:"requests"`
	Window   string `json:"window"`
}

type adminRateLimit struct {
	PerClient *adminLimit `json:"per_client,omitempty"`
	PerRoute  *adminLimit `json:"per_route,omitempty"`
}

type adminHeaders struct {
	RemoveRequest  []string `json:"remove_request"`
	RemoveResponse []string `json:"remove_response"`
}

type adminRoutesResponse struct {
	ConfigVersion   int          `json:"config_version"`
	DynamicMutation bool         `json:"dynamic_mutation"`
	Routes          []adminRoute `json:"routes"`
}

func (s *Server) handleAdminRoutes(w http.ResponseWriter, r *http.Request) {
	// Every method requires an authenticated administrator.
	token, err := auth.BearerToken(r.Header.Get("Authorization"))
	if err != nil {
		s.adminAuthFailure(w, r, err)
		return
	}
	principal, err := s.opts.Verifier.Verify(r.Context(), token)
	if err != nil {
		s.adminAuthFailure(w, r, err)
		return
	}
	if info := httpx.RequestLogFromContext(r.Context()); info != nil {
		info.UserID = principal.Subject
	}
	if !principal.HasRole(s.opts.Gateway.AdminRole()) {
		s.fail(w, r, http.StatusForbidden, httpx.CodeForbidden, "admin role is required for this endpoint", nil)
		return
	}

	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.fail(w, r, http.StatusMethodNotAllowed, httpx.CodeMethodNotAllowed,
			"dynamic route mutation is not implemented; routes are configured in the route file and loaded at startup",
			map[string]any{"allowed_methods": []string{http.MethodGet}})
		return
	}

	resp := adminRoutesResponse{ConfigVersion: s.opts.Routes.Version, DynamicMutation: false}
	for i := range s.opts.Routes.Routes {
		resp.Routes = append(resp.Routes, s.describeRoute(&s.opts.Routes.Routes[i]))
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (s *Server) adminAuthFailure(w http.ResponseWriter, r *http.Request, err error) {
	message := "invalid or expired Bearer token"
	if errors.Is(err, auth.ErrMissingToken) {
		message = "missing Bearer token"
	}
	s.logger.WarnContext(r.Context(), "admin authentication failed",
		"path", r.URL.Path, "request_id", httpx.RequestIDFromContext(r.Context()), "error", err.Error())
	w.Header().Set("WWW-Authenticate", `Bearer realm="gateway-admin"`)
	s.fail(w, r, http.StatusUnauthorized, httpx.CodeUnauthorized, message, nil)
}

func (s *Server) describeRoute(rt *routing.Route) adminRoute {
	out := adminRoute{
		ID:                   rt.ID,
		Description:          rt.Description,
		PathPrefix:           rt.PathPrefix,
		Methods:              rt.Methods,
		UpstreamURL:          rt.Upstream.RawURL,
		AuthMode:             rt.Auth.Mode,
		RequiredRoles:        rt.Auth.RequiredRoles,
		ForwardToken:         rt.Auth.ForwardToken,
		ForwardIdentity:      rt.Auth.ForwardIdentity,
		Timeout:              rt.Timeout.String(),
		MaxRequestBodyBytes:  rt.MaxRequestBodyBytes,
		MaxResponseBodyBytes: rt.MaxResponseBodyBytes,
		Retry: adminRetry{
			MaxAttempts: rt.Retry.MaxAttempts,
			BaseBackoff: rt.Retry.BaseBackoff.String(),
			MaxBackoff:  rt.Retry.MaxBackoff.String(),
		},
		CircuitBreaker: adminBreaker{
			Enabled:             rt.Breaker.Enabled,
			FailureThreshold:    rt.Breaker.FailureThreshold,
			OpenTimeout:         rt.Breaker.OpenTimeout.String(),
			HalfOpenMaxRequests: rt.Breaker.HalfOpenMaxRequests,
		},
		Headers: adminHeaders{
			RemoveRequest:  rt.Headers.RemoveRequest,
			RemoveResponse: rt.Headers.RemoveResponse,
		},
	}
	if out.Methods == nil {
		out.Methods = []string{}
	}
	if rt.Breaker.Enabled {
		if state, ok := s.opts.Gateway.CircuitState(rt.ID); ok {
			out.CircuitBreaker.State = state.String()
			if state == resilience.StateClosed {
				out.CircuitBreaker.State = "closed"
			}
		}
	}
	if rt.RateLimit.PerClient != nil {
		out.RateLimit.PerClient = &adminLimit{Requests: rt.RateLimit.PerClient.Requests, Window: rt.RateLimit.PerClient.Window.String()}
	}
	if rt.RateLimit.PerRoute != nil {
		out.RateLimit.PerRoute = &adminLimit{Requests: rt.RateLimit.PerRoute.Requests, Window: rt.RateLimit.PerRoute.Window.String()}
	}
	return out
}

// Run listens on the configured address and serves until ctx is canceled, then
// shuts down gracefully within HTTP_SHUTDOWN_TIMEOUT.
func (s *Server) Run(ctx context.Context) error {
	cfg := s.opts.Config
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           s.handler,
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", srv.Addr, err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	s.logger.Info("gateway listening", "addr", ln.Addr().String(), "routes", len(s.opts.Routes.Routes), "env", cfg.AppEnv)

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		<-errCh
		s.logger.Info("gateway stopped")
		return nil
	}
}
