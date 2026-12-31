package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/auth"
	"github.com/Arshad1996/go-api-gateway/internal/httpx"
	"github.com/Arshad1996/go-api-gateway/internal/resilience"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type outcomeKind int

const (
	outcomeResponse outcomeKind = iota
	outcomeTimeout
	outcomeUnavailable
	outcomeClientGone
	outcomeResponseTooLarge
)

type forwardResult struct {
	kind     outcomeKind
	resp     *http.Response
	body     []byte
	maxBytes int64
}

// NewHTTPClient returns the shared upstream HTTP client. Redirects are passed
// back to the caller instead of followed, and per-request deadlines come from
// the route timeout context. ResponseHeaderTimeout is left to that context so
// each route controls its own deadline.
func NewHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// forward runs the bounded attempt loop for one client request and classifies
// the outcome. Retries happen only for safe, bodyless requests (see
// resilience.SafeToRetry) and transient upstream failures.
func (g *Gateway) forward(ctx context.Context, route *routing.Route, in *http.Request, body []byte, clientIP string, principal *auth.Principal, permit *resilience.Permit, span trace.Span, info *httpx.RequestLog) forwardResult {
	maxAttempts := route.Retry.MaxAttempts
	if !resilience.SafeToRetry(in.Method, len(body) > 0) {
		maxAttempts = 1
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, route.Timeout)
	defer cancel()

	// The breaker outcome is based on the final result of the client request.
	report := func(success bool) {
		if permit == nil {
			return
		}
		switch {
		case success:
			permit.Success()
		case ctx.Err() != nil:
			// The client went away before an upstream outcome was known.
			permit.Neutral()
		default:
			permit.Failure()
		}
	}

	var (
		resp     *http.Response
		lastErr  error
		attempts int
	)
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			if g.tel != nil && g.tel.Retries != nil {
				g.tel.Retries.Add(ctx, 1, metric.WithAttributes(attribute.String("gateway.route", route.ID)))
			}
			delay := resilience.Backoff(route.Retry.BaseBackoff, route.Retry.MaxBackoff, attempt-1)
			if err := g.sleep(timeoutCtx, delay); err != nil {
				break
			}
		}
		attempts = attempt

		req, err := g.newUpstreamRequest(timeoutCtx, route, in, body, clientIP, principal)
		if err != nil {
			lastErr = err
			break
		}
		attemptCtx, attemptSpan := g.tracer.Start(timeoutCtx, "gateway.upstream.attempt",
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(
				attribute.String("http.request.method", in.Method),
				attribute.String("server.address", route.Upstream.URL.Host),
				attribute.Int("gateway.attempt", attempt),
			),
		)
		start := g.now()
		resp, lastErr = g.opts.Client.Do(req.WithContext(attemptCtx))
		elapsed := g.now().Sub(start)

		if lastErr != nil {
			outcome := "transport_error"
			switch {
			case errors.Is(timeoutCtx.Err(), context.DeadlineExceeded):
				outcome = "timeout"
			case ctx.Err() != nil:
				outcome = "client_canceled"
			}
			attemptSpan.SetAttributes(attribute.String("gateway.upstream.outcome", outcome))
			attemptSpan.RecordError(lastErr)
			attemptSpan.SetStatus(codes.Error, outcome)
			attemptSpan.End()
			g.recordUpstream(ctx, route, outcome, 0, elapsed)
			if outcome != "transport_error" {
				break // timeout or cancellation is final; no further attempts
			}
			continue // transport error: retry while attempts remain
		}

		status := resp.StatusCode
		attemptSpan.SetAttributes(
			attribute.Int("http.response.status_code", status),
			attribute.String("gateway.upstream.outcome", upstreamOutcome(status)),
		)
		attemptSpan.End()
		g.recordUpstream(ctx, route, upstreamOutcome(status), status, elapsed)

		if attempt < maxAttempts && resilience.RetryableStatus(status) {
			// Drain a little and close so the connection can be reused.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			resp = nil
			continue
		}
		break
	}

	if info != nil {
		info.Attempts = attempts
	}

	if resp == nil {
		switch {
		case ctx.Err() != nil:
			report(false)
			span.SetStatus(codes.Error, "client canceled")
			return forwardResult{kind: outcomeClientGone}
		case errors.Is(timeoutCtx.Err(), context.DeadlineExceeded):
			report(false)
			span.SetStatus(codes.Error, "upstream timeout")
			g.logger.WarnContext(ctx, "upstream request timed out",
				"route", route.ID, "attempts", attempts, "timeout", route.Timeout.String(),
				"request_id", httpx.RequestIDFromContext(ctx))
			return forwardResult{kind: outcomeTimeout}
		default:
			report(false)
			span.SetStatus(codes.Error, "upstream unavailable")
			g.logger.WarnContext(ctx, "upstream request failed",
				"route", route.ID, "attempts", attempts, "error", safeError(lastErr),
				"request_id", httpx.RequestIDFromContext(ctx))
			return forwardResult{kind: outcomeUnavailable}
		}
	}

	// A response arrived: read the body within the route's response limit and
	// the remaining timeout.
	defer resp.Body.Close()
	limit := route.MaxResponseBodyBytes
	if resp.ContentLength > limit {
		report(resp.StatusCode < 500)
		g.logger.WarnContext(ctx, "upstream response exceeds route limit",
			"route", route.ID, "content_length", resp.ContentLength, "max_response_body_bytes", limit,
			"request_id", httpx.RequestIDFromContext(ctx))
		return forwardResult{kind: outcomeResponseTooLarge, maxBytes: limit}
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		switch {
		case ctx.Err() != nil:
			report(false)
			return forwardResult{kind: outcomeClientGone}
		case errors.Is(timeoutCtx.Err(), context.DeadlineExceeded):
			report(false)
			span.SetStatus(codes.Error, "upstream timeout while reading body")
			g.logger.WarnContext(ctx, "upstream response body timed out",
				"route", route.ID, "attempts", attempts, "request_id", httpx.RequestIDFromContext(ctx))
			return forwardResult{kind: outcomeTimeout}
		default:
			report(false)
			span.SetStatus(codes.Error, "upstream response body failed")
			g.logger.WarnContext(ctx, "reading upstream response body failed",
				"route", route.ID, "attempts", attempts, "error", safeError(err),
				"request_id", httpx.RequestIDFromContext(ctx))
			return forwardResult{kind: outcomeUnavailable}
		}
	}
	if int64(len(respBody)) > limit {
		report(resp.StatusCode < 500)
		g.logger.WarnContext(ctx, "upstream response exceeds route limit",
			"route", route.ID, "max_response_body_bytes", limit,
			"request_id", httpx.RequestIDFromContext(ctx))
		return forwardResult{kind: outcomeResponseTooLarge, maxBytes: limit}
	}

	report(resp.StatusCode < 500)
	span.SetAttributes(
		attribute.Int("http.response.status_code", resp.StatusCode),
		attribute.Int("gateway.attempts", attempts),
	)
	if resp.StatusCode >= 500 {
		span.SetStatus(codes.Error, "upstream returned a server error")
	}
	return forwardResult{kind: outcomeResponse, resp: resp, body: respBody}
}

func upstreamOutcome(status int) string {
	if status >= 500 {
		return "server_error"
	}
	return "success"
}

// safeError returns the error chain without the URL query string, which is not
// part of the error text today but is kept out explicitly for future-proofing:
// *url.Error includes the full URL, so only its underlying cause is reported.
func safeError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}

func (g *Gateway) recordUpstream(ctx context.Context, route *routing.Route, outcome string, status int, elapsed time.Duration) {
	if g.tel == nil {
		return
	}
	if g.tel.UpstreamRequests != nil {
		g.tel.UpstreamRequests.Add(ctx, 1, metric.WithAttributes(
			attribute.String("gateway.route", route.ID),
			attribute.String("gateway.upstream.outcome", outcome),
			attribute.Int("http.response.status_code", status),
		))
	}
	if g.tel.UpstreamDuration != nil {
		g.tel.UpstreamDuration.Record(ctx, elapsed.Seconds(), metric.WithAttributes(
			attribute.String("gateway.route", route.ID),
		))
	}
}

// newUpstreamRequest builds the outbound request for one attempt: rewritten
// path, filtered headers, gateway-owned forwarding headers, identity headers
// when enabled and injected W3C trace context.
func (g *Gateway) newUpstreamRequest(ctx context.Context, route *routing.Route, in *http.Request, body []byte, clientIP string, principal *auth.Principal) (*http.Request, error) {
	target := *route.Upstream.URL

	escaped := in.URL.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	baseEscaped := ""
	if route.Upstream.BasePath != "" {
		baseEscaped = (&url.URL{Path: route.Upstream.BasePath}).EscapedPath()
	}
	joined := escaped
	if route.Upstream.RewritePrefix {
		prefixEscaped := (&url.URL{Path: route.PathPrefix}).EscapedPath()
		rest := strings.TrimPrefix(escaped, prefixEscaped)
		joined = baseEscaped + rest
		if joined == "" {
			joined = "/"
		}
		if !strings.HasPrefix(joined, "/") {
			joined = "/" + joined
		}
	} else if baseEscaped != "" {
		joined = baseEscaped + escaped
	}
	decoded, err := url.PathUnescape(joined)
	if err != nil {
		return nil, fmt.Errorf("resolve upstream path: %w", err)
	}
	target.Path = decoded
	target.RawPath = joined
	target.RawQuery = in.URL.RawQuery

	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	out, err := http.NewRequestWithContext(ctx, in.Method, target.String(), reader)
	if err != nil {
		return nil, err
	}
	out.Header = filterRequestHeaders(in.Header, route.Headers.RemoveRequest)

	// Authorization policy: JWT routes strip the caller's token unless the
	// route explicitly forwards it. Routes without gateway auth pass
	// Authorization through for the upstream to handle.
	if route.Auth.Mode == routing.AuthModeJWT && !route.Auth.ForwardToken {
		out.Header.Del("Authorization")
	}
	// Identity headers are set only when the route enables them and the
	// caller was authenticated by the gateway.
	if route.Auth.Mode == routing.AuthModeJWT && route.Auth.ForwardIdentity && principal != nil {
		out.Header.Set(headerUserID, principal.Subject)
		if len(principal.Roles) > 0 {
			out.Header.Set(headerUserRoles, strings.Join(principal.Roles, ","))
		}
	}

	// Forwarding and correlation headers owned by the gateway.
	if rid := httpx.RequestIDFromContext(ctx); rid != "" {
		out.Header.Set(httpx.RequestIDHeader, rid)
	}
	if clientIP != "" {
		out.Header.Set("X-Forwarded-For", clientIP)
	}
	out.Header.Set("X-Forwarded-Proto", g.forwardedProto(in))
	if in.Host != "" {
		out.Header.Set("X-Forwarded-Host", in.Host)
	}

	// Inject only a fresh W3C traceparent so upstream spans join this trace.
	// Inbound tracestate and baggage are caller-controlled and were stripped
	// by filterRequestHeaders, so they are never propagated.
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		sc = sc.WithTraceState(trace.TraceState{})
		propagation.TraceContext{}.Inject(trace.ContextWithSpanContext(ctx, sc), propagation.HeaderCarrier(out.Header))
	}
	return out, nil
}

func (g *Gateway) forwardedProto(in *http.Request) string {
	if peer := httpx.RemoteIP(in); peer.IsValid() && isTrusted(peer, g.opts.TrustedProxies) {
		if v := strings.ToLower(strings.TrimSpace(in.Header.Get("X-Forwarded-Proto"))); v == "http" || v == "https" {
			return v
		}
	}
	if in.TLS != nil {
		return "https"
	}
	return "http"
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// writeUpstreamResponse copies the upstream response to the client: filtered
// headers, the gateway correlation ID, status and body.
func (g *Gateway) writeUpstreamResponse(w http.ResponseWriter, r *http.Request, info *httpx.RequestLog, route *routing.Route, resp *http.Response, body []byte, span trace.Span) {
	if info != nil {
		info.UpstreamStatus = resp.StatusCode
	}
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	copyResponseHeaders(w.Header(), resp.Header, route.Headers.RemoveResponse, httpx.RequestIDFromContext(r.Context()))
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead || len(body) == 0 {
		return
	}
	if _, err := w.Write(body); err != nil {
		g.logger.DebugContext(r.Context(), "writing response to client failed",
			"route", route.ID, "request_id", httpx.RequestIDFromContext(r.Context()), "error", safeError(err))
	}
}
