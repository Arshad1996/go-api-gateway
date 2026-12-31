// Package httpx holds the HTTP helpers shared by the gateway handlers: the
// JSON error envelope, request IDs, client IP resolution, a status recorder
// and the access-log/recovery/security middleware.
package httpx

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// RequestIDHeader is the correlation header accepted from clients (when it is
// well-formed) and always set on responses.
const RequestIDHeader = "X-Request-ID"

// Stable error codes used in the JSON error envelope.
const (
	CodeBadRequest             = "bad_request"
	CodeRouteNotFound          = "route_not_found"
	CodeMethodNotAllowed       = "method_not_allowed"
	CodeUnauthorized           = "unauthorized"
	CodeForbidden              = "forbidden"
	CodeRateLimited            = "rate_limited"
	CodePayloadTooLarge        = "payload_too_large"
	CodeResponseTooLarge       = "response_too_large"
	CodeUpstreamTimeout        = "upstream_timeout"
	CodeUpstreamUnavailable    = "upstream_unavailable"
	CodeCircuitOpen            = "circuit_open"
	CodeRateLimiterUnavailable = "rate_limiter_unavailable"
	CodeInternal               = "internal_error"
)

// ErrorBody is the stable error object returned by every gateway-generated
// error response.
type ErrorBody struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	Details   map[string]any `json:"details,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
}

// ErrorEnvelope wraps ErrorBody under the "error" key.
type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

// WriteJSON writes a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError writes the stable JSON error envelope. It sets Cache-Control:
// no-store and fills request_id from the request context.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string, details map[string]any) {
	w.Header().Set("Cache-Control", "no-store")
	WriteJSON(w, status, ErrorEnvelope{Error: ErrorBody{
		Code:      code,
		Message:   message,
		Details:   details,
		RequestID: RequestIDFromContext(r.Context()),
	}})
}

type requestIDKey struct{}

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)

// ValidRequestID reports whether s is an acceptable correlation ID: 8-128
// characters from a conservative alphabet so it is safe to reflect and log.
func ValidRequestID(s string) bool {
	return requestIDPattern.MatchString(s)
}

// WithRequestID stores the correlation ID in the context.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestIDFromContext returns the correlation ID or an empty string.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// RequestIDMiddleware assigns a correlation ID per request. A well-formed
// inbound X-Request-ID is preserved; anything else is replaced with a fresh
// UUID so client-controlled data is never reflected.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get(RequestIDHeader))
		if !ValidRequestID(id) {
			id = uuid.NewString()
		}
		r = r.WithContext(WithRequestID(r.Context(), id))
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r)
	})
}

// RequestLog carries per-request details that the proxy fills in and the
// access-log middleware reports.
type RequestLog struct {
	Route          string
	ClientIP       string
	UserID         string
	UpstreamStatus int
	Attempts       int
	ErrorCode      string
}

type requestLogKey struct{}

// WithRequestLog attaches a mutable RequestLog to the context.
func WithRequestLog(ctx context.Context, l *RequestLog) context.Context {
	return context.WithValue(ctx, requestLogKey{}, l)
}

// RequestLogFromContext returns the RequestLog attached by the access-log
// middleware, or nil when the handler runs outside it (for example in a unit
// test).
func RequestLogFromContext(ctx context.Context) *RequestLog {
	l, _ := ctx.Value(requestLogKey{}).(*RequestLog)
	return l
}

// StatusRecorder captures the response status and size while passing calls
// through. Unwrap keeps http.ResponseController working.
type StatusRecorder struct {
	http.ResponseWriter
	Status int
	Bytes  int64
}

// WriteHeader records the first status code sent.
func (s *StatusRecorder) WriteHeader(code int) {
	if s.Status == 0 {
		s.Status = code
		s.ResponseWriter.WriteHeader(code)
	}
}

// Write records the first implicit 200 and counts body bytes.
func (s *StatusRecorder) Write(b []byte) (int, error) {
	if s.Status == 0 {
		s.Status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.Bytes += int64(n)
	return n, err
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (s *StatusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// RemoteIP returns the IP address of the TCP peer without the port.
func RemoteIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// ClientIP resolves the caller address. Without trusted proxies the TCP peer
// address is used and X-Forwarded-For is ignored. When the TCP peer is inside
// a trusted proxy CIDR, X-Forwarded-For is walked from right to left and the
// first address outside the trusted ranges is returned, so client-supplied
// entries further left cannot spoof identity.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	cur := RemoteIP(r)
	if !cur.IsValid() || len(trusted) == 0 || !isTrusted(cur, trusted) {
		return cur
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, ok := parseHop(hops[i])
		if !ok {
			break
		}
		cur = addr
		if !isTrusted(cur, trusted) {
			break
		}
	}
	return cur
}

// ClientIPString returns ClientIP as a string, or "" when it cannot be
// determined.
func ClientIPString(r *http.Request, trusted []netip.Prefix) string {
	addr := ClientIP(r, trusted)
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func parseHop(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap(), true
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
