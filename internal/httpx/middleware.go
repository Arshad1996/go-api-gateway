package httpx

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/observability"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// SecurityHeaders sets conservative response headers that are safe for JSON
// API responses. Proxied responses may override them with their own values.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// Recoverer converts a panic in a downstream handler into a logged 500 with
// the JSON error envelope instead of a dropped connection.
func Recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec, ok := w.(*StatusRecorder)
			if !ok {
				rec = &StatusRecorder{ResponseWriter: w}
			}
			defer func() {
				rv := recover()
				if rv == nil {
					return
				}
				if rv == http.ErrAbortHandler {
					panic(rv)
				}
				logger.Error("panic recovered",
					"panic", fmt.Sprint(rv),
					"method", r.Method,
					"path", r.URL.Path,
					"request_id", RequestIDFromContext(r.Context()),
					"stack", string(debug.Stack()),
				)
				if rec.Status == 0 {
					WriteError(rec, r, http.StatusInternalServerError, CodeInternal, "internal server error", nil)
				}
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// AccessLog logs one structured line per request and records the HTTP request
// metrics. Query strings are never logged because they may carry tokens or
// personal data.
func AccessLog(logger *slog.Logger, tel *observability.Telemetry) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &StatusRecorder{ResponseWriter: w}
			info := &RequestLog{ClientIP: RemoteIP(r).String()}
			ctx := WithRequestLog(r.Context(), info)
			r = r.WithContext(ctx)

			next.ServeHTTP(rec, r)

			duration := time.Since(start)
			status := rec.Status
			if status == 0 {
				status = http.StatusOK
			}
			route := info.Route
			if route == "" {
				route = "unmatched"
			}

			if tel != nil {
				requestAttrs := metric.WithAttributes(
					attribute.String("http.request.method", r.Method),
					attribute.String("gateway.route", route),
					attribute.Int("http.response.status_code", status),
				)
				if tel.HTTPRequests != nil {
					tel.HTTPRequests.Add(ctx, 1, requestAttrs)
				}
				if tel.HTTPDuration != nil {
					tel.HTTPDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
						attribute.String("http.request.method", r.Method),
						attribute.String("gateway.route", route),
					))
				}
			}

			level := slog.LevelInfo
			switch r.URL.Path {
			case "/healthz", "/readyz", "/metrics":
				level = slog.LevelDebug
			}
			attrs := []any{
				"request_id", RequestIDFromContext(ctx),
				"method", r.Method,
				"path", r.URL.Path,
				"route", info.Route,
				"status", status,
				"duration_ms", float64(duration.Microseconds()) / 1000.0,
				"bytes", rec.Bytes,
				"client_ip", info.ClientIP,
			}
			if info.UserID != "" {
				attrs = append(attrs, "user_id", info.UserID)
			}
			if info.UpstreamStatus != 0 {
				attrs = append(attrs, "upstream_status", info.UpstreamStatus)
			}
			if info.Attempts > 0 {
				attrs = append(attrs, "attempts", info.Attempts)
			}
			if info.ErrorCode != "" {
				attrs = append(attrs, "error_code", info.ErrorCode)
			}
			logger.Log(ctx, level, "request", attrs...)
		})
	}
}
