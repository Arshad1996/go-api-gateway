package resilience

import (
	"net/http"
	"time"
)

// SafeToRetry reports whether a request may be retried automatically. Only
// requests with safe methods and no request body are retried: a POST, PUT,
// PATCH or DELETE is never retried because the upstream may have applied it
// even when the response was lost or delayed.
func SafeToRetry(method string, hasBody bool) bool {
	if hasBody {
		return false
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// RetryableStatus reports whether an upstream status code is a transient
// gateway-style failure that is safe to retry for a safe request.
func RetryableStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// Backoff returns the delay before attempt+1 after the given 1-based attempt
// failed: base * 2^(attempt-1), capped at max.
func Backoff(base, max time.Duration, attempt int) time.Duration {
	if base <= 0 {
		return 0
	}
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= max || d > max/2 {
			return max
		}
		d *= 2
	}
	if max > 0 && d > max {
		return max
	}
	return d
}
