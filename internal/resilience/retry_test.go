package resilience

import (
	"net/http"
	"testing"
	"time"
)

func TestSafeToRetry(t *testing.T) {
	tests := []struct {
		method  string
		hasBody bool
		want    bool
	}{
		{http.MethodGet, false, true},
		{http.MethodHead, false, true},
		{http.MethodOptions, false, true},
		{http.MethodGet, true, false},
		{http.MethodPost, false, false},
		{http.MethodPost, true, false},
		{http.MethodPut, false, false},
		{http.MethodPatch, false, false},
		{http.MethodDelete, false, false},
	}
	for _, tt := range tests {
		if got := SafeToRetry(tt.method, tt.hasBody); got != tt.want {
			t.Errorf("SafeToRetry(%s, body=%v) = %v, want %v", tt.method, tt.hasBody, got, tt.want)
		}
	}
}

func TestRetryableStatus(t *testing.T) {
	for _, code := range []int{500, 501, 502, 503, 504, 200, 400, 429} {
		want := code == 502 || code == 503 || code == 504
		if got := RetryableStatus(code); got != want {
			t.Errorf("RetryableStatus(%d) = %v, want %v", code, got, want)
		}
	}
}

func TestBackoff(t *testing.T) {
	base, max := 50*time.Millisecond, 300*time.Millisecond
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{1, 50 * time.Millisecond},
		{2, 100 * time.Millisecond},
		{3, 200 * time.Millisecond},
		{4, 300 * time.Millisecond},
		{10, 300 * time.Millisecond},
	}
	for _, tt := range tests {
		if got := Backoff(base, max, tt.attempt); got != tt.want {
			t.Errorf("Backoff(attempt=%d) = %s, want %s", tt.attempt, got, tt.want)
		}
	}
	if got := Backoff(0, max, 1); got != 0 {
		t.Errorf("Backoff with zero base = %s, want 0", got)
	}
}
