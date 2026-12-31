package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestLimiter(t *testing.T) (*miniredis.Miniredis, *RedisLimiter, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	return mr, NewRedisLimiter(client, "test:rl"), client
}

func TestFixedWindowBoundaries(t *testing.T) {
	mr, limiter, _ := newTestLimiter(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	key := "client:orders:203.0.113.10"
	limit := int64(3)
	window := time.Minute

	tests := []struct {
		allowed   bool
		remaining int64
	}{
		{true, 2},
		{true, 1},
		{true, 0},
		{false, 0}, // boundary: the (limit+1)th request is rejected
		{false, 0},
	}
	for i, tc := range tests {
		d, err := limiter.Allow(ctx, key, limit, window, now)
		if err != nil {
			t.Fatalf("request %d: Allow() error = %v", i+1, err)
		}
		if d.Allowed != tc.allowed || d.Remaining != tc.remaining || d.Limit != limit {
			t.Errorf("request %d: Decision = {allowed:%v remaining:%d limit:%d}, want {allowed:%v remaining:%d limit:%d}",
				i+1, d.Allowed, d.Remaining, d.Limit, tc.allowed, tc.remaining, limit)
		}
		if !d.Allowed {
			if d.RetryAfter <= 0 || d.RetryAfter > window {
				t.Errorf("request %d: RetryAfter = %s, want within (0, %s]", i+1, d.RetryAfter, window)
			}
			if !d.ResetAt.After(now) {
				t.Errorf("request %d: ResetAt = %s, want after %s", i+1, d.ResetAt, now)
			}
		}
		mr.FastForward(time.Second)
	}

	// After the window expires the counter resets: 5s elapsed during the
	// loop above, so 56s more crosses the 60s key TTL.
	mr.FastForward(56 * time.Second)
	d, err := limiter.Allow(ctx, key, limit, window, now)
	if err != nil {
		t.Fatalf("Allow() after window error = %v", err)
	}
	if !d.Allowed || d.Remaining != limit-1 {
		t.Errorf("after window: Decision = %+v, want allowed with remaining %d", d, limit-1)
	}
}

func TestKeysAreIsolated(t *testing.T) {
	_, limiter, _ := newTestLimiter(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	for i := 0; i < 2; i++ {
		if d, err := limiter.Allow(ctx, "client:orders:198.51.100.1", 2, time.Minute, now); err != nil || !d.Allowed {
			t.Fatalf("client A request %d = %+v, %v", i+1, d, err)
		}
	}
	if d, _ := limiter.Allow(ctx, "client:orders:198.51.100.1", 2, time.Minute, now); d.Allowed {
		t.Error("client A should be limited")
	}
	if d, err := limiter.Allow(ctx, "client:orders:198.51.100.2", 2, time.Minute, now); err != nil || !d.Allowed || d.Remaining != 1 {
		t.Errorf("client B should have its own bucket: %+v, %v", d, err)
	}
	if d, err := limiter.Allow(ctx, "client:orders:198.51.100.1", 5, time.Minute, now); err != nil || !d.Allowed {
		t.Errorf("different limit config should use a fresh counter: %+v, %v", d, err)
	}
	// Per-route scope is a different key namespace from per-client scope.
	if d, err := limiter.Allow(ctx, "route:orders", 1, time.Minute, now); err != nil || !d.Allowed {
		t.Errorf("route scope = %+v, %v", d, err)
	}
}

func TestWindowIsNotExtendedByLaterRequests(t *testing.T) {
	mr, limiter, _ := newTestLimiter(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	if d, err := limiter.Allow(ctx, "k", 2, time.Minute, now); err != nil || !d.Allowed {
		t.Fatalf("first request = %+v, %v", d, err)
	}
	mr.FastForward(30 * time.Second)
	if d, err := limiter.Allow(ctx, "k", 2, time.Minute, now); err != nil || !d.Allowed {
		t.Fatalf("second request = %+v, %v", d, err)
	}
	mr.FastForward(31 * time.Second) // 61s after the first request
	d, err := limiter.Allow(ctx, "k", 2, time.Minute, now)
	if err != nil || !d.Allowed {
		t.Fatalf("request after window = %+v, %v; the window must not be extended by later requests", d, err)
	}
}

func TestStoreUnavailableReturnsError(t *testing.T) {
	mr, limiter, _ := newTestLimiter(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	mr.Close()

	d, err := limiter.Allow(ctx, "k", 5, time.Minute, time.Now())
	if err == nil {
		t.Fatalf("Allow() with closed Redis = %+v, want error", d)
	}
}

func TestInvalidArguments(t *testing.T) {
	ctx := context.Background()
	nilLimiter := NewRedisLimiter(nil, "")
	if _, err := nilLimiter.Allow(ctx, "k", 1, time.Second, time.Now()); err == nil {
		t.Error("nil client must return error")
	}
	_, limiter, _ := newTestLimiter(t)
	if _, err := limiter.Allow(ctx, "k", 0, time.Second, time.Now()); err == nil {
		t.Error("zero limit must return error")
	}
	if _, err := limiter.Allow(ctx, "k", 1, 0, time.Now()); err == nil {
		t.Error("zero window must return error")
	}
	if _, err := limiter.Allow(ctx, "", 1, time.Second, time.Now()); err == nil {
		t.Error("empty key must return error")
	}
}

func TestParseFallback(t *testing.T) {
	tests := []struct {
		in      string
		want    Fallback
		wantErr bool
	}{
		{"", FallbackAllow, false},
		{"allow", FallbackAllow, false},
		{"ALLOW", FallbackAllow, false},
		{" deny ", FallbackDeny, false},
		{"ignore", "", true},
	}
	for _, tc := range tests {
		got, err := ParseFallback(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("ParseFallback(%q) = (%q, %v), want (%q, err=%v)", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	tests := []struct {
		in   time.Duration
		want int
	}{
		{0, 1},
		{-time.Second, 1},
		{time.Millisecond, 1},
		{time.Second, 1},
		{time.Second + time.Millisecond, 2},
		{59*time.Second + 500*time.Millisecond, 60},
	}
	for _, tc := range tests {
		if got := RetryAfterSeconds(tc.in); got != tc.want {
			t.Errorf("RetryAfterSeconds(%s) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
