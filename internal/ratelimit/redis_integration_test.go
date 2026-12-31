//go:build integration

package ratelimit

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// TestRedisLimiterIntegration exercises the Lua script against a real Redis
// server. It is skipped unless TEST_REDIS_ADDR is set (the CI integration job
// and docker compose provide one).
func TestRedisLimiterIntegration(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set; skipping real Redis integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis at %s is not reachable: %v", addr, err)
	}

	prefix := fmt.Sprintf("gateway-test:%d", time.Now().UnixNano())
	limiter := NewRedisLimiter(client, prefix)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		keys, _ := client.Keys(ctx, prefix+":*").Result()
		if len(keys) > 0 {
			_ = client.Del(ctx, keys...).Err()
		}
	})

	key := "client:orders:203.0.113.7"
	now := time.Now()
	for i := 1; i <= 3; i++ {
		d, err := limiter.Allow(ctx, key, 3, 2*time.Second, now)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if !d.Allowed {
			t.Fatalf("request %d was denied: %+v", i, d)
		}
		if d.Remaining != int64(3-i) {
			t.Errorf("request %d remaining = %d, want %d", i, d.Remaining, 3-i)
		}
	}
	d, err := limiter.Allow(ctx, key, 3, 2*time.Second, now)
	if err != nil {
		t.Fatalf("4th request: %v", err)
	}
	if d.Allowed || d.RetryAfter <= 0 || d.RetryAfter > 2*time.Second {
		t.Fatalf("4th request = %+v, want denied with RetryAfter within the 2s window", d)
	}

	// Wait for the key TTL to expire and confirm the window resets.
	deadline := time.Now().Add(5 * time.Second)
	for {
		d, err := limiter.Allow(ctx, key, 3, 2*time.Second, time.Now())
		if err != nil {
			t.Fatalf("post-window request: %v", err)
		}
		if d.Allowed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("counter did not reset within 5s: %+v", d)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
