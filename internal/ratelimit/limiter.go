// Package ratelimit implements fixed-window rate limits backed by Redis.
//
// When Redis is unreachable the gateway applies the configured fallback
// policy: "allow" fails open (the request proceeds, degraded) and "deny" fails
// closed with 503 rate_limiter_unavailable.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Fallback is the policy applied when the rate limit store is unavailable.
type Fallback string

const (
	// FallbackAllow fails open: requests proceed without rate limiting.
	FallbackAllow Fallback = "allow"
	// FallbackDeny fails closed: requests are rejected with 503.
	FallbackDeny Fallback = "deny"
)

// ParseFallback validates a fallback policy value.
func ParseFallback(s string) (Fallback, error) {
	switch Fallback(strings.ToLower(strings.TrimSpace(s))) {
	case FallbackAllow, "":
		return FallbackAllow, nil
	case FallbackDeny:
		return FallbackDeny, nil
	default:
		return "", fmt.Errorf("RATE_LIMIT_REDIS_FALLBACK must be %q or %q", FallbackAllow, FallbackDeny)
	}
}

// Decision is the result of one rate limit check.
type Decision struct {
	Allowed    bool
	Limit      int64
	Remaining  int64
	RetryAfter time.Duration
	ResetAt    time.Time
}

// Limiter checks one fixed-window counter.
type Limiter interface {
	// Allow records one request for key and reports whether it is within
	// limit requests per window. It returns an error only when the backing
	// store could not be reached; the caller applies the fallback policy.
	Allow(ctx context.Context, key string, limit int64, window time.Duration, now time.Time) (Decision, error)
}

var incrScript = redis.NewScript(`
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
`)

// RedisLimiter stores fixed-window counters in Redis. The window starts with
// the first request and is never extended by later requests in the same
// window. Counters expire automatically when the window ends.
type RedisLimiter struct {
	client redis.UniversalClient
	prefix string
}

// NewRedisLimiter creates a limiter using the given Redis client. prefix
// namespaces all keys so several gateways can share one Redis instance.
func NewRedisLimiter(client redis.UniversalClient, prefix string) *RedisLimiter {
	if prefix == "" {
		prefix = "gateway:rl"
	}
	return &RedisLimiter{client: client, prefix: prefix}
}

// Allow implements Limiter.
func (l *RedisLimiter) Allow(ctx context.Context, key string, limit int64, window time.Duration, now time.Time) (Decision, error) {
	if l.client == nil {
		return Decision{}, errors.New("rate limit store is not configured")
	}
	if limit < 1 || window <= 0 {
		return Decision{}, errors.New("invalid rate limit")
	}
	if key == "" {
		return Decision{}, errors.New("empty rate limit key")
	}
	// Including the window length in the key means a configuration change
	// starts fresh counters instead of reusing old TTLs.
	fullKey := fmt.Sprintf("%s:%s:%d", l.prefix, key, window.Milliseconds())
	res, err := incrScript.Run(ctx, l.client, []string{fullKey}, window.Milliseconds()).Int64Slice()
	if err != nil {
		return Decision{}, fmt.Errorf("rate limit store: %w", err)
	}
	if len(res) != 2 {
		return Decision{}, fmt.Errorf("rate limit store: unexpected script reply length %d", len(res))
	}
	count, ttlMS := res[0], res[1]
	if ttlMS <= 0 {
		ttlMS = window.Milliseconds()
	}
	retryAfter := time.Duration(ttlMS) * time.Millisecond
	return Decision{
		Allowed:    count <= limit,
		Limit:      limit,
		Remaining:  max(0, limit-count),
		RetryAfter: retryAfter,
		ResetAt:    now.Add(retryAfter),
	}, nil
}

// RetryAfterSeconds converts a duration into the integer seconds sent in the
// Retry-After header, rounding up and never returning less than 1 for a
// positive duration.
func RetryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	s := int((d + time.Second - 1) / time.Second)
	if s < 1 {
		return 1
	}
	return s
}
