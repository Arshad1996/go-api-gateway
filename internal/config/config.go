// Package config loads and validates the gateway's environment variables.
// Every setting has a safe default except the JWT settings, which must be
// provided explicitly.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
)

// RedisConfig configures the optional Redis rate limit store.
type RedisConfig struct {
	// Addr is host:port. Empty disables Redis; routes with rate limits then
	// follow the fallback policy.
	Addr     string
	Password string
	DB       int
	Timeout  time.Duration
}

// JWTConfig configures access token verification.
type JWTConfig struct {
	Issuer     string
	Audience   string
	JWKSURL    string
	RolesClaim string
	AdminRole  string
	ClockSkew  time.Duration
}

// OTelConfig configures tracing and the Prometheus metrics endpoint.
type OTelConfig struct {
	ServiceName      string
	OTLPEndpoint     string
	TraceSampleRatio float64
}

// Config is the validated gateway configuration.
type Config struct {
	AppEnv          string
	LogLevel        slog.Level
	HTTPAddr        string
	RouteConfigPath string

	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration

	Redis             RedisConfig
	RateLimitFallback ratelimit.Fallback
	TrustedProxies    []netip.Prefix
	JWT               JWTConfig
	OTel              OTelConfig
}

// Limits for environment values.
const (
	DefaultHTTPAddr         = ":8080"
	DefaultRouteConfigPath  = "config/routes.yaml"
	DefaultReadTimeout      = 15 * time.Second
	DefaultWriteTimeout     = 60 * time.Second
	DefaultIdleTimeout      = 60 * time.Second
	DefaultShutdownTimeout  = 15 * time.Second
	DefaultRedisTimeout     = time.Second
	DefaultJWTRolesClaim    = "roles"
	DefaultJWTAdminRole     = "admin"
	DefaultJWTClockSkew     = 30 * time.Second
	DefaultOTelServiceName  = "go-api-gateway"
	DefaultTraceSampleRatio = 1.0
	MaxTimeout              = 10 * time.Minute
	MaxJWTClockSkew         = 5 * time.Minute
)

// LoadFromEnv loads the configuration from the process environment.
func LoadFromEnv() (Config, error) {
	return Load(os.Getenv)
}

// Load loads and validates the configuration using the supplied lookup
// function. All problems are reported together.
func Load(getenv func(string) string) (Config, error) {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	str := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	duration := func(key string, def time.Duration) time.Duration {
		raw := strings.TrimSpace(getenv(key))
		if raw == "" {
			return def
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			add("%s must be a duration such as 5s or 1m (got %q)", key, raw)
			return def
		}
		if d < 0 || d > MaxTimeout {
			add("%s must be between 0 and %s (got %s)", key, MaxTimeout, d)
			return def
		}
		return d
	}
	positive := func(name string, d time.Duration) time.Duration {
		if d <= 0 {
			add("%s must be > 0", name)
		}
		return d
	}

	cfg := Config{
		AppEnv:          str("APP_ENV", "development"),
		HTTPAddr:        str("HTTP_ADDR", DefaultHTTPAddr),
		RouteConfigPath: str("GATEWAY_CONFIG", DefaultRouteConfigPath),
		ReadTimeout:     positive("HTTP_READ_TIMEOUT", duration("HTTP_READ_TIMEOUT", DefaultReadTimeout)),
		WriteTimeout:    positive("HTTP_WRITE_TIMEOUT", duration("HTTP_WRITE_TIMEOUT", DefaultWriteTimeout)),
		IdleTimeout:     positive("HTTP_IDLE_TIMEOUT", duration("HTTP_IDLE_TIMEOUT", DefaultIdleTimeout)),
		ShutdownTimeout: positive("HTTP_SHUTDOWN_TIMEOUT", duration("HTTP_SHUTDOWN_TIMEOUT", DefaultShutdownTimeout)),
	}

	switch lvl := strings.ToLower(str("LOG_LEVEL", "info")); lvl {
	case "debug":
		cfg.LogLevel = slog.LevelDebug
	case "info":
		cfg.LogLevel = slog.LevelInfo
	case "warn":
		cfg.LogLevel = slog.LevelWarn
	case "error":
		cfg.LogLevel = slog.LevelError
	default:
		add("LOG_LEVEL must be one of debug, info, warn, error (got %q)", lvl)
	}

	cfg.Redis = RedisConfig{
		Addr:     str("REDIS_ADDR", ""),
		Password: getenv("REDIS_PASSWORD"),
		Timeout:  positive("REDIS_TIMEOUT", duration("REDIS_TIMEOUT", DefaultRedisTimeout)),
	}
	if raw := strings.TrimSpace(getenv("REDIS_DB")); raw != "" {
		db, err := strconv.Atoi(raw)
		if err != nil || db < 0 || db > 15 {
			add("REDIS_DB must be an integer between 0 and 15 (got %q)", raw)
		} else {
			cfg.Redis.DB = db
		}
	}

	fallback, err := ratelimit.ParseFallback(getenv("RATE_LIMIT_REDIS_FALLBACK"))
	if err != nil {
		add("%s", err.Error())
	} else {
		cfg.RateLimitFallback = fallback
	}

	// TRUSTED_PROXY_CIDRS lists proxies whose X-Forwarded-For is trusted for
	// client IP resolution (and therefore per-client rate limits). Empty means
	// the TCP peer address is used and X-Forwarded-For is ignored.
	if raw := strings.TrimSpace(getenv("TRUSTED_PROXY_CIDRS")); raw != "" {
		for _, entry := range strings.Split(raw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				add("TRUSTED_PROXY_CIDRS contains an empty entry")
				continue
			}
			if strings.Contains(entry, "/") {
				prefix, err := netip.ParsePrefix(entry)
				if err != nil {
					add("TRUSTED_PROXY_CIDRS entry %q is not a valid CIDR", entry)
					continue
				}
				cfg.TrustedProxies = append(cfg.TrustedProxies, prefix.Masked())
				continue
			}
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				add("TRUSTED_PROXY_CIDRS entry %q is not a valid IP or CIDR", entry)
				continue
			}
			addr = addr.Unmap()
			cfg.TrustedProxies = append(cfg.TrustedProxies, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	cfg.JWT = JWTConfig{
		Issuer:     str("JWT_ISSUER", ""),
		Audience:   str("JWT_AUDIENCE", ""),
		JWKSURL:    str("JWT_JWKS_URL", ""),
		RolesClaim: str("JWT_ROLES_CLAIM", DefaultJWTRolesClaim),
		AdminRole:  str("JWT_ADMIN_ROLE", DefaultJWTAdminRole),
		ClockSkew:  duration("JWT_CLOCK_SKEW", DefaultJWTClockSkew),
	}
	if cfg.JWT.Issuer == "" {
		add("JWT_ISSUER is required")
	}
	if cfg.JWT.Audience == "" {
		add("JWT_AUDIENCE is required")
	}
	if cfg.JWT.JWKSURL == "" {
		add("JWT_JWKS_URL is required")
	} else if u, err := url.Parse(cfg.JWT.JWKSURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("JWT_JWKS_URL must be an absolute http or https URL (got %q)", cfg.JWT.JWKSURL)
	}
	if cfg.JWT.ClockSkew > MaxJWTClockSkew {
		add("JWT_CLOCK_SKEW must be <= %s (got %s)", MaxJWTClockSkew, cfg.JWT.ClockSkew)
	}

	cfg.OTel = OTelConfig{
		ServiceName:      str("OTEL_SERVICE_NAME", DefaultOTelServiceName),
		OTLPEndpoint:     str("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		TraceSampleRatio: DefaultTraceSampleRatio,
	}
	if raw := strings.TrimSpace(getenv("OTEL_TRACE_SAMPLE_RATIO")); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || ratio < 0 || ratio > 1 {
			add("OTEL_TRACE_SAMPLE_RATIO must be a number between 0 and 1 (got %q)", raw)
		} else {
			cfg.OTel.TraceSampleRatio = ratio
		}
	}
	if cfg.OTel.OTLPEndpoint != "" {
		u, err := url.Parse(cfg.OTel.OTLPEndpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("OTEL_EXPORTER_OTLP_ENDPOINT must be an absolute http or https URL (got %q)", cfg.OTel.OTLPEndpoint)
		}
	}

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

// Validate checks invariants that span several settings.
func (c Config) Validate() error {
	var problems []string
	if c.WriteTimeout > 0 && c.ReadTimeout > 0 && c.ReadTimeout > c.WriteTimeout {
		problems = append(problems, "HTTP_READ_TIMEOUT must not exceed HTTP_WRITE_TIMEOUT")
	}
	if c.JWT.ClockSkew < 0 || c.JWT.ClockSkew > MaxJWTClockSkew {
		problems = append(problems, fmt.Sprintf("JWT_CLOCK_SKEW must be between 0 and %s", MaxJWTClockSkew))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}
