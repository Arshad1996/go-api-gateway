package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validEnv() map[string]string {
	return map[string]string{
		"JWT_ISSUER":   "mock-idp",
		"JWT_AUDIENCE": "api-gateway",
		"JWT_JWKS_URL": "http://localhost:9002/.well-known/jwks.json",
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(envMap(validEnv()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.AppEnv != "development" || cfg.LogLevel != slog.LevelInfo {
		t.Errorf("app env/log level = %q/%v", cfg.AppEnv, cfg.LogLevel)
	}
	if cfg.HTTPAddr != DefaultHTTPAddr || cfg.RouteConfigPath != DefaultRouteConfigPath {
		t.Errorf("addr/config = %q/%q", cfg.HTTPAddr, cfg.RouteConfigPath)
	}
	if cfg.ReadTimeout != DefaultReadTimeout || cfg.WriteTimeout != DefaultWriteTimeout || cfg.IdleTimeout != DefaultIdleTimeout || cfg.ShutdownTimeout != DefaultShutdownTimeout {
		t.Errorf("timeouts = %s/%s/%s/%s", cfg.ReadTimeout, cfg.WriteTimeout, cfg.IdleTimeout, cfg.ShutdownTimeout)
	}
	if cfg.Redis.Addr != "" || cfg.Redis.DB != 0 || cfg.Redis.Timeout != DefaultRedisTimeout || cfg.Redis.Password != "" {
		t.Errorf("redis = %+v", cfg.Redis)
	}
	if cfg.RateLimitFallback != ratelimit.FallbackAllow {
		t.Errorf("fallback = %q, want allow", cfg.RateLimitFallback)
	}
	if cfg.JWT.Issuer != "mock-idp" || cfg.JWT.Audience != "api-gateway" || cfg.JWT.RolesClaim != DefaultJWTRolesClaim || cfg.JWT.AdminRole != DefaultJWTAdminRole || cfg.JWT.ClockSkew != DefaultJWTClockSkew {
		t.Errorf("jwt = %+v", cfg.JWT)
	}
	if cfg.OTel.ServiceName != DefaultOTelServiceName || cfg.OTel.OTLPEndpoint != "" || cfg.OTel.TraceSampleRatio != DefaultTraceSampleRatio {
		t.Errorf("otel = %+v", cfg.OTel)
	}
}

func TestLoadOverrides(t *testing.T) {
	env := validEnv()
	env["APP_ENV"] = "production"
	env["LOG_LEVEL"] = "DEBUG"
	env["HTTP_ADDR"] = ":9090"
	env["GATEWAY_CONFIG"] = "/etc/gateway/routes.yaml"
	env["HTTP_READ_TIMEOUT"] = "5s"
	env["HTTP_WRITE_TIMEOUT"] = "30s"
	env["HTTP_IDLE_TIMEOUT"] = "45s"
	env["HTTP_SHUTDOWN_TIMEOUT"] = "20s"
	env["REDIS_ADDR"] = "redis:6379"
	env["REDIS_PASSWORD"] = "s3cret"
	env["REDIS_DB"] = "3"
	env["REDIS_TIMEOUT"] = "2s"
	env["RATE_LIMIT_REDIS_FALLBACK"] = "DENY"
	env["JWT_ISSUER"] = "https://idp.example.test"
	env["JWT_AUDIENCE"] = "gateway"
	env["JWT_JWKS_URL"] = "https://idp.example.test/.well-known/jwks.json"
	env["JWT_ROLES_CLAIM"] = "permissions"
	env["JWT_ADMIN_ROLE"] = "platform-admin"
	env["JWT_CLOCK_SKEW"] = "1m"
	env["OTEL_SERVICE_NAME"] = "edge-gateway"
	env["OTEL_EXPORTER_OTLP_ENDPOINT"] = "http://localhost:4318"
	env["OTEL_TRACE_SAMPLE_RATIO"] = "0.25"
	env["TRUSTED_PROXY_CIDRS"] = "10.0.0.0/8, 192.168.1.10, 2001:db8::/32"

	cfg, err := Load(envMap(env))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.AppEnv != "production" || cfg.LogLevel != slog.LevelDebug || cfg.HTTPAddr != ":9090" || cfg.RouteConfigPath != "/etc/gateway/routes.yaml" {
		t.Errorf("basic fields = %+v", cfg)
	}
	if cfg.ReadTimeout != 5*time.Second || cfg.WriteTimeout != 30*time.Second || cfg.IdleTimeout != 45*time.Second || cfg.ShutdownTimeout != 20*time.Second {
		t.Errorf("timeouts = %s/%s/%s/%s", cfg.ReadTimeout, cfg.WriteTimeout, cfg.IdleTimeout, cfg.ShutdownTimeout)
	}
	if cfg.Redis.Addr != "redis:6379" || cfg.Redis.Password != "s3cret" || cfg.Redis.DB != 3 || cfg.Redis.Timeout != 2*time.Second {
		t.Errorf("redis = %+v", cfg.Redis)
	}
	if cfg.RateLimitFallback != ratelimit.FallbackDeny {
		t.Errorf("fallback = %q, want deny", cfg.RateLimitFallback)
	}
	if cfg.JWT.RolesClaim != "permissions" || cfg.JWT.AdminRole != "platform-admin" || cfg.JWT.ClockSkew != time.Minute {
		t.Errorf("jwt = %+v", cfg.JWT)
	}
	if cfg.OTel.ServiceName != "edge-gateway" || cfg.OTel.OTLPEndpoint != "http://localhost:4318" || cfg.OTel.TraceSampleRatio != 0.25 {
		t.Errorf("otel = %+v", cfg.OTel)
	}
	if len(cfg.TrustedProxies) != 3 {
		t.Fatalf("trusted proxies = %v, want 3 entries", cfg.TrustedProxies)
	}
	if cfg.TrustedProxies[0].String() != "10.0.0.0/8" || cfg.TrustedProxies[1].String() != "192.168.1.10/32" || cfg.TrustedProxies[2].String() != "2001:db8::/32" {
		t.Errorf("trusted proxies = %v", cfg.TrustedProxies)
	}
}

func TestTrustedProxyCIDRs(t *testing.T) {
	env := validEnv()
	env["TRUSTED_PROXY_CIDRS"] = "10.0.0.0/8,,nope,10.0.0.0/33"
	_, err := Load(envMap(env))
	if err == nil {
		t.Fatal("Load() succeeded, want error")
	}
	for _, want := range []string{"empty entry", "not a valid IP or CIDR", "not a valid CIDR"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
	if base, err := Load(envMap(validEnv())); err != nil || len(base.TrustedProxies) != 0 {
		t.Errorf("default trusted proxies = %v, err = %v", base.TrustedProxies, err)
	}
}

func TestLoadErrors(t *testing.T) {
	with := func(key, value string) map[string]string {
		env := validEnv()
		if value == "<delete>" {
			delete(env, key)
		} else {
			env[key] = value
		}
		return env
	}
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing issuer", with("JWT_ISSUER", "<delete>"), "JWT_ISSUER is required"},
		{"missing audience", with("JWT_AUDIENCE", "<delete>"), "JWT_AUDIENCE is required"},
		{"missing jwks url", with("JWT_JWKS_URL", "<delete>"), "JWT_JWKS_URL is required"},
		{"jwks not a url", with("JWT_JWKS_URL", "not a url"), "JWT_JWKS_URL must be an absolute http or https URL"},
		{"jwks file scheme", with("JWT_JWKS_URL", "file:///etc/jwks.json"), "JWT_JWKS_URL must be an absolute http or https URL"},
		{"bad log level", with("LOG_LEVEL", "verbose"), "LOG_LEVEL must be one of"},
		{"bad read timeout", with("HTTP_READ_TIMEOUT", "soon"), "HTTP_READ_TIMEOUT must be a duration"},
		{"negative read timeout", with("HTTP_READ_TIMEOUT", "-1s"), "HTTP_READ_TIMEOUT must be between 0 and"},
		{"zero write timeout", with("HTTP_WRITE_TIMEOUT", "0s"), "HTTP_WRITE_TIMEOUT must be > 0"},
		{"huge idle timeout", with("HTTP_IDLE_TIMEOUT", "11m"), "HTTP_IDLE_TIMEOUT must be between 0 and"},
		{"bad shutdown timeout", with("HTTP_SHUTDOWN_TIMEOUT", "x"), "HTTP_SHUTDOWN_TIMEOUT must be a duration"},
		{"bad redis db", with("REDIS_DB", "16"), "REDIS_DB must be an integer between 0 and 15"},
		{"redis db not a number", with("REDIS_DB", "abc"), "REDIS_DB must be an integer"},
		{"bad redis timeout", with("REDIS_TIMEOUT", "0s"), "REDIS_TIMEOUT must be > 0"},
		{"bad fallback", with("RATE_LIMIT_REDIS_FALLBACK", "maybe"), "RATE_LIMIT_REDIS_FALLBACK must be"},
		{"bad clock skew", with("JWT_CLOCK_SKEW", "10m"), "JWT_CLOCK_SKEW must be <="},
		{"bad sample ratio", with("OTEL_TRACE_SAMPLE_RATIO", "1.5"), "OTEL_TRACE_SAMPLE_RATIO must be a number between 0 and 1"},
		{"sample ratio not a number", with("OTEL_TRACE_SAMPLE_RATIO", "half"), "OTEL_TRACE_SAMPLE_RATIO must be a number"},
		{"bad otlp endpoint", with("OTEL_EXPORTER_OTLP_ENDPOINT", "collector:4318"), "OTEL_EXPORTER_OTLP_ENDPOINT must be an absolute http or https URL"},
	}
	for _, tc := range tests {
		_, err := Load(envMap(tc.env))
		if err == nil {
			t.Errorf("%s: Load() succeeded, want error containing %q", tc.name, tc.want)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want substring %q", tc.name, err.Error(), tc.want)
		}
	}
}

func TestLoadReportsMultipleProblems(t *testing.T) {
	_, err := Load(envMap(map[string]string{"LOG_LEVEL": "loud", "REDIS_DB": "99"}))
	if err == nil {
		t.Fatal("Load() succeeded, want error")
	}
	for _, want := range []string{"JWT_ISSUER is required", "JWT_AUDIENCE is required", "JWT_JWKS_URL is required", "LOG_LEVEL must be one of", "REDIS_DB must be"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
}

func TestValidate(t *testing.T) {
	base, err := Load(envMap(validEnv()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if err := base.Validate(); err != nil {
		t.Errorf("Validate(defaults) = %v, want nil", err)
	}
	bad := base
	bad.ReadTimeout = 2 * time.Minute
	bad.WriteTimeout = time.Minute
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "HTTP_READ_TIMEOUT") {
		t.Errorf("Validate(read > write) = %v, want HTTP_READ_TIMEOUT error", err)
	}
}
