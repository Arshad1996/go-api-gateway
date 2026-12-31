// Command gateway is the config-driven API gateway.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/auth"
	"github.com/Arshad1996/go-api-gateway/internal/config"
	"github.com/Arshad1996/go-api-gateway/internal/observability"
	"github.com/Arshad1996/go-api-gateway/internal/proxy"
	"github.com/Arshad1996/go-api-gateway/internal/ratelimit"
	"github.com/Arshad1996/go-api-gateway/internal/routing"
	"github.com/Arshad1996/go-api-gateway/internal/server"
	"github.com/redis/go-redis/v9"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "gateway: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	routes, err := routing.Load(cfg.RouteConfigPath)
	if err != nil {
		return err
	}

	tel, err := observability.Setup(ctx, observability.Options{
		ServiceName:      cfg.OTel.ServiceName,
		OTLPEndpoint:     cfg.OTel.OTLPEndpoint,
		TraceSampleRatio: cfg.OTel.TraceSampleRatio,
	}, logger)
	if err != nil {
		return fmt.Errorf("setup telemetry: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := tel.Shutdown(shutdownCtx); err != nil {
			logger.Warn("telemetry shutdown failed", "error", err.Error())
		}
	}()

	verifier, err := auth.New(ctx, auth.Config{
		Issuer:     cfg.JWT.Issuer,
		Audience:   cfg.JWT.Audience,
		JWKSURL:    cfg.JWT.JWKSURL,
		RolesClaim: cfg.JWT.RolesClaim,
		Leeway:     cfg.JWT.ClockSkew,
		Logger:     logger,
	})
	if err != nil {
		return fmt.Errorf("setup authentication: %w", err)
	}

	var (
		redisClient    *redis.Client
		redisForChecks redis.UniversalClient
		limiter        ratelimit.Limiter
	)
	if cfg.Redis.Addr != "" {
		redisClient = redis.NewClient(&redis.Options{
			Addr:         cfg.Redis.Addr,
			Password:     cfg.Redis.Password,
			DB:           cfg.Redis.DB,
			DialTimeout:  cfg.Redis.Timeout,
			ReadTimeout:  cfg.Redis.Timeout,
			WriteTimeout: cfg.Redis.Timeout,
			// Fail fast so the configured fallback policy applies promptly
			// instead of blocking requests on client-side retries.
			MaxRetries: -1,
		})
		defer func() { _ = redisClient.Close() }()
		redisForChecks = redisClient

		pingCtx, cancel := context.WithTimeout(ctx, cfg.Redis.Timeout)
		if err := redisClient.Ping(pingCtx).Err(); err != nil {
			logger.Warn("redis is not reachable at startup; rate limits follow the fallback policy until it recovers",
				"error", err.Error(), "fallback", string(cfg.RateLimitFallback))
		}
		cancel()
		limiter = ratelimit.NewRedisLimiter(redisClient, "gateway:rl")
	} else if routes.NeedsRateLimiter() {
		logger.Warn("rate limits are configured but REDIS_ADDR is empty; the fallback policy applies",
			"fallback", string(cfg.RateLimitFallback))
	}

	gateway, err := proxy.New(proxy.Options{
		Routes:         routes,
		Client:         proxy.NewHTTPClient(),
		Verifier:       verifier,
		Limiter:        limiter,
		Fallback:       cfg.RateLimitFallback,
		AdminRole:      cfg.JWT.AdminRole,
		TrustedProxies: cfg.TrustedProxies,
		Logger:         logger,
		Telemetry:      tel,
	})
	if err != nil {
		return err
	}

	srv, err := server.New(server.Options{
		Config:      cfg,
		Routes:      routes,
		Verifier:    verifier,
		Gateway:     gateway,
		Telemetry:   tel,
		RedisClient: redisForChecks,
		Logger:      logger,
	})
	if err != nil {
		return err
	}

	logger.Info("gateway starting",
		"env", cfg.AppEnv,
		"route_config", cfg.RouteConfigPath,
		"routes", len(routes.Routes),
		"rate_limits_configured", routes.NeedsRateLimiter(),
		"jwt_routes", routes.UsesJWT(),
		"redis_configured", cfg.Redis.Addr != "",
	)
	return srv.Run(ctx)
}
