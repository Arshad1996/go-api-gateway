// Command mock-idp runs the synthetic demo identity provider. It is for local
// development and demos only and must never be deployed publicly.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Arshad1996/go-api-gateway/internal/mockidp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "mock-idp: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	addr := envOr("MOCK_IDP_ADDR", ":9002")
	ttl, err := time.ParseDuration(envOr("MOCK_IDP_TOKEN_TTL", mockidp.DefaultTokenTTL.String()))
	if err != nil {
		return fmt.Errorf("MOCK_IDP_TOKEN_TTL must be a duration: %w", err)
	}

	idp, err := mockidp.New(mockidp.Config{
		Issuer:   envOr("JWT_ISSUER", mockidp.DefaultIssuer),
		Audience: envOr("JWT_AUDIENCE", mockidp.DefaultAudience),
		TokenTTL: ttl,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              addr,
		Handler:           idp.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	logger.Info("mock-idp listening", "addr", addr, "issuer", envOr("JWT_ISSUER", mockidp.DefaultIssuer), "audience", envOr("JWT_AUDIENCE", mockidp.DefaultAudience), "warning", "demo identity provider: local use only")

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		<-errCh
		logger.Info("mock-idp stopped")
		return nil
	}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
