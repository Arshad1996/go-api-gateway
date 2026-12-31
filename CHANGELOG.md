# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-31

Initial public release.

### Added

- Declarative YAML route configuration (`config/routes.yaml`) validated
  strictly at startup: unknown fields, duplicate routes, bad prefixes, methods,
  upstream URLs, timeouts, limits, retry and breaker settings are all rejected
  with every problem listed in one error.
- Longest-prefix path routing with per-route method allowlists, optional
  upstream path rewriting, and a JSON error envelope with stable error codes.
- JWT authentication for routes that opt in: RS256 only, issuer, audience,
  expiry and issued-at checks with configurable clock skew, remote JWKS with
  cached keys and refresh, configurable roles claim and required roles.
- Identity forwarding (`X-User-Id`, `X-User-Roles`) and optional bearer-token
  forwarding for upstreams that verify tokens themselves.
- Safe header policy: hop-by-hop, `Connection`-nominated and spoofable
  caller headers are stripped; correlation, forwarding and trace headers are
  re-issued by the gateway; per-route remove lists for requests and responses.
- Per-client and per-route fixed-window rate limits backed by Redis (atomic
  Lua script) with an explicit `allow` / `deny` fallback policy when Redis is
  not configured or unavailable, and standard `X-RateLimit-*` / `Retry-After`
  headers.
- Per-route timeouts, bounded retries for safe bodyless requests only
  (transport errors and 502/503/504, exponential backoff capped at
  `max_backoff`), and a per-route circuit breaker with open, half-open probe
  and closed states.
- Request and response body size limits per route (413 `payload_too_large`,
  502 `response_too_large`).
- Structured JSON access logs with correlation IDs, request IDs accepted from
  `X-Request-ID` when well-formed, and no query strings or credentials in
  logs.
- Operational endpoints: `GET /healthz`, `GET /readyz` (config, JWKS and,
  when rate limits are configured, Redis with criticality driven by the
  fallback policy), `GET /metrics` (Prometheus) and admin-only
  `GET /admin/routes` (POST/PUT/PATCH/DELETE return 405 by design because
  dynamic route mutation is not implemented).
- OpenTelemetry tracing with W3C trace context propagation (fresh
  `traceparent` only; inbound `tracestate`/`baggage` are never forwarded),
  OTLP/HTTP export when configured, and Prometheus metrics for server and
  upstream traffic, retries, rate-limit denials and circuit-breaker rejections.
- Demo binaries: `cmd/mock-upstream` (echo, orders, slow, flaky, fail, large),
  `cmd/mock-idp` (ephemeral RSA key, JWKS, token endpoint) and
  `cmd/loadgen` (concurrency, latency percentiles and status counts).
- Docker image, Compose stack (gateway, mocks, Redis, optional OTel collector
  under the `tracing` profile), `scripts/demo.ps1` walkthrough,
  `scripts/loadtest.ps1`, OpenAPI description, architecture document, five
  ADRs, CI workflow (format, vet, race tests, build, pinned govulncheck,
  Redis integration job) and Dependabot configuration.

