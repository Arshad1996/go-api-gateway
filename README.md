# go-api-gateway

[![CI](https://github.com/Arshad1996/go-api-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Arshad1996/go-api-gateway/actions/workflows/ci.yml)

A single, stateless HTTP API gateway written in Go. It reads a declarative
YAML route table at startup, rejects an invalid configuration with every
problem listed in one error, and then serves every request through one ordered
pipeline: routing, JWT authentication, rate limiting, circuit breaking, body
limits, forwarding with bounded retries, and response filtering.

The repository also includes three demo binaries that make the gateway fully
runnable offline: a synthetic upstream, a synthetic identity provider that
signs tokens with an ephemeral in-memory RSA key, and a small load generator.

> Portfolio / reference project. It is not a product, has no real customers,
> and every service in it is synthetic. See
> [Limitations](#limitations--not-included) for an honest scope list.

## Contents

- [Features](#features)
- [Architecture at a glance](#architecture-at-a-glance)
- [Tech stack and pinned versions](#tech-stack-and-pinned-versions)
- [Repository layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Quick start with Docker Compose](#quick-start-with-docker-compose)
- [Running without Compose](#running-without-compose)
- [Demo walkthrough](#demo-walkthrough)
- [Load testing](#load-testing)
- [Tests and verification](#tests-and-verification)
- [Configuration reference](#configuration-reference)
- [Route configuration](#route-configuration)
- [Limitations / not included](#limitations--not-included)
- [License](#license)

## Features

| Area | What is implemented |
| --- | --- |
| Route configuration | Strict YAML schema (`config/routes.yaml`) validated at startup: unknown fields, duplicate routes, bad prefixes, methods, upstream URLs, timeouts, limits, retry and breaker settings are all rejected. Longest-prefix, segment-aware path matching with per-route method allowlists and optional upstream prefix rewriting. |
| Authentication | Opt-in RS256 JWT verification against a remote JWKS with cached keys and refresh; issuer, audience, expiry and issued-at checks with configurable clock skew; configurable roles claim and required roles. |
| Identity forwarding | `X-User-Id` and `X-User-Roles` set for authenticated routes when `auth.forward_identity` is enabled; optional bearer-token forwarding for upstreams that verify tokens themselves. |
| Header hygiene | Hop-by-hop and `Connection`-nominated headers stripped in both directions; spoofable caller headers removed; correlation, forwarding and trace headers re-issued by the gateway; per-route request/response remove lists. |
| Rate limiting | Per-client and per-route fixed-window limits backed by Redis (atomic Lua script), with an explicit `allow` (fail open) or `deny` (fail closed) fallback when Redis is disabled or unavailable. Standard `X-RateLimit-*` and `Retry-After` headers. |
| Resilience | Per-route timeouts, bounded retries for safe bodyless requests only (transport errors and upstream 502/503/504), exponential backoff capped at `max_backoff`, and a per-route circuit breaker with closed, open and half-open states. |
| Body limits | Per-route request and response size limits (`413 payload_too_large`, `502 response_too_large`). |
| Observability | Structured JSON access logs with correlation IDs; request IDs accepted from `X-Request-ID` when well-formed; no query strings or credentials in logs. Prometheus metrics at `/metrics`. OpenTelemetry traces with W3C `traceparent` propagation and OTLP/HTTP export when configured. |
| Operations | `GET /healthz` (liveness), `GET /readyz` (config, JWKS and, when rate limits are configured, Redis), `GET /metrics`, and admin-only `GET /admin/routes`. Graceful shutdown on `SIGINT`/`SIGTERM`. |
| Demo tooling | `cmd/mock-upstream` (echo, orders, slow, flaky, fail, large), `cmd/mock-idp` (JWKS and token endpoint), `cmd/loadgen` (concurrency, latency percentiles and status counts). |
| Quality | Unit and router-level tests, env-gated Redis integration tests, GitHub Actions CI (gofmt, vet with and without the integration tag, race-enabled unit tests, build, pinned govulncheck, Redis integration job) and Dependabot. |

## Architecture at a glance

```text
client -> gateway process (:8080)
            middleware: RequestID -> AccessLog -> Recoverer -> Security
            /healthz  /readyz  /metrics  /admin/routes   (operational)
            everything else -> proxy pipeline
                route match -> auth -> rate limit -> breaker
                -> body limit -> forward (bounded retries)
                -> response filter -> access log

            gateway ----\ HTTP ----> mock-upstream (:9001)   [synthetic]
                    ----\ JWKS -----> mock-idp (:9002)       [synthetic]
                    ----\ counters -> Redis (:6379)         [optional]
                    ----\ OTLP -----> otel-collector (:4318) [optional, tracing profile]
```

The gateway is one stateless binary. Route config is read once at startup;
changing routes means editing the file and restarting. Redis holds only
rate-limit counters. Circuit breaker state lives in process memory. See
[docs/architecture.md](docs/architecture.md) for the full request lifecycle,
header policy, trusted-proxy rules, metrics and design decisions.

## Tech stack and pinned versions

| Component | Version |
| --- | --- |
| Go | 1.26.12 (see `go.mod` and the CI workflow) |
| Redis | `redis:7-alpine` (Compose and CI integration job) |
| OpenTelemetry Collector | `otel/opentelemetry-collector-contrib` (Compose `tracing` profile) |
| Go dependencies | pinned in `go.mod` / `go.sum`; updated via Dependabot PRs |
| govulncheck | pinned in CI as `golang.org/x/vuln/cmd/govulncheck@v1.11.0` |
| Base images | `golang:1.26.12-alpine` (build), `alpine:3.22` (runtime) |

## Repository layout

```text
cmd/gateway/            gateway entry point
cmd/mock-upstream/      synthetic upstream service
cmd/mock-idp/           synthetic identity provider (ephemeral RSA key)
cmd/loadgen/            small HTTP load generator
config/routes.yaml      demo route table for host runs
deploy/routes.compose.yaml  same table with the Compose service host
deploy/otel-collector.yaml  collector config for the tracing profile
internal/config/        environment loading and validation
internal/routing/       strict YAML route schema and longest-prefix matching
internal/auth/          RS256 JWT verification against remote JWKS
internal/ratelimit/     fixed-window limiter, Redis Lua store, fallback policy
internal/resilience/    retry policy and circuit breaker
internal/proxy/         request pipeline and header policy
internal/httpx/         error envelope, correlation IDs, middleware
internal/observability/ Prometheus metrics and OTLP tracing setup
internal/server/        HTTP surface, readiness, admin routes, shutdown
internal/mockidp/       demo identity provider handlers
internal/mockupstream/  demo upstream handlers
docs/architecture.md    architecture and request lifecycle
```

## Prerequisites

- **Go 1.26.12** on `PATH` for host runs and tests.
- **Docker Desktop** (with Compose) for the one-command local stack and the
  optional real-Redis integration test. Not required for unit tests.
- Windows 11 with **PowerShell** is the primary documented environment.

## Quick start with Docker Compose

From the repository root in PowerShell:

```powershell
docker compose up --build -d
Invoke-RestMethod http://localhost:8080/readyz
Invoke-RestMethod http://localhost:8080/api/echo/hello
```

Stop the stack with `docker compose down` (add `-v` to remove volumes).

The stack runs the gateway, the mock upstream, the mock identity provider and
Redis. Every value is a local demo placeholder; the mock identity provider
generates its signing key in memory at startup, so no signing key exists in
the repository. To add an OpenTelemetry collector and export traces:

```powershell
# Put OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 in .env first
Copy-Item .env.example .env
# edit .env, then:
docker compose --profile tracing up --build -d
```

The Compose file reads `.env` for variable substitution. Never commit a filled
`.env`; it is ignored by Git and only `.env.example` is tracked.

## Running without Compose

The gateway does not load `.env` itself, so set the variables in your
PowerShell session. `JWT_ISSUER`, `JWT_AUDIENCE` and `JWT_JWKS_URL` are
required and have no defaults.

```powershell
# terminal 1 - synthetic upstream
go run ./cmd/mock-upstream

# terminal 2 - synthetic identity provider
go run ./cmd/mock-idp

# terminal 3 - gateway
$env:JWT_ISSUER = "mock-idp"
$env:JWT_AUDIENCE = "api-gateway"
$env:JWT_JWKS_URL = "http://localhost:9002/.well-known/jwks.json"
$env:GATEWAY_CONFIG = "config/routes.yaml"
go run ./cmd/gateway
```

To exercise the Redis-backed rate limits on the host, start Redis (for example
`docker compose up -d redis`), set `$env:REDIS_ADDR = "localhost:6379"`, and
restart the gateway.

## Demo walkthrough

These commands assume the Compose stack or the three host processes above are
running. The demo routes are defined in [config/routes.yaml](config/routes.yaml).

```powershell
# 1. Public passthrough route (no auth, no rate limit)
Invoke-RestMethod http://localhost:8080/api/echo/hello

# 2. Get a JWT from the synthetic identity provider
$token = (Invoke-RestMethod -Method Post http://localhost:9002/token `
  -ContentType "application/json" `
  -Body '{"sub":"demo-user","roles":["user"]}').token

# 3. JWT-protected route with identity forwarding
Invoke-RestMethod http://localhost:8080/api/orders `
  -Headers @{ Authorization = "Bearer $token" }

# 4. Without a token the same route returns 401
try { Invoke-RestMethod http://localhost:8080/api/orders } catch { $_.Exception.Response.StatusCode }

# 5. Safe retries: upstream fails twice, the third attempt succeeds
Invoke-RestMethod "http://localhost:8080/api/flaky?key=demo-1&fail_first=2"

# 6. Route timeout: upstream sleeps ~1s, the route gives up after 500ms -> 504
try { Invoke-RestMethod http://localhost:8080/api/slow } catch { $_.Exception.Response.StatusCode }

# 7. Circuit breaker: three failures open the breaker, then 503 circuit_open
1..5 | ForEach-Object {
  try { Invoke-RestMethod http://localhost:8080/api/unreliable } catch { $_.Exception.Response.StatusCode }
}

# 8. Rate limit: 5 requests per minute per client -> then 429
1..8 | ForEach-Object {
  try { Invoke-RestMethod http://localhost:8080/api/limited } catch { $_.Exception.Response.StatusCode }
}

# 9. Operational endpoints
Invoke-RestMethod http://localhost:8080/healthz
Invoke-RestMethod http://localhost:8080/readyz
Invoke-WebRequest http://localhost:8080/metrics -UseBasicParsing | Select-Object -ExpandProperty Content
```

`GET /admin/routes` requires a token with the admin role:

```powershell
$admin = (Invoke-RestMethod -Method Post http://localhost:9002/token `
  -ContentType "application/json" `
  -Body '{"sub":"demo-admin","roles":["admin"]}').token
Invoke-RestMethod http://localhost:8080/admin/routes `
  -Headers @{ Authorization = "Bearer $admin" }
```

## Load testing

With the stack running, the bundled load generator reports throughput, latency
percentiles and status counts:

```powershell
go run ./cmd/loadgen -url http://localhost:8080/api/echo -n 500 -c 20
```

Flags: `-url`, `-method`, `-n` (total requests), `-c` (concurrent workers),
`-timeout`, `-token`, `-body`. Results depend on your machine; no benchmark
numbers are claimed here.

## Tests and verification

```powershell
# Format check, vet and unit tests
gofmt -l .
go vet ./...
go vet -tags=integration ./...
go test -count=1 -p 1 ./...

# Build all four binaries
go build ./...

# Race detector (requires a C compiler such as gcc)
go test -race -count=1 -p 1 ./...

# Real-Redis integration tests (requires a reachable Redis)
$env:TEST_REDIS_ADDR = "localhost:6379"
go test -tags=integration -count=1 -p 1 -timeout 5m ./...
```

The same checks run in [.github/workflows/ci.yml](.github/workflows/ci.yml),
including the pinned `govulncheck` scan and the Redis service job.

## Configuration reference

Environment variables (see [.env.example](.env.example) for commented
placeholders):

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_ENV` | `development` | Runtime environment name. |
| `LOG_LEVEL` | `info` | Structured log level. |
| `HTTP_ADDR` | `:8080` | Listen address. |
| `GATEWAY_CONFIG` | `config/routes.yaml` | Route table loaded once at startup. |
| `HTTP_READ_TIMEOUT` / `HTTP_WRITE_TIMEOUT` / `HTTP_IDLE_TIMEOUT` | `15s` / `60s` / `60s` | HTTP server timeouts. |
| `HTTP_SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown drain time. |
| `JWT_ISSUER` | required | Expected token issuer. |
| `JWT_AUDIENCE` | required | Expected token audience. |
| `JWT_JWKS_URL` | required | Remote JWKS endpoint. |
| `JWT_ROLES_CLAIM` | `roles` | Claim holding the role list. |
| `JWT_ADMIN_ROLE` | `admin` | Role required for `GET /admin/routes`. |
| `JWT_CLOCK_SKEW` | `30s` | Allowed skew for `exp`/`iat`, max `5m`. |
| `REDIS_ADDR` | empty | Empty disables Redis; rate-limited routes then follow the fallback policy. |
| `REDIS_PASSWORD` / `REDIS_DB` / `REDIS_TIMEOUT` | empty / `0` / `1s` | Redis connection settings. |
| `RATE_LIMIT_REDIS_FALLBACK` | `allow` | `allow` fails open without limits; `deny` returns `503 rate_limiter_unavailable` and makes Redis critical for readiness. |
| `TRUSTED_PROXY_CIDRS` | empty | Comma-separated IPs/CIDRs whose `X-Forwarded-For` is trusted. Empty means the TCP peer is the client identity and caller `X-Forwarded-For` is ignored. |
| `OTEL_SERVICE_NAME` | `go-api-gateway` | Service name in traces. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | Empty installs a no-op tracer; Prometheus metrics and trace IDs in logs still work. |
| `OTEL_TRACE_SAMPLE_RATIO` | `1.0` | Trace sampling ratio. |

Invalid settings stop the process at startup with an actionable error listing
every problem; no secret or token value is printed.

## Route configuration

Routes live in `config/routes.yaml` (`version: 1`, optional `defaults`, then
`routes`). Decoding is strict, so an unknown or misspelled field is an error.
Each route sets:

- `match`: `path_prefix` (longest segment-aware prefix wins) and `methods`.
- `upstream`: `url` and optional `rewrite_prefix`.
- `auth`: `mode: none | jwt`, plus optional `required_roles`,
  `forward_identity`, `forward_token` (JWT routes only).
- `rate_limit`: `per_client` and/or `per_route` `requests` per `window`.
- `timeout`, `retry` (`max_attempts`, `base_backoff`, `max_backoff`),
  `circuit_breaker` (`enabled`, `failure_threshold`, `open_timeout`,
  `half_open_max_requests`), `max_request_body_bytes`,
  `max_response_body_bytes`, and `headers` (`remove_request`,
  `remove_response`).

Repo defaults: timeout `10s`, request body `1 MiB`, response body `4 MiB`,
retry `1` attempt, breaker disabled. `config/routes.yaml` (host) and
`deploy/routes.compose.yaml` (Compose) differ only in the upstream host and
are kept in sync by a test.

Error responses use a JSON envelope with stable codes such as
`route_not_found`, `method_not_allowed`, `unauthorized`, `forbidden`,
`rate_limited`, `circuit_open`, `payload_too_large`, `upstream_timeout`,
`upstream_unavailable` and `response_too_large`.

## Limitations / not included

- **No dynamic route mutation.** Routes are read once at startup;
  `/admin/routes` is read-only and non-GET methods return `405`.
- **No persistence.** The gateway owns no database. Redis stores only
  rate-limit counters (one window TTL), no persistence is configured, and
  breaker state resets on restart.
- **No built-in TLS termination or service discovery.** In a real deployment
  the gateway sits behind a TLS-terminating load balancer with a real identity
  provider and managed Redis; that deployment is not included here.
- **No config hot reload, no request/response transformation, no WebSocket or
  gRPC proxying, and no response caching.**
- **Demo services are synthetic.** They exist to make the gateway runnable
  offline and are not production components.
- **Redis integration tests are env-gated.** Without `TEST_REDIS_ADDR` they
  are skipped; CI runs them against a real Redis service.
- **No benchmark or coverage numbers are claimed.** Run the commands above to
  measure on your own machine.

## Security

See [SECURITY.md](SECURITY.md) for the reporting process and the security
model. In short: only placeholders live in this repository, the demo identity
provider signs with an ephemeral in-memory key, logs never include query
strings or tokens, and the gateway never logs or forwards credentials except
via the explicit `auth.forward_token` option.

## License

[MIT](LICENSE) (c) 2026 Arshad Jamal Khan. All demo data is synthetic.
