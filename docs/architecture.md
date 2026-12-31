# Architecture

`go-api-gateway` is a single stateless Go process that sits in front of HTTP
upstream services. It reads a declarative route table at startup, validates it
strictly, and then handles every proxied request through one ordered pipeline:
routing, authentication, rate limiting, circuit breaking, body limiting,
forwarding with bounded retries, and response filtering. Operational
endpoints (`/healthz`, `/readyz`, `/metrics`, `/admin/routes`) are served by
the same process.

The repository also contains three demo binaries that are not part of the
gateway's request path in any real deployment:

| Binary | Purpose |
| --- | --- |
| `cmd/gateway` | The gateway itself (default listen address `:8080`). |
| `cmd/mock-upstream` | Synthetic upstream: echo, orders, slow, flaky, fail, large (`:9001`). |
| `cmd/mock-idp` | Synthetic identity provider: ephemeral RSA key, JWKS, token endpoint (`:9002`). |
| `cmd/loadgen` | Small concurrency-limited load generator that reports throughput, latency percentiles and status counts. |

## Component view

```
                    +-----------------------------------------------------+
  client ---------> | cmd/gateway                                         |
                    |                                                     |
                    |  httpx middleware chain (outermost first)           |
                    |  RequestID -> AccessLog -> Recoverer -> Security    |
                    |        |                                            |
                    |        v                                            |
                    |  server.dispatch                                    |
                    |    /healthz  /readyz  /metrics  /admin/routes       |
                    |    /admin* -> 404 (never proxied)                   |
                    |    everything else -> proxy.Gateway.ServeHTTP       |
                    |                                                     |
                    |  routing.Config   auth.Verifier   ratelimit.Limiter |
                    |  resilience (retry, breaker)      observability     |
                    +------+------------------+---------------+-----------+
                           |                  |               |
                           v                  v               v
                    upstream HTTP     JWKS endpoint     Redis (optional)
                    service(s)        (identity         rate limit counters
                                       provider)
```

Internal packages:

| Package | Responsibility |
| --- | --- |
| `internal/config` | Environment variable loading and validation; every problem reported together. |
| `internal/routing` | Strict YAML route schema, defaults, validation and longest-prefix matching. |
| `internal/auth` | RS256 JWT verification against a remote JWKS with cached keys, roles extraction, bearer parsing. |
| `internal/ratelimit` | Fixed-window limiter interface, Redis Lua implementation, fallback policy parsing. |
| `internal/resilience` | Retry safety rules, backoff, per-route circuit breaker state machine. |
| `internal/proxy` | The gateway pipeline: match, authorize, limit, acquire breaker, read body, forward, classify outcome, write response. |
| `internal/httpx` | Error envelope, correlation IDs, client IP resolution, access log/recovery/security middleware. |
| `internal/observability` | Prometheus registry and metrics, OTLP trace exporter setup, W3C propagator. |
| `internal/server` | HTTP surface, readiness checks, admin route view, graceful shutdown. |
| `internal/mockidp`, `internal/mockupstream` | Demo service logic (testable handlers). |

## Request lifecycle

For a request that is not an operational endpoint:

1. **Correlation ID** — a well-formed inbound `X-Request-ID` (8–128 characters
   from `[A-Za-z0-9._:-]`) is kept; otherwise a fresh UUID is generated. The
   ID is stored in the request context, echoed on the response and included in
   logs, error envelopes and the forwarded request.
2. **Trace context** — the inbound W3C `traceparent` is extracted so the
   gateway span joins the caller's trace. Inbound `tracestate` and `baggage`
   are ignored.
3. **Route matching** — the longest matching `path_prefix` (segment-aware:
   `/api/order` matches `/api/order` and `/api/order/...` but not
   `/api/orders`) owns the path. Among routes with that prefix the method must
   match. No match → 404 `route_not_found`; path matched but method did not →
   405 `method_not_allowed` with an `Allow` header and `allowed_methods`.
4. **Authentication** — routes with `auth.mode: jwt` require
   `Authorization: Bearer <token>`. Missing or invalid tokens → 401
   `unauthorized` with `WWW-Authenticate: Bearer realm="gateway"`. A valid
   token whose roles do not include any of `auth.required_roles` → 403
   `forbidden`. Routes with `auth.mode: none` (the default) skip all of this.
5. **Rate limits** — `rate_limit.per_route` is checked first, then
   `rate_limit.per_client` (keyed by the resolved client IP). A rejected
   request gets 429 `rate_limited` with `Retry-After` and
   `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`.
6. **Circuit breaker** — if `circuit_breaker.enabled`, the gateway asks the
   route's breaker for a permit. An open breaker rejects immediately with 503
   `circuit_open` and `Retry-After` without calling the upstream.
7. **Request body limit** — bodies are read through `http.MaxBytesReader`
   capped at `max_request_body_bytes`. Oversized bodies → 413
   `payload_too_large` (both declared `Content-Length` and chunked bodies).
8. **Forwarding with bounded retries** — the request is rebuilt for the
   upstream: path rewritten when `upstream.rewrite_prefix` is true, headers
   filtered, gateway-owned headers set, identity headers added when the route
   enables `forward_identity`, and a fresh `traceparent` injected. Retries
   happen only for safe, bodyless requests (GET/HEAD/OPTIONS) up to
   `retry.max_attempts`, on transport errors or upstream 502/503/504, with
   exponential backoff `base_backoff * 2^(attempt-1)` capped at
   `max_backoff`, all bounded by the route timeout context. POST, PUT, PATCH
   and DELETE are never retried.
9. **Outcome classification** — a response within `max_response_body_bytes`
   is copied back with headers filtered; upstream 5xx statuses pass through
   unchanged. Timeout → 504 `upstream_timeout`; transport failure → 502
   `upstream_unavailable`; oversized response → 502 `response_too_large`. A
   client that disconnected is not written to and does not count against the
   breaker.
10. **Response filtering and access log** — hop-by-hop and server-fingerprint
    headers are removed, `X-Request-ID` is re-issued, route
    `headers.remove_response` entries are stripped, and one JSON access-log
    line is written (health endpoints at DEBUG, everything else at INFO).

The pipeline order is deliberate: authentication precedes rate limiting so
anonymous traffic cannot exhaust a route's shared `per_route` budget without a
valid token, and the breaker is acquired only after cheap local rejections so
4xx responses never influence the breaker.

## Operational endpoints

| Endpoint | Behaviour |
| --- | --- |
| `GET /healthz` | Process liveness: always `200 {"status":"ok"}` once the handler is serving. |
| `GET /readyz` | `config` (always ok, critical), `jwks` (reachable and has keys; critical), and — only when any route declares a rate limit — `redis`. `redis` is non-critical when `RATE_LIMIT_REDIS_FALLBACK=allow` and critical when `deny`. Returns 200 `ready` or 503 `not_ready`. |
| `GET /metrics` | Prometheus text format (Go/process collectors plus gateway instruments). Unauthenticated; restrict at the network edge. |
| `GET /admin/routes` | Requires a valid JWT with the `JWT_ADMIN_ROLE` role. Returns `config_version`, `dynamic_mutation: false` and the resolved route table including breaker state for routes with a breaker. |
| other methods on `/admin/routes` | Authentication and admin role are checked first; then 405 `method_not_allowed` because dynamic mutation is not implemented (ADR-0001). |
| `/admin` and `/admin/*` | Always 404 `route_not_found`; no proxied route can shadow them. |
| non-GET on `/healthz`, `/readyz`, `/metrics` | 405 with `Allow: GET`. |

Health and readiness responses are `Cache-Control: no-store`.

## Configuration

Two independent, validated inputs:

- **Environment** (`internal/config`): runtime addresses, timeouts, JWT
  verification settings (issuer, audience, JWKS URL are required), Redis and
  fallback policy, trusted proxy CIDRs, OTel settings. See the README for the
  full table.
- **Route file** (`internal/routing`): `version: 1`, optional `defaults`, and
  `routes`. Decoding is strict (`KnownFields`), so a typo is an error rather
  than a silently ignored field. Defaults: timeout 10s, request body 1 MiB,
  response body 4 MiB, retry 1 attempt with 50ms/500ms backoff, breaker
  disabled (5 failures, 10s open, 1 half-open probe). `auth.mode` defaults to
  `none`; `required_roles`, `forward_token` and `forward_identity` require
  `auth.mode: jwt`.

The route file is read once at startup. Changing routes means editing the file
and restarting the process (rolling restart in any real deployment). See
ADR-0001.

## Header policy

Outbound requests are built from an allow-by-default copy of the inbound
headers with a deny list:

- Stripped in both directions: hop-by-hop headers (`Connection`,
  `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
  `Trailer`, `Transfer-Encoding`, `Upgrade`), plus any header named in
  `Connection`.
- Stripped from requests (gateway-owned or spoofable): `Forwarded`,
  `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`,
  `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Forwarded-Prefix`,
  `X-Request-ID`, `X-Correlation-Id`, `X-User-Id`, `X-User-Roles`,
  `X-User-*`, `X-Authenticated-User`, `X-Original-Url`,
  `X-Rewrite-Url`, `Traceparent`, `Tracestate`, `Baggage`.
- Re-issued by the gateway: `X-Request-ID`, `X-Forwarded-For` (the resolved
  client IP), `X-Forwarded-Proto` (from a trusted proxy only), `X-Forwarded-Host`,
  `Traceparent` (new span ID, inbound trace ID, no `tracestate`).
- Identity: `X-User-Id` and `X-User-Roles` (comma-joined roles) are set only
  when the route is `auth.mode: jwt` and `auth.forward_identity: true`.
- Authorization: on JWT routes the caller's `Authorization` header is dropped
  unless `auth.forward_token: true`. On `auth.mode: none` routes it passes
  through untouched for the upstream to handle.
- Responses: hop-by-hop headers, `Server`, `X-Powered-By`,
  `X-AspNet-Version`, `X-AspNetMvc-Version` and any upstream
  `X-Request-Id` are removed; the gateway's own `X-Request-ID` is set.
- Per-route `headers.remove_request` and `headers.remove_response` add names
  to the deny list.

## Client identity and trusted proxies

Without `TRUSTED_PROXY_CIDRS`, the client identity is the TCP peer address and
any `X-Forwarded-For` from the caller is ignored. When the TCP peer is inside a
trusted CIDR, `X-Forwarded-For` is walked right to left and the first address
outside the trusted ranges is used, so entries prepended by the client cannot
spoof identity. The resolved address is used for per-client rate limits, the
`X-Forwarded-For` sent upstream and the `client_ip` access-log field.

## Resilience

- **Timeouts**: each route runs under `context.WithTimeout(ctx, route.Timeout)`
  covering name resolution, connect, response headers and body read. The
  gateway's `http.Client` has no overall timeout of its own.
- **Retries**: see step 8 above; policy lives in `internal/resilience` and is
  ADR-0004.
- **Circuit breaker**: per route with an enabled breaker, closed → open after
  `failure_threshold` consecutive failed requests (transport error, timeout,
  or upstream 5xx), open for `open_timeout`, then half-open allowing
  `half_open_max_requests` probes; a successful probe closes the circuit, a
  failed probe re-opens it. A client disconnect is neutral. The outcome of the
  whole client request (after retries) is what counts, so a request that
  succeeds on retry does not count as a failure.

## Observability

- **Logs**: one JSON object per line on stdout (`log/slog`). The access log
  (`msg="request"`) carries `request_id`, `method`, `path`, `route`,
  `status`, `duration_ms`, `bytes`, `client_ip` and, when applicable,
  `user_id`, `upstream_status`, `attempts`, `error_code`. Query strings,
  headers and tokens are never logged. Warnings are emitted for upstream
  timeouts/failures, rate-limit store outages, JWT authentication failures
  (reason only, never the token) and breaker-relevant events.
- **Metrics** (Prometheus, `/metrics`): `gateway_http_server_requests_total`,
  `gateway_http_server_duration_seconds`, `gateway_upstream_requests_total`,
  `gateway_upstream_duration_seconds`, `gateway_upstream_retries_total`,
  `gateway_rate_limit_denied_total`, `gateway_circuit_breaker_rejected_total`,
  plus Go and process collectors. Labels are bounded to route ID, method,
  status code, limit scope and upstream outcome — never paths or user input.
- **Traces**: spans for the server request (`gateway.server`), each upstream
  attempt (`gateway.upstream.attempt`, client kind) and the proxy pipeline
  (`gateway.proxy`), with `gateway.error_code` / `gateway.attempts`
  attributes. Exported over OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is
  set; otherwise a no-op tracer is installed and no export is attempted.
  Sampling is controlled by `OTEL_TRACE_SAMPLE_RATIO`.

## Data, retention, backup and recovery

The gateway is stateless and owns no database:

- **Route configuration** is a file in version control; the deployed copy is
  the backup. Restoring service on a new host is: deploy the binary, the route
  file and the environment variables.
- **Redis** holds only rate-limit counters with a TTL equal to the window
  length (for example 60s for a `1m` window). Losing Redis resets counters
  (at most one window of extra allowed traffic). No persistence or backup is
  configured, and the Compose service runs with `--save "" --appendonly no`.
  With `RATE_LIMIT_REDIS_FALLBACK=deny` the gateway returns 503
  `rate_limiter_unavailable` and `/readyz` reports not ready until Redis is
  back; with `allow` it logs a warning and keeps serving without limits.
- **Circuit breaker state** lives in process memory and resets on restart
  (breaker closed, failure count zero).
- **Logs and traces** go to stdout and, when configured, to an OTLP collector;
  retention is whatever the surrounding platform applies. No request bodies,
  query strings or tokens are logged by the gateway.
- **Graceful shutdown**: on `SIGINT`/`SIGTERM` the server stops accepting
  connections and drains in-flight requests for up to `HTTP_SHUTDOWN_TIMEOUT`
  before closing.

## Deployment

`docker-compose.yml` runs the demo stack: `gateway`, `mock-upstream`,
`mock-idp`, `redis` and an optional `otel-collector` under the `tracing`
profile. The gateway image is built from `Dockerfile` (multi-stage,
`golang:1.26.12-alpine` → `alpine:3.22`, non-root user, static binaries) and
runs with the Compose route table baked into `/app/config/routes.yaml`.

In a real deployment the gateway runs as one or more replicas behind a TLS
terminating load balancer, with a real identity provider for JWKS, a managed
Redis for rate limits, and Prometheus scraping `/metrics`. All replicas share
the same route file and Redis, so rate limits are enforced cluster-wide while
circuit breakers (per replica) trip once each replica observes failures.

## Decisions

- [ADR-0001](adr/0001-config-driven-stateless-routing.md) — config-driven stateless routing, no dynamic mutation
- [ADR-0002](adr/0002-jwt-verification-library-and-jwks.md) — JWT verification with maintained libraries and remote JWKS
- [ADR-0003](adr/0003-redis-fixed-window-rate-limits.md) — Redis fixed-window rate limits with explicit fallback
- [ADR-0004](adr/0004-resilience-timeouts-retries-breaker.md) — timeouts, safe-only retries and per-route circuit breaker
- [ADR-0005](adr/0005-observability-and-request-hygiene.md) — structured logs, metrics, tracing and correlation IDs
