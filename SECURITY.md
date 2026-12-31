# Security policy

## Supported versions

This is a portfolio reference project. Security fixes are applied to the latest
`main` branch only; there are no maintained release branches.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's
private vulnerability reporting on this repository ("Security" tab → "Report a
vulnerability"). Include the affected endpoint or package, a reproduction
against the local Compose stack, and the impact you observed. This is a
personal project maintained in spare time, so responses are best-effort; no
bug bounty or response-time guarantee is offered.

## Demo-only components

Three binaries in this repository exist purely for local demos, tests and load
tests. They are **not** production services and must not be exposed publicly:

- `cmd/mock-idp` issues signed tokens to anyone who asks and signs with an
  ephemeral RSA key held in memory. It is a stand-in for a real identity
  provider, not an authorization server.
- `cmd/mock-upstream` returns synthetic data and intentionally slow, flaky and
  failing responses.
- `cmd/loadgen` is a traffic generator.

The real gateway is `cmd/gateway`. Before running it against anything real:

- Point `JWT_JWKS_URL`, `JWT_ISSUER` and `JWT_AUDIENCE` at your own identity
  provider and keep `JWT_ADMIN_ROLE` mapped to a role only trusted operators
  hold.
- Terminate TLS in front of the gateway and set `TRUSTED_PROXY_CIDRS` to the
  proxy addresses that actually append `X-Forwarded-For`. Without that, the
  TCP peer is the client identity and caller-supplied forwarding headers are
  ignored.
- Restrict `/metrics` and `/admin/routes` at the network edge. `/metrics` is
  intentionally unauthenticated (Prometheus scrape style) and `/admin/routes`
  requires a bearer token with the admin role.
- Set `RATE_LIMIT_REDIS_FALLBACK=deny` where losing Redis must not silently
  disable rate limits, and monitor `/readyz`.
- Replace `config/routes.yaml` with your own route table.

## Security model in brief

- **Authentication**: RS256 JWTs only, verified with a maintained library
  (`github.com/golang-jwt/jwt/v5` with remote key lookup from
  `github.com/MicahParks/keyfunc/v3`), strict issuer/audience/expiry/issued-at checks
  and a bounded clock skew. The subject is required. No custom token formats.
- **Authorization**: per-route required roles; admin role for `/admin/routes`.
  `/admin` and `/admin/*` are dispatched before any proxied route, so a route
  prefix can never shadow them.
- **Header hygiene**: hop-by-hop headers, `Connection`-nominated headers and
  caller-supplied identity/forwarding headers (`X-Forwarded-*`, `Forwarded`,
  `X-Real-IP`, `X-User-*`, `X-Request-ID`, trace headers) are stripped and
  re-issued by the gateway. JWTs are not forwarded unless a route sets
  `auth.forward_token: true`. Upstream `Server`, `X-Powered-By` and
  `X-AspNet-*` headers are removed.
- **Rate limits**: fixed-window counters in Redis via a Lua script; the
  fallback policy when Redis is missing or unavailable is explicit
  (`allow` = fail open with a warning log, `deny` = fail closed with 503).
- **Body limits**: request bodies are capped with `http.MaxBytesReader`
  (413 `payload_too_large`) and upstream responses are read through a limited
  reader (502 `response_too_large`), both per route.
- **Retries**: only safe, bodyless requests (GET, HEAD, OPTIONS) are retried,
  and only on transport errors or 502/503/504, bounded by attempts, backoff and
  the route timeout.
- **Errors and logs**: client errors use a stable JSON envelope that never
  includes upstream addresses, transport errors or tokens. Access logs omit
  query strings and credentials.
- **Secrets**: nothing secret is stored in the repository. The demo identity
  provider generates its key at startup; `.env.example` holds placeholders
  only. CI runs the race detector and a pinned `govulncheck`.

## Out of scope / known limitations

- No dynamic route mutation or admin write API (POST/PUT/PATCH/DELETE on
  `/admin/routes` return 405 after authentication).
- RS256 is the only accepted signing algorithm; tokens signed with HS256, ES256
  or `none` are rejected.
- No request-body schema validation or WAF; the gateway forwards bodies to
  upstream services unchanged.
- No built-in TLS listener; deploy behind a TLS-terminating proxy.
- Route configuration is reloaded only by restarting the process.
