# Contributing

Thanks for taking a look. This is a personal portfolio project, but issues and
pull requests with focused fixes or test improvements are welcome.

## Ground rules

- Keep changes small and scoped. One behaviour change per pull request.
- Add or update tests with every behaviour change; bug fixes should come with
  a test that fails before the fix.
- Do not add dependencies, backing services or abstractions without a
  documented reason (open an issue or add an ADR for structural changes).
- Never commit secrets, real customer data or private URLs. Use synthetic data
  (the `mock-upstream` fixtures are the model to follow).
- Keep documentation PowerShell-first for setup commands.

## Prerequisites

- Go 1.26.12 (the version pinned in `go.mod` and CI).
- Optional: Docker Desktop, for the Compose stack and the real-Redis
  integration tests.
- Optional: a C compiler (gcc) for `go test -race`.

## Checks to run before opening a pull request

From the repository root in PowerShell:

```powershell
gofmt -l .                              # must print nothing (fix with: gofmt -w .)
go vet ./...
go vet -tags=integration ./...
go test -count=1 -p 1 ./...
go build ./...
```

Useful extras when your machine supports them:

```powershell
go test -race -count=1 -p 1 ./...       # needs gcc/cgo
docker compose up --build -d            # full local stack
```

To run the real-Redis integration tests against a local Redis (for example the
Compose one on port 6379):

```powershell
$env:TEST_REDIS_ADDR = "localhost:6379"
go test -tags=integration -count=1 -p 1 -timeout 5m ./...
```

A pinned vulnerability scan:

```powershell
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

CI runs the same checks plus the race detector and a Redis service container.

## Changing the demo route table

`config/routes.yaml` is the source of truth. `deploy/routes.compose.yaml` is
the same file with only `http://localhost:9001` replaced by
`http://mock-upstream:9001`; a test (`TestDemoRouteConfigsStayInSync`) fails
if they drift. After editing `config/routes.yaml`, regenerate the Compose
copy:

```powershell
(Get-Content config/routes.yaml -Raw).Replace("http://localhost:9001", "http://mock-upstream:9001") |
    Set-Content deploy/routes.compose.yaml -NoNewline -Encoding utf8
```

## Commit messages

Short imperative subject lines (for example `proxy: reject oversized response
bodies`), with a body explaining *why* when it is not obvious.

## Code of conduct

Be respectful and constructive. Harassment or discriminatory behaviour is not
tolerated.
