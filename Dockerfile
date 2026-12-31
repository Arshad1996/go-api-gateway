# syntax=docker/dockerfile:1

# One image carries the gateway, both mock services and the load generator.
# Compose selects the binary with "command:".
#
# ---- build stage --------------------------------------------------------------
FROM golang:1.26.12-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/gateway ./cmd/gateway \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/mock-upstream ./cmd/mock-upstream \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/mock-idp ./cmd/mock-idp \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/loadgen ./cmd/loadgen

# ---- runtime stage ------------------------------------------------------------
FROM alpine:3.22
RUN apk add --no-cache ca-certificates wget \
 && addgroup -S app && adduser -S -G app -H -s /sbin/nologin app
WORKDIR /app
COPY --from=build /out/gateway /out/mock-upstream /out/mock-idp /out/loadgen /app/
# The Compose route table points at the mock-upstream service name.
COPY --from=build /src/deploy/routes.compose.yaml /app/config/routes.yaml
ENV GATEWAY_CONFIG=/app/config/routes.yaml
USER app
EXPOSE 8080
# The default command runs the gateway. Compose overrides it with
# "command: /app/mock-upstream" or "command: /app/mock-idp".
CMD ["/app/gateway"]
