# Multi-stage build for a static acme-bot binary (Podman / Docker).
# Build:       podman build -t acme-bot:local .
# Cross-build: podman build --platform linux/amd64 -t acme-bot:local .

# Pinned to the build host's own architecture so the Go toolchain never runs
# under emulation; CGO_ENABLED=0 makes the compile itself cross-architecture.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/acme-bot ./cmd/acme-bot

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/acme-bot /usr/local/bin/acme-bot

EXPOSE 8443
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/acme-bot", "-config", "/etc/acme-bot/config.yaml"]
