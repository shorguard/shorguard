# syntax=docker/dockerfile:1
# The build stage runs on the builder's own platform and cross-compiles for
# TARGETOS/TARGETARCH, so multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0
RUN GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X github.com/shorguard/shorguard/internal/version.Version=${VERSION}" \
      -o /out/shorguard-agent ./cmd/shorguard-agent && \
    GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X github.com/shorguard/shorguard/internal/version.Version=${VERSION}" \
      -o /out/sgctl ./cmd/sgctl

# The agent needs CAP_NET_RAW for its AF_PACKET socket. The Helm chart drops
# every other capability and runs it with a read-only root filesystem.
FROM gcr.io/distroless/static-debian12 AS agent
COPY --from=build /out/shorguard-agent /shorguard-agent
ENTRYPOINT ["/shorguard-agent"]

FROM gcr.io/distroless/static-debian12:nonroot AS sgctl
COPY --from=build /out/sgctl /sgctl
ENTRYPOINT ["/sgctl"]
