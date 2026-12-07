# syntax=docker/dockerfile:1

# Build on the native platform and cross-compile, so multi-arch builds are fast.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=devel
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/pqc ./cmd/pqc

# distroless/static: no shell, runs as non-root, includes CA certificates
# (needed by `pqc tls` chain checks and `pqc proxy --backend-tls`).
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/YoungsoonLee/pqc" \
      org.opencontainers.image.description="Post-quantum cryptography migration helper: scan, fix, tls, proxy" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/pqc /usr/local/bin/pqc
# Mount the code to scan at /src:  docker run --rm -v "$PWD:/src" ghcr.io/youngsoonlee/pqc scan .
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/pqc"]
CMD ["help"]
