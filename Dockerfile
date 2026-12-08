# =============================================================================
# Nocturne-KX Dockerfile (not production-ready: see the known issues below)
# =============================================================================
# Multi-stage build: Alpine builder, distroless runtime (no shell, no package
# manager), running as the distroless non-root user. The root filesystem is
# NOT made read-only here; use `docker run --read-only` or the Kubernetes
# securityContext for that.
#
# Known issues (NKX-AUD-025). CI builds this image only to scan it (Trivy)
# and never runs it:
# - The builder links against musl (Alpine) but the runtime image uses glibc
#   (distroless/cc-debian12), and the copied libsodium is the musl build.
#   The binary is expected to fail to start (not confirmed by a run).
# - ENABLE_PQC and ENABLE_TLS_TRANSPORT are off: no ML-KEM, no ML-DSA, no
#   tls-send / tls-recv in this image.
# - nocturne-kx is a one-shot CLI with no daemon mode, and the default
#   command (`--help`) prints usage and exits 1.
# =============================================================================

# Base images are pinned by the digest of their multi-arch image index, so a
# re-pushed tag cannot change what gets built (NKX-AUD-028). The tag is kept
# for readers; Docker uses the digest. To update, resolve the tag's current
# index digest (e.g. `docker buildx imagetools inspect <image>:<tag>`).

# -----------------------------------------------------------------------------
# Stage 1: Build Environment (Alpine for minimal size)
# -----------------------------------------------------------------------------
FROM alpine:3.19@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1 AS builder

# Install build dependencies
RUN apk add --no-cache \
    g++ \
    cmake \
    ninja \
    make \
    git \
    pkgconfig \
    libsodium-dev \
    libsodium-static \
    linux-headers \
    && rm -rf /var/cache/apk/*

# Create build directory
WORKDIR /build

# Copy source files
COPY CMakeLists.txt ./
COPY src/ ./src/
COPY nocturne-kx.cpp ./
COPY .git/ ./.git/

# Build with security hardening flags (RELRO, PIE, stack protector, ...).
# ENABLE_PQC and ENABLE_TLS_TRANSPORT are off, so this image has no ML-KEM /
# ML-DSA and no tls-send / tls-recv. BUILD_SHARED_LIBS=OFF does not make the
# executable static: it still loads musl, libstdc++ and libsodium at run time.
RUN cmake -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_COMPILER=g++ \
    -DENABLE_PQC=OFF \
    -DENABLE_TLS_TRANSPORT=OFF \
    -DENABLE_HARDENING=ON \
    -DENABLE_LTO=ON \
    -DBUILD_SHARED_LIBS=OFF \
    . && \
    ninja && \
    strip nocturne-kx

# Print the binary's dynamic section. Informational only: `|| exit 0` means
# this step never fails, whatever the flags are.
RUN readelf -d nocturne-kx | grep -E 'RELRO|BIND_NOW|PIE' || exit 0

# -----------------------------------------------------------------------------
# Stage 2: Runtime Environment (Distroless - Minimal Attack Surface)
# -----------------------------------------------------------------------------
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

# Metadata
LABEL maintainer="serdarogluibrahim@gmail.com" \
      org.opencontainers.image.title="Nocturne-KX" \
      org.opencontainers.image.description="Modern end-to-end cryptographic communication toolkit" \
      org.opencontainers.image.version="3.0.0" \
      org.opencontainers.image.vendor="Open Source" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Bufffer/Nocturne-KX" \
      security.hardened="true" \
      security.distroless="true" \
      security.nonroot="true"

# Copy binary from builder
COPY --from=builder /build/nocturne-kx /usr/local/bin/nocturne-kx

# Copy libsodium (required at runtime; this is the musl build, see above)
COPY --from=builder /usr/lib/libsodium.so.26 /usr/lib/libsodium.so.26

# Create directories for runtime state (mounted as volumes)
# Note: distroless doesn't have mkdir, so we rely on Kubernetes/Docker to create these
# USER directive is already "nonroot" (uid 65532) in distroless:nonroot

# No HEALTHCHECK: nocturne-kx has no daemon mode and no health-check command.

# Default entrypoint
ENTRYPOINT ["/usr/local/bin/nocturne-kx"]

# Default command. `--help` is not a subcommand: nocturne-kx prints usage and
# exits 1, so a container started without arguments exits with status 1.
# Pass a subcommand instead, e.g. `docker run ... nocturne-kx:3.0.0 self-test`.
CMD ["--help"]

# =============================================================================
# Build Instructions:
# =============================================================================
# docker build -t nocturne-kx:3.0.0 .
# docker build -t nocturne-kx:3.0.0-alpine --target builder .  # Builder stage (toolchain + Release build tree)
#
# Run (one command per container; gen-receiver writes, so /keys is read-write):
# docker run --rm -it \
#   -v $(pwd)/keys:/keys \
#   -v $(pwd)/state:/state \
#   nocturne-kx:3.0.0 gen-receiver /keys
#
# Security scan:
# docker scan nocturne-kx:3.0.0
# trivy image nocturne-kx:3.0.0
#
# SBOM generation:
# syft nocturne-kx:3.0.0 -o spdx-json > sbom.json
# =============================================================================
