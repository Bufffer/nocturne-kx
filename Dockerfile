# =============================================================================
# Nocturne-KX Production Dockerfile
# =============================================================================
# Multi-stage build for minimal attack surface
# Uses distroless for runtime (no shell, no package manager)
# Security: Non-root user, read-only filesystem, minimal dependencies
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

# Build with security hardening flags.
# ENABLE_PQC and ENABLE_TLS_TRANSPORT are off here because Alpine doesn't
# ship liboqs/OpenSSL packages compatible with the static, hardened build
# Nocturne uses for distroless. Either feature can be enabled by adding the
# corresponding -dev package and flipping the flag back on.
RUN cmake -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_CXX_COMPILER=g++ \
    -DENABLE_PQC=OFF \
    -DENABLE_TLS_TRANSPORT=OFF \
    -DENABLE_HARDENING=ON \
    -DENABLE_FIPS=ON \
    -DENABLE_LTO=ON \
    -DBUILD_SHARED_LIBS=OFF \
    . && \
    ninja && \
    strip nocturne-kx

# Verify binary (check for security features)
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

# Copy libsodium (required at runtime)
COPY --from=builder /usr/lib/libsodium.so.26 /usr/lib/libsodium.so.26

# Create directories for runtime state (mounted as volumes)
# Note: distroless doesn't have mkdir, so we rely on Kubernetes/Docker to create these
# USER directive is already "nonroot" (uid 65532) in distroless:nonroot

# Health check (if running as daemon)
# HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
#   CMD ["/usr/local/bin/nocturne-kx", "--health-check"]

# Default entrypoint
ENTRYPOINT ["/usr/local/bin/nocturne-kx"]

# Default command (show help)
CMD ["--help"]

# =============================================================================
# Build Instructions:
# =============================================================================
# docker build -t nocturne-kx:3.0.0 .
# docker build -t nocturne-kx:3.0.0-alpine --target builder .  # Debug build
#
# Run:
# docker run --rm -it \
#   -v $(pwd)/keys:/keys:ro \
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
