# syntax=docker/dockerfile:1.7

# Multi-stage build -> distroless runtime. CMake builds the JWT verifier's
# vendored AWS-LC backend; HTTPS still uses rustls, without dynamic OpenSSL.
ARG RUST_VERSION=1.93
FROM rust:${RUST_VERSION}-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS builder

WORKDIR /build

RUN apt-get update && \
    apt-get install -y --no-install-recommends cmake && \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && \
    echo 'fn main() { println!("dep stub"); }' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/deps/carddav_mcp* target/release/carddav-mcp*

COPY src ./src
COPY ui ./ui
RUN cargo build --release --locked && \
    ! ldd target/release/carddav-mcp | grep -E 'libssl|libcrypto'

# The current Debian 12 distroless tag still contains vulnerable OpenSSL.
# Debian 13 supplies the fixed package; final-image scanning remains mandatory.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

ARG APP_VERSION=0.0.0-dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="carddav-mcp" \
      org.opencontainers.image.description="Remote MCP server exposing Stalwart CardDAV address books" \
      org.opencontainers.image.source="https://github.com/take-back-control/carddav-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

WORKDIR /app
COPY --from=builder /build/target/release/carddav-mcp /app/carddav-mcp

# With a memory pool per thread, glibc keeps several times what a large answer needed.
ENV MALLOC_ARENA_MAX=1

USER nonroot:nonroot

EXPOSE 3000
ENTRYPOINT ["/app/carddav-mcp"]
