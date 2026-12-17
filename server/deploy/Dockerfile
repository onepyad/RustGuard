# syntax=docker/dockerfile:1

FROM rust:1-slim AS builder
WORKDIR /src

# Build tools needed for bundled SQLite (rusqlite)
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock build.rs README.md guard.example.toml ./
COPY src ./src

RUN cargo build --release --locked --bin rustguard-server

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin rustguard \
    && mkdir -p /var/lib/rustguard \
    && chown rustguard:rustguard /var/lib/rustguard

COPY --from=builder /src/target/release/rustguard-server /usr/local/bin/rustguard-server

USER rustguard
WORKDIR /var/lib/rustguard
VOLUME ["/var/lib/rustguard"]

ENV RUSTGUARD_LISTEN=0.0.0.0:8080
ENV RUSTGUARD_DB=/var/lib/rustguard/server.sqlite3
ENV RUSTGUARD_ADMIN_USER=admin

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/rustguard-server"]
