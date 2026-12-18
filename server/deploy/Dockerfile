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

# Offline country ranges, sapics/ip-location-db user-country (PDDL 1.0).
ADD --chmod=0644 --checksum=sha256:56cf20bdbd65eee7d5b473de6262e0122edd13fb9bcd0bae4313638887909cba https://raw.githubusercontent.com/sapics/ip-location-db/7be4d053f5d5c15e023404f472095d72b0f9c99e/user-country/user-country-ipv4.csv /usr/local/share/rustguard/user-country-ipv4.csv
ADD --chmod=0644 --checksum=sha256:2102381e1203981014846b923e25bcec84044d995ec1e3dee7fb45d6bbcc21d8 https://raw.githubusercontent.com/sapics/ip-location-db/7be4d053f5d5c15e023404f472095d72b0f9c99e/user-country/user-country-ipv6.csv /usr/local/share/rustguard/user-country-ipv6.csv

RUN chmod 0755 /usr/local/share/rustguard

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
