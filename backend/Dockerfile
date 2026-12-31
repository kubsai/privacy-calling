# ===== SecuCall — production single-server Docker image =====
# Multi-stage build:
#   1. Builder: compile the Rust backend (release) AND build the frontend.
#   2. Runtime: a slim image with the backend binary + frontend dist,
#      served from a single process on a single port (443 TCP + UDP for QUIC).
#
# One container serves everything: static frontend, REST API, and the
# QUIC/WebTransport media relay. No separate frontend container needed.

# ---- Stage 1: frontend builder ----
FROM node:20-alpine AS frontend-builder
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm install --frozen-lockfile 2>/dev/null || npm install
COPY frontend/ .
RUN npm run build

# ---- Stage 2: Rust backend builder ----
FROM rust:1.85-slim AS backend-builder

WORKDIR /build

# Cache deps: copy manifests first.
COPY backend/Cargo.toml backend/Cargo.lock* ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && \
    cargo build --release && rm -rf src

# Build the real source.
COPY backend/src ./src
RUN touch src/main.rs && cargo build --release

# ---- Stage 3: runtime ----
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Backend binary.
COPY --from=backend-builder /build/target/release/secucall-backend /usr/local/bin/secucall-backend

# Frontend static assets (served by the backend at "/").
COPY --from=frontend-builder /app/dist /app/static

# TLS certs are mounted at /app/certs (override via TLS_CERT / TLS_KEY).
# SQLite DB lives at /app/data (override via SECUCALL_DB_PATH).
RUN mkdir -p /app/certs /app/data

EXPOSE 443/udp 443/tcp

ENV SECUCALL_BIND=0.0.0.0
ENV SECUCALL_PORT=443
ENV SECUCALL_STATIC_DIR=/app/static
ENV SECUCALL_DB_PATH=/app/data/secucall.db

ENTRYPOINT ["secucall-backend"]
