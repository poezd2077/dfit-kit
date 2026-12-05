# Один образ на ядро и оба сервиса: какую программу запускать, задаёт command в compose.
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY frontend ./
COPY permissions.json /permissions.json
RUN npm run build

FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock permissions.json ./
COPY core core
COPY services services
RUN cargo build --release --workspace

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 tip
WORKDIR /app
COPY --from=build /src/target/release/tip-core /src/target/release/tip-hash-service /src/target/release/tip-search-service /src/target/release/tip-graph-service /usr/local/bin/
COPY --from=web /web/dist web
USER tip
CMD ["tip-core"]
