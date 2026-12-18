# syntax=docker/dockerfile:1
FROM rust:1-alpine AS build

RUN apk add --no-cache build-base musl-dev
WORKDIR /src

# Cache dependency compilation separately from application sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'pub fn _stub() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --locked --release \
    && rm -rf src target/release/bot-hub target/release/deps/bot_hub*

COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --locked --release

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g 1000 app \
    && adduser -S -u 1000 -G app -H -s /sbin/nologin app \
    && mkdir -p /data \
    && chown 1000:1000 /data \
    && chmod 700 /data

COPY --from=build /src/target/release/bot-hub /usr/local/bin/bot-hub

USER 1000:1000
WORKDIR /data
ENV TZ=Asia/Seoul \
    BOT_HUB_BIND=0.0.0.0:8787 \
    BOT_HUB_DB_PATH=/data/bot-hub.db \
    RUST_LOG=info

EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8787/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/bot-hub"]
