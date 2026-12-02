FROM node:22-slim AS ui-builder
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@12.9.1 --activate
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY scripts/build-error-assets.mjs scripts/build-error-assets.mjs
COPY packages/ui/src/styles/theme.css packages/ui/src/styles/theme.css
COPY assets/styles/ assets/styles/
COPY assets/views/error.html assets/views/error.html
RUN pnpm build:error-css

FROM rust:1.100-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . .
COPY --from=ui-builder /app/assets/static /app/assets/static
RUN cargo build --release --bin identity --features oidc-conformance,allow-none-alg

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/identity /usr/local/bin/identity
COPY --from=builder /app/assets /app/assets
COPY --from=builder /app/config /app/config
WORKDIR /app
CMD ["identity"]
