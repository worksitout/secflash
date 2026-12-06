# Image for the SecFlash front door: builds the dashboard, then Caddy serves it, proxies
# /api to the api service and gets the HTTPS certificate for SECFLASH_DOMAIN.
# Base images pinned by digest; npm packages by web/pnpm-lock.yaml.
# Uses: web/, infra/caddy/Caddyfile. Used by: docker-compose.yml (web service).
# node:22.23.3-alpine
FROM node:22.23.3-alpine@sha256:0a7108bf6c7bf5de370ffb1a3ed6be93d405b43ff159f681a8d18c0e2bc2e402 AS build
WORKDIR /web
# Same pnpm major as CI and local dev (pnpm 11 adds a release-age policy the lockfile predates).
RUN corepack enable && corepack prepare pnpm@10.28.0 --activate
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web ./
RUN pnpm build

# caddy:2.11.7-alpine
FROM caddy:2.11.7-alpine@sha256:d8542f48d34a9cf4e4c11a478865229840e87e4c96ea3f439101f31a5d35f75f
COPY infra/caddy/ /etc/caddy/
COPY --from=build /web/dist /srv
