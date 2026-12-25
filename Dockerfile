# First-party UI and API container candidate. Official multi-architecture
# image digest verified from Docker registry metadata on 2026-12-25.
ARG NODE_BASE=node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
FROM ${NODE_BASE} AS client-build
WORKDIR /build/client
COPY client/package.json client/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY client/ ./
RUN npm run build

FROM ${NODE_BASE} AS server-deps
WORKDIR /build/server
COPY server/package.json server/package-lock.json ./
RUN npm ci --omit=dev --no-fund --no-audit

FROM ${NODE_BASE} AS runtime
WORKDIR /app
ENV NODE_ENV=production PORT=5000 GRS_WORKFLOW_ENABLED=false PUBLIC_REGISTRATION_ENABLED=false
COPY --chown=node:node server/ /app/server/
COPY --from=server-deps --chown=node:node /build/server/node_modules /app/server/node_modules
COPY --from=client-build --chown=node:node /build/client/dist /app/client/dist
USER node
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD node -e "fetch('http://127.0.0.1:5000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
WORKDIR /app/server
CMD ["node","server.js"]
