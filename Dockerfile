# BBLG SharePoint MCP connector, hosted mode (remote MCP over HTTPS with per-user Microsoft sign-in).
# Build:  docker build -t bblg-sharepoint-mcp .
# Run:    see docker-compose.yml and DEPLOY.md (Caddy in front terminates HTTPS).

FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

FROM node:22-bookworm-slim
ENV NODE_ENV=production \
    MCP_TRANSPORT=http \
    HOST=0.0.0.0 \
    PORT=8080 \
    DATA_DIR=/data/store \
    LOG_DIR=/data/logs \
    EMERGENCY_STATE_DIR=/data/state \
    TOKEN_REVOCATION_DIR=/data/state
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json LICENSE THIRD_PARTY_NOTICES.md ./
COPY build ./build
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "build/main.js"]
