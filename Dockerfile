# ==============================================================================
# CKM Handler: Unified Communications, Provisioning Gateway & GDPR Vault
# Multi-stage production container with native SQLite compilation
# ==============================================================================

FROM node:22-bookworm-slim AS builder

WORKDIR /app

# Install native compilation dependencies for better-sqlite3
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    make \
    g++ \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json ./
COPY src/ ./src/

# Compile TypeScript to dist/
RUN npm run build

# Keep only production dependencies; the runtime stage reuses this node_modules
# so native modules never need to be compiled without build tools.
RUN npm prune --omit=dev --no-audit --no-fund && npm cache clean --force

# ==============================================================================
# Production Runtime Stage
# ==============================================================================
FROM node:22-bookworm-slim AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/data

# Install runtime dependencies for healthchecks and TLS
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY public/ ./public/

RUN mkdir -p /data && chown -R node:node /app /data
USER node

# Persistent data directory mount point
VOLUME ["/data"]

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:3000/api/health || exit 1

CMD ["node", "dist/server.js"]
