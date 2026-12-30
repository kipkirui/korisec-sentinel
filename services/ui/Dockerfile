# KoriSec UI — web dashboard (§9.3)
FROM node:20-alpine

WORKDIR /app

# Phase 0: static placeholder UI. Phase 1 builds a real React/Vue dashboard
# that consumes the control plane API and SSE streams.
COPY . .

RUN npm install 2>/dev/null || true

EXPOSE 80
CMD ["node", "server.js"]
