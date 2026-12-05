# AgentShield web console (Next.js). Public entry point; it reaches the
# gateway server-side through AGENTSHIELD_API_URL (C21).
FROM node:22-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev

FROM node:22-slim
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    ASG_SESSION_STORE=/data/sessions.json
WORKDIR /app
COPY --from=build --chown=node:node /app/package.json ./
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/.next ./.next
COPY --from=build --chown=node:node /app/public ./public
COPY --from=build --chown=node:node /app/next.config.ts ./
# Server-side sessions survive a restart when /data is a volume (C7).
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/login').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
# instrumentation.ts refuses to start on a bad config (missing
# AGENTSHIELD_API_URL, short or shared passwords).
CMD ["sh", "-c", "exec node_modules/.bin/next start -p \"$PORT\""]
