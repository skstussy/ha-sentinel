FROM node:24-bookworm-slim AS builder
WORKDIR /opt/sentinel
COPY package.json package-lock.json ./
RUN npm ci --include=dev --no-audit --no-fund
COPY index.html shared.mjs demo.mjs ./
COPY src ./src
COPY public ./public
RUN npm run build && npm prune --omit=dev --no-audit --no-fund

FROM node:24-bookworm-slim
WORKDIR /opt/sentinel
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8099 DATA_DIR=/data
COPY --from=builder /opt/sentinel/node_modules ./node_modules
COPY --from=builder /opt/sentinel/dist ./dist
COPY *.mjs package.json ./
COPY src/insights.mjs ./src/insights.mjs
RUN mkdir -p /data && chown node:node /data
EXPOSE 8099
CMD ["node","server.mjs"]
