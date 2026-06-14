FROM node:20-alpine AS base
WORKDIR /app
RUN apk add --no-cache curl postgresql-client

FROM base AS deps
COPY package.json ./
RUN npm install --omit=dev

FROM base AS production
ENV NODE_ENV=production
RUN addgroup -g 1001 -S nodejs && adduser -S nodeuser -u 1001
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN mkdir -p /var/log/soc-platform /var/soc-reports \
    && chown -R nodeuser:nodejs /var/log/soc-platform /var/soc-reports \
    && chmod +x docker-entrypoint.sh
USER nodeuser
EXPOSE 5000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s \
  CMD curl -f http://localhost:5000/health || exit 1
ENTRYPOINT ["./docker-entrypoint.sh"]
