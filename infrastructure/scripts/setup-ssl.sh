#!/usr/bin/env bash
# setup-ssl.sh — automated Let's Encrypt setup for DravonSOC
# Run once on a fresh VPS with a domain pointed at this server's IP.
#
# Usage:
#   DOMAIN=soc.yourdomain.com EMAIL=admin@yourdomain.com bash setup-ssl.sh
set -euo pipefail

DOMAIN="${DOMAIN:?Set DOMAIN env var (e.g. soc.example.com)}"
EMAIL="${EMAIL:?Set EMAIL env var for Let's Encrypt notifications}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"

echo "==> DravonSOC SSL setup for ${DOMAIN}"

# 1. Start nginx with HTTP only (for ACME challenge)
echo "--> Starting services (HTTP only)..."
docker compose -f "$COMPOSE_FILE" up -d nginx certbot --no-deps

# Wait for nginx to be ready
sleep 5

# 2. Obtain the initial certificate
echo "--> Requesting Let's Encrypt certificate for ${DOMAIN}..."
docker compose -f "$COMPOSE_FILE" run --rm certbot certonly \
    --webroot \
    --webroot-path=/var/www/certbot \
    --domain "$DOMAIN" \
    --email "$EMAIL" \
    --agree-tos \
    --no-eff-email \
    --rsa-key-size 4096

echo "--> Certificate obtained. Reloading nginx with SSL..."

# 3. Reload nginx to pick up the new certificates
# First, replace ${DOMAIN} placeholder in the nginx config
CONF="infrastructure/nginx/nginx-prod.conf"
sed -i "s/\${DOMAIN}/${DOMAIN}/g" "$CONF"
echo "    nginx-prod.conf updated with domain: ${DOMAIN}"

docker compose -f "$COMPOSE_FILE" exec nginx nginx -s reload

# 4. Start all remaining services
echo "--> Starting remaining services..."
docker compose -f "$COMPOSE_FILE" up -d

# 5. Verify
echo "--> Verifying HTTPS..."
sleep 3
if curl -sSf "https://${DOMAIN}/health" > /dev/null 2>&1; then
    echo "✅ HTTPS is working: https://${DOMAIN}"
else
    echo "⚠️  Health check failed — check logs: docker compose -f $COMPOSE_FILE logs nginx"
fi

# 6. Set up weekly cert renewal via host cron
CRON_JOB="0 3 * * 1 cd $(pwd) && docker compose -f ${COMPOSE_FILE} exec certbot certbot renew --quiet && docker compose -f ${COMPOSE_FILE} exec nginx nginx -s reload"
(crontab -l 2>/dev/null; echo "$CRON_JOB") | sort -u | crontab -
echo "--> Weekly cert renewal added to crontab"

echo ""
echo "==> Setup complete!"
echo "    Dashboard:  https://${DOMAIN}"
echo "    API:        https://${DOMAIN}/api"
echo "    Health:     https://${DOMAIN}/health"
echo ""
echo "    To renew manually: docker compose -f $COMPOSE_FILE exec certbot certbot renew"
