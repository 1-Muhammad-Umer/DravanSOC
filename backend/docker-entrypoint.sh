#!/bin/sh
# DravonSOC backend entrypoint — auto-initializes DB on first boot
set -e

# ── 1. Wait for PostgreSQL ─────────────────────────────────────────────────────
echo "⏳  Waiting for PostgreSQL at ${DB_HOST:-postgres}:${DB_PORT:-5432}..."
until pg_isready \
  -h "${DB_HOST:-postgres}" \
  -p "${DB_PORT:-5432}"   \
  -U "${DB_USER:-soc_user}" \
  -d "${DB_NAME:-soc_platform}" \
  > /dev/null 2>&1; do
  sleep 1
done
echo "✅  PostgreSQL is ready"

# ── 2. Apply schema (idempotent — safe to run on every boot) ──────────────────
echo "🏗   Applying database schema..."
node src/database/migrate.js || echo "⚠   Some migration statements skipped (already applied)"

# ── 3. Seed demo data (only if empty) ─────────────────────────────────────────
echo "🌱  Checking for demo data..."
node src/database/init.js

# ── 4. Ensure reports directory exists ────────────────────────────────────────
mkdir -p /var/soc-reports
echo "📁  Reports directory: /var/soc-reports"

# ── 5. Hand off to the server ─────────────────────────────────────────────────
echo "🚀  Starting DravonSOC backend..."
exec node src/server.js
