#!/bin/bash
# ============================================================
# SOC Platform — Deploy Script  
# Run from project root: ./infrastructure/scripts/deploy.sh [--fresh]
# ============================================================
set -e

BOLD='\033[1m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}✓ $1${NC}"; }
warn() { echo -e "${YELLOW}⚠️  $1${NC}"; }
fail() { echo -e "${RED}❌ $1${NC}"; exit 1; }

echo -e "${BOLD}🚀 SOC Platform Deployment${NC}"
echo "================================"

[ ! -f "docker-compose.yml" ] && fail "Run from soc-platform root directory"
command -v docker >/dev/null 2>&1 || fail "Docker required"
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 required"

[ ! -f backend/.env ] && cp backend/.env.example backend/.env && warn "Created backend/.env"
set -a; source backend/.env; set +a

DB_USER="${DB_USER:-soc_user}"
DB_NAME="${DB_NAME:-soc_platform}"
DB_PASS="${DB_PASSWORD:-soc_dev_password_2024}"

FRESH=false
for arg in "$@"; do [ "$arg" = "--fresh" ] && FRESH=true; done

if [ "$FRESH" = true ]; then
  warn "Removing existing containers and volumes..."
  docker compose down -v --remove-orphans 2>/dev/null || true
fi

# ── 1. Build (gracefully handle network failures) ─────────────────────────────
echo -e "\n${BOLD}1. Building images...${NC}"
docker compose build backend frontend 2>&1 | grep -E "FINISHED|ERROR|error" || warn "Using cached images"

# ── 2. Start postgres + redis ─────────────────────────────────────────────────
echo -e "\n${BOLD}2. Starting postgres and redis...${NC}"
docker compose up -d postgres redis

# ── 3. Wait for postgres ──────────────────────────────────────────────────────
echo -e "\n${BOLD}3. Waiting for PostgreSQL...${NC}"
for i in $(seq 1 30); do
  docker compose exec -T postgres pg_isready -U "$DB_USER" -d "$DB_NAME" >/dev/null 2>&1 \
    && { ok "PostgreSQL ready"; break; }
  printf '.'; sleep 2
  [ $i -eq 30 ] && { echo; docker compose logs postgres | tail -10; fail "PostgreSQL timed out"; }
done

# ── 4. Apply schema ───────────────────────────────────────────────────────────
echo -e "\n${BOLD}4. Applying database schema...${NC}"
docker compose exec -T postgres bash -c "psql -U $DB_USER -d $DB_NAME" \
  < backend/src/database/schema.sql 2>&1 | grep -v "^$" | grep -v "already exists" | grep -v "^NOTICE" || true

TABLE_COUNT=$(docker compose exec -T postgres bash -c \
  "psql -U $DB_USER -d $DB_NAME -tAc \"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public'\"" \
  2>/dev/null | tr -d '[:space:]')
[ "${TABLE_COUNT:-0}" -lt 10 ] && fail "Schema failed — only ${TABLE_COUNT} tables"
ok "Schema ready (${TABLE_COUNT} tables)"

# ── 5. Start all services ─────────────────────────────────────────────────────
echo -e "\n${BOLD}5. Starting all services...${NC}"
docker compose up -d

# ── 6. Wait for backend ───────────────────────────────────────────────────────
echo -e "\n${BOLD}6. Waiting for backend API...${NC}"
for i in $(seq 1 40); do
  curl -sf http://localhost:5000/health >/dev/null 2>&1 \
    && { ok "Backend healthy"; break; }
  printf '.'; sleep 3
  [ $i -eq 40 ] && { echo; docker compose logs --tail=30 backend; fail "Backend failed"; }
done

# ── 7. Seed demo data (after backend is up so DB connection works) ─────────────
echo -e "\n${BOLD}7. Seeding demo data...${NC}"
docker compose exec -T postgres bash -c \
  "psql -U $DB_USER -d $DB_NAME -tAc \"SELECT COUNT(*) FROM users WHERE email='admin@demo.com'\"" \
  2>/dev/null | grep -q "^1$" \
  && warn "Demo data already exists — skipping seed" \
  || {
    docker compose run --rm \
      -e DB_HOST=postgres -e DB_USER="$DB_USER" -e DB_PASSWORD="$DB_PASS" \
      -e DB_NAME="$DB_NAME" -e DB_PORT=5432 -e DB_SSL=false \
      --no-deps backend node src/database/seed.js \
      && ok "Seed complete" \
      || warn "Seed had errors — check logs"
  }

# ── 8. Verify login ───────────────────────────────────────────────────────────
echo -e "\n${BOLD}8. Verifying login...${NC}"
sleep 2
HTTP=$(curl -s -o /dev/null -w "%{http_code}" \
  -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@demo.com","password":"Demo@12345!"}' 2>/dev/null)
[ "$HTTP" = "200" ] && ok "Login working!" \
  || { warn "Login returned HTTP $HTTP"; echo "  Run: docker compose logs backend"; }

echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════╗"
echo "║  ✅  SOC Platform is LIVE!               ║"
echo -e "╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  🌐  ${BOLD}http://localhost:8080${NC}"
echo ""
echo "  admin@demo.com    / Demo@12345!"
echo "  analyst@demo.com  / Demo@12345!"
echo ""
echo "  docker compose logs -f backend   # live logs"
echo "  docker compose ps                # status"
echo "  docker compose down              # stop"
