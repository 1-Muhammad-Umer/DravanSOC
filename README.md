# SOC Platform — Autonomous AI Security Operations Center

> **Enterprise-grade, subscription-based AI SOC platform with multi-agent threat detection, SOAR automation, and human-in-the-loop approvals.**

---

## Architecture Overview

```
Data Sources (Firewall/Endpoint/Server/Cloud/Network)
    ↓
Log Collector → API Gateway → Kafka Event Stream
    ↓                               ↓
ElasticSearch               AI Orchestration Brain
(Log Storage)               (Task Scheduler → Agent Router → Decision Engine)
                                    ↓
                    ┌───────────────┼───────────────┐
                    ↓               ↓               ↓
              Detection        Anomaly           Behavior
              Agent            Detection         Analysis
                    ↓               ↓               ↓
              Threat Intel     Risk Scoring      Response
              (VT + OTX)       Agent             Agent
                                    ↓
                    ┌───────────────┼───────────────┐
                    ↓               ↓               ↓
              Incident         SOAR              Explainable
              Manager          Automation        AI (summary/
                               (Playbooks)       chain/root cause)
                                    ↓
                         Human Approval Dashboard
                                    ↓
                         Real-Time SOC Dashboard
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Frontend** | React 18, React Query, Zustand, Recharts, Socket.IO client |
| **Backend** | Node.js 20, Express 4, JWT auth, Socket.IO |
| **Database** | PostgreSQL 16 (primary), Redis 7 (cache/sessions) |
| **Search** | Elasticsearch 8 (log storage & search) |
| **Streaming** | Apache Kafka (event pipeline) |
| **AI** | Claude API (incident analysis, report generation) |
| **Billing** | Stripe (subscriptions, webhooks) |
| **Alerts** | Nodemailer (SMTP), Telegram Bot API |
| **Threat Intel** | VirusTotal API, AlienVault OTX, AbuseIPDB |
| **Infra** | Docker Compose, Nginx (reverse proxy + SSL) |

---

## Project Structure

```
soc-platform/
├── backend/
│   ├── src/
│   │   ├── server.js                 # Express app entry point
│   │   ├── config/
│   │   │   ├── database.js           # PostgreSQL pool
│   │   │   ├── redis.js              # Redis client
│   │   │   └── kafka.js              # Kafka producer/consumer
│   │   ├── middleware/
│   │   │   ├── auth.js               # JWT verification
│   │   │   ├── rbac.js               # Role-based access control
│   │   │   ├── rateLimiter.js        # Express rate limiting
│   │   │   └── errorHandler.js       # Global error handler
│   │   ├── routes/
│   │   │   ├── auth.js               # Register, login, refresh, reset
│   │   │   ├── incidents.js          # Incident CRUD + AI analysis
│   │   │   ├── alerts.js             # Alert management
│   │   │   ├── agents.js             # AI agent control
│   │   │   ├── approvals.js          # Human approval workflow
│   │   │   ├── dashboard.js          # KPI aggregation
│   │   │   ├── logs.js               # Log ingestion + ES search
│   │   │   ├── reports.js            # Report generation
│   │   │   ├── subscriptions.js      # Stripe billing
│   │   │   ├── threatIntel.js        # IOC database
│   │   │   ├── playbooks.js          # SOAR playbooks
│   │   │   ├── audit.js              # Audit trail
│   │   │   ├── admin.js              # User management
│   │   │   └── webhooks.js           # Stripe webhooks
│   │   ├── services/
│   │   │   ├── aiAnalysisService.js  # Claude API integration
│   │   │   ├── threatIntelService.js # VT + OTX enrichment
│   │   │   ├── notificationService.js# Email + Telegram
│   │   │   ├── emailService.js       # SMTP templates
│   │   │   ├── socketService.js      # Real-time WebSocket
│   │   │   ├── auditService.js       # Audit log writer
│   │   │   └── scheduledJobs.js      # Cron jobs
│   │   ├── agents/
│   │   │   └── detectionAgent.js     # ML/rules detection engine
│   │   ├── database/
│   │   │   ├── schema.sql            # Full PostgreSQL schema
│   │   │   ├── migrate.js            # Migration runner
│   │   │   └── seed.js               # Demo data seeder
│   │   └── utils/
│   │       └── logger.js             # Winston logger
│   ├── .env.example                  # Environment template
│   ├── Dockerfile
│   └── package.json
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx                   # Routes + providers
│   │   ├── index.js                  # Entry point
│   │   ├── styles/globals.css        # Design system CSS
│   │   ├── store/
│   │   │   ├── authStore.js          # Zustand auth state
│   │   │   └── socketStore.js        # WebSocket state
│   │   ├── utils/api.js              # Axios + auto-refresh
│   │   ├── components/
│   │   │   ├── shared/
│   │   │   │   ├── AppLayout.jsx     # Sidebar + topbar
│   │   │   │   └── LoadingScreen.jsx
│   │   │   └── auth/AuthLayout.jsx   # Auth page wrapper
│   │   └── pages/
│   │       ├── LandingPage.jsx       # Marketing + pricing
│   │       ├── DashboardPage.jsx     # SOC overview KPIs
│   │       ├── IncidentsPage.jsx     # Incident list
│   │       ├── AgentsPage.jsx        # AI agent fleet
│   │       ├── ApprovalsPage.jsx     # Human approval queue
│   │       ├── BillingPage.jsx       # Stripe subscription
│   │       └── stubs/AllPages.jsx    # All other pages
│   ├── public/index.html
│   ├── Dockerfile
│   └── package.json
│
├── infrastructure/
│   ├── nginx/nginx.conf              # Reverse proxy + SSL
│   └── scripts/deploy.sh            # One-command deploy
│
└── docker-compose.yml               # Full stack orchestration
```

---

## Quick Start (Local Development)

### Prerequisites
- Docker & Docker Compose v2
- Node.js 20+ (for local dev without Docker)

### 1. Clone and configure
```bash
git clone https://github.com/yourorg/soc-platform.git
cd soc-platform
cp backend/.env.example backend/.env
# Edit backend/.env — at minimum set DB_PASSWORD, JWT_SECRET, JWT_REFRESH_SECRET
```

### 2. Deploy with one command
```bash
chmod +x infrastructure/scripts/deploy.sh
./infrastructure/scripts/deploy.sh --fresh
```

### 3. Access the platform
- **App**: http://localhost
- **API**: http://localhost:5000
- **Login**: admin@demo.com / Demo@12345!

---

## Production Deployment

### Environment Variables (Required)

```env
# Database
DB_HOST=your-postgres-host
DB_PASSWORD=strong-random-password

# JWT (generate with: openssl rand -hex 64)
JWT_SECRET=64-char-random-string
JWT_REFRESH_SECRET=different-64-char-string

# Stripe
STRIPE_SECRET_KEY=sk_live_...
STRIPE_WEBHOOK_SECRET=whsec_...

# Email
SMTP_HOST=smtp.sendgrid.net
SMTP_USER=apikey
SMTP_PASS=your-sendgrid-key
SMTP_FROM=noc@yourdomain.com

# AI
ANTHROPIC_API_KEY=sk-ant-...

# Threat Intel (optional but recommended)
VIRUSTOTAL_API_KEY=...
OTX_API_KEY=...
```

### SSL Setup
```bash
# With Let's Encrypt (certbot)
certbot certonly --standalone -d yourdomain.com
cp /etc/letsencrypt/live/yourdomain.com/fullchain.pem infrastructure/nginx/ssl/
cp /etc/letsencrypt/live/yourdomain.com/privkey.pem infrastructure/nginx/ssl/

# Update infrastructure/nginx/nginx.conf: server_name yourdomain.com
```

### Stripe Webhook Setup
1. Go to Stripe Dashboard → Developers → Webhooks
2. Add endpoint: `https://yourdomain.com/api/webhooks/stripe`
3. Listen for: `checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`, `invoice.payment_failed`
4. Copy webhook secret → `STRIPE_WEBHOOK_SECRET` in `.env`

### Log Ingestion API

Send security logs to the platform via REST:

```bash
# Single event
curl -X POST https://yourdomain.com/api/logs/ingest \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "event": {
      "source_ip": "185.220.101.45",
      "destination_ip": "10.0.1.50",
      "protocol": "ssh",
      "action": "failed_auth",
      "count": 15,
      "timestamp": "2025-01-15T10:30:00Z"
    },
    "source": "firewall"
  }'

# Batch events
curl -X POST https://yourdomain.com/api/logs/ingest \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"events": [...], "source": "endpoint-agent"}'
```

---

## Subscription Tiers

| Feature | Starter ($99/mo) | Professional ($499/mo) | Enterprise ($1,999/mo) |
|---|---|---|---|
| AI Agents | 3 | 10 | Unlimited |
| Events/month | 1M | 50M | Unlimited |
| Data Retention | 30 days | 90 days | 1 year |
| Seats | 5 | 25 | Unlimited |
| Threat Intel Feeds | ❌ | ✅ | ✅ |
| SOAR / Playbooks | ❌ | ✅ | ✅ |
| API Access | ❌ | ✅ | ✅ |
| SSO/SAML | ❌ | ❌ | ✅ |
| Dedicated Support | ❌ | ❌ | ✅ |

---

## User Roles

| Role | Permissions |
|---|---|
| `super_admin` | Full platform access |
| `admin` | Org management, billing, user management |
| `responder` | Approve actions, manage incidents |
| `analyst` | View + create incidents, acknowledge alerts |
| `auditor` | Read-only + audit trail |
| `viewer` | Dashboard read-only |

---

## API Reference

### Authentication
```
POST /api/auth/register          Create organization + admin account
POST /api/auth/login             Login → access + refresh tokens
POST /api/auth/refresh           Rotate refresh token
POST /api/auth/logout            Revoke refresh token
POST /api/auth/forgot-password   Send reset email
POST /api/auth/reset-password    Reset with token
GET  /api/auth/verify-email      Verify email address
```

### Incidents
```
GET    /api/incidents                List (filtered, paginated)
GET    /api/incidents/:id            Get with alerts, comments, IOCs
POST   /api/incidents                Create
PATCH  /api/incidents/:id            Update status/severity/assignment
POST   /api/incidents/:id/comments   Add comment
POST   /api/incidents/:id/analyze    Trigger AI re-analysis [PRO]
```

### Subscriptions
```
GET  /api/subscriptions/current      Current subscription
GET  /api/subscriptions/plans        All plan details
POST /api/subscriptions/create-checkout  Start Stripe checkout
POST /api/subscriptions/portal           Open billing portal
```

---

## Monitoring & Observability

```bash
# View all logs
docker compose logs -f

# API health
curl http://localhost:5000/health

# Database connections
docker compose exec postgres psql -U soc_user -d soc_platform -c "SELECT count(*) FROM pg_stat_activity;"

# Redis
docker compose exec redis redis-cli -a YOUR_PASSWORD ping
```

---

## License
Proprietary — All rights reserved. Contact hello@socplatform.io for licensing.
