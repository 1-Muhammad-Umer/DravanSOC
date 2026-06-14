/**
 * DravonSOC k6 Load Test
 *
 * Usage:
 *   BASE_URL=http://localhost:5000 TEST_EMAIL=admin@test.com TEST_PASS=password k6 run k6-load-test.js
 *
 * Stages:
 *   0→2 min:  Ramp to 20 VUs  (warm-up)
 *   2→8 min:  Hold at 50 VUs  (sustained load)
 *   8→10 min: Spike to 150 VUs (burst)
 *   10→12 min: Ramp down to 0
 *
 * Thresholds (fail if exceeded):
 *   - 95th percentile response < 500ms
 *   - Error rate < 2%
 *   - Auth success rate ≥ 95%
 */
import http   from 'k6/http';
import ws     from 'k6/ws';
import { check, sleep, group } from 'k6';
import { Rate, Trend, Counter } from 'k6/metrics';
import { randomItem, randomIntBetween } from 'https://jslib.k6.io/k6-utils/1.4.0/index.js';

const BASE_URL   = __ENV.BASE_URL   || 'http://localhost:5000';
const TEST_EMAIL = __ENV.TEST_EMAIL || 'admin@test.com';
const TEST_PASS  = __ENV.TEST_PASS  || 'password';
const WS_URL     = __ENV.WS_URL     || 'ws://localhost:5000';

// ── Custom metrics ─────────────────────────────────────────────────────────────
const authSuccess   = new Rate('auth_success_rate');
const apiErrors     = new Counter('api_errors_total');
const dashboardTime = new Trend('dashboard_load_time', true);
const alertLoadTime = new Trend('alert_list_load_time', true);
const wsConnTime    = new Trend('websocket_connect_time', true);

// ── Load profile ───────────────────────────────────────────────────────────────
export const options = {
  stages: [
    { duration: '2m',  target: 20  },   // ramp up
    { duration: '6m',  target: 50  },   // sustained
    { duration: '2m',  target: 150 },   // spike
    { duration: '2m',  target: 0   },   // ramp down
  ],
  thresholds: {
    http_req_duration:       ['p(95)<500', 'p(99)<1500'],
    http_req_failed:         ['rate<0.02'],
    auth_success_rate:       ['rate>0.95'],
    dashboard_load_time:     ['p(95)<800'],
    alert_list_load_time:    ['p(95)<600'],
  },
};

// ── Authentication ─────────────────────────────────────────────────────────────
function login() {
  const res = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: TEST_EMAIL, password: TEST_PASS }),
    { headers: { 'Content-Type': 'application/json' } }
  );

  const ok = check(res, {
    'login 200':    (r) => r.status === 200,
    'has token':    (r) => !!r.json('token'),
  });

  authSuccess.add(ok);
  if (!ok) apiErrors.add(1);
  return res.json('token');
}

// ── Main VU scenario ───────────────────────────────────────────────────────────
export default function () {
  const token = login();
  if (!token) { sleep(2); return; }

  const headers = {
    'Authorization': `Bearer ${token}`,
    'Content-Type':  'application/json',
  };

  sleep(randomIntBetween(1, 3));

  // ── Dashboard ──────────────────────────────────────────────────────────────
  group('dashboard', () => {
    const start = Date.now();
    const res   = http.get(`${BASE_URL}/api/dashboard/stats`, { headers });
    dashboardTime.add(Date.now() - start);
    check(res, { 'dashboard 200': (r) => r.status === 200 });
    if (res.status !== 200) apiErrors.add(1);
    sleep(1);
  });

  // ── Alerts list ────────────────────────────────────────────────────────────
  group('alerts', () => {
    const start  = Date.now();
    const page   = randomIntBetween(1, 5);
    const res    = http.get(`${BASE_URL}/api/alerts?page=${page}&limit=25`, { headers });
    alertLoadTime.add(Date.now() - start);
    check(res, { 'alerts 200': (r) => r.status === 200 });
    if (res.status !== 200) apiErrors.add(1);
    sleep(randomIntBetween(1, 3));
  });

  // ── Incidents ──────────────────────────────────────────────────────────────
  group('incidents', () => {
    const res = http.get(`${BASE_URL}/api/incidents?status=open&limit=20`, { headers });
    check(res, { 'incidents 200': (r) => r.status === 200 });
    if (res.status !== 200) apiErrors.add(1);
    sleep(1);
  });

  // ── Agents ────────────────────────────────────────────────────────────────
  group('agents', () => {
    const res = http.get(`${BASE_URL}/api/agents`, { headers });
    check(res, { 'agents 200': (r) => r.status === 200 });
    sleep(1);
  });

  // ── Executive KPIs (30% of VUs hit this — expensive endpoint) ─────────────
  if (Math.random() < 0.3) {
    group('executive', () => {
      const res = http.get(`${BASE_URL}/api/executive/kpis?days=7`, { headers });
      check(res, { 'kpis 200': (r) => r.status === 200 });
      sleep(2);
    });
  }

  // ── MITRE coverage (20% of VUs) ───────────────────────────────────────────
  if (Math.random() < 0.2) {
    group('mitre', () => {
      const res = http.get(`${BASE_URL}/api/mitre/coverage?days=30`, { headers });
      check(res, { 'mitre 200': (r) => r.status === 200 });
      sleep(1);
    });
  }

  sleep(randomIntBetween(2, 5));
}

// ── WebSocket scenario (10% of VUs) ───────────────────────────────────────────
export function wsScenario() {
  const token = login();
  if (!token) return;

  const start = Date.now();
  const res   = ws.connect(`${WS_URL}/socket.io/?EIO=4&transport=websocket`, {
    headers: { Authorization: `Bearer ${token}` },
  }, (socket) => {
    wsConnTime.add(Date.now() - start);

    socket.on('open', () => {
      socket.send('40');   // Socket.IO handshake
    });

    socket.setTimeout(() => { socket.close(); }, 30_000);
  });

  check(res, { 'ws connected': (r) => r && r.status === 101 });
  sleep(5);
}
