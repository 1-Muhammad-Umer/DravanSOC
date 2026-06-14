'use strict';
const client = require('prom-client');
const logger = require('../utils/logger');

// Use a dedicated registry so we don't pollute the default one
const register = new client.Registry();
register.setDefaultLabels({ app: 'dravonsoc', version: process.env.npm_package_version || '1.0.0' });

// Collect default Node.js metrics (event loop lag, GC, heap, etc.)
client.collectDefaultMetrics({ register });

// ── Custom metrics ─────────────────────────────────────────────────────────────

const httpRequestsTotal = new client.Counter({
  name:       'http_requests_total',
  help:       'Total HTTP requests',
  labelNames: ['method', 'route', 'status'],
  registers:  [register],
});

const httpRequestDuration = new client.Histogram({
  name:       'http_request_duration_seconds',
  help:       'HTTP request duration in seconds',
  labelNames: ['method', 'route', 'status'],
  buckets:    [0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers:  [register],
});

const activeConnections = new client.Gauge({
  name:      'active_connections_total',
  help:      'Currently active HTTP connections',
  registers: [register],
});

const alertsCreated = new client.Counter({
  name:      'alerts_created_total',
  help:      'Total alerts created by severity',
  labelNames: ['severity'],
  registers: [register],
});

const incidentsCreated = new client.Counter({
  name:      'incidents_created_total',
  help:      'Total incidents created by severity',
  labelNames: ['severity'],
  registers: [register],
});

const agentCycles = new client.Counter({
  name:      'agent_cycles_total',
  help:      'AI agent cycle completions',
  labelNames: ['agent_type', 'result'],
  registers: [register],
});

const dbQueryDuration = new client.Histogram({
  name:      'db_query_duration_seconds',
  help:      'PostgreSQL query duration in seconds',
  labelNames: ['operation'],
  buckets:   [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1],
  registers: [register],
});

const socketConnections = new client.Gauge({
  name:      'websocket_connections_active',
  help:      'Currently active WebSocket connections',
  registers: [register],
});

const logEventsProcessed = new client.Counter({
  name:      'log_events_processed_total',
  help:      'Total log events processed by the detection pipeline',
  registers: [register],
});

// ── Express middleware that records every request ─────────────────────────────

function httpMetricsMiddleware(req, res, next) {
  const start = process.hrtime.bigint();
  activeConnections.inc();

  res.on('finish', () => {
    activeConnections.dec();
    // Normalise dynamic segments so cardinality stays bounded
    const route  = req.route?.path || req.path.replace(/[0-9a-f-]{8,}/gi, ':id');
    const labels = { method: req.method, route, status: String(res.statusCode) };
    httpRequestsTotal.inc(labels);
    httpRequestDuration.observe(labels, Number(process.hrtime.bigint() - start) / 1e9);
  });

  next();
}

// ── Convenience recorders called from service code ────────────────────────────

const recordAlert    = (severity) => alertsCreated.inc({ severity });
const recordIncident = (severity) => incidentsCreated.inc({ severity });
const recordAgentCycle = (agentType, result) => agentCycles.inc({ agent_type: agentType, result });
const recordLogEvent   = () => logEventsProcessed.inc();
const setSocketCount   = (n) => socketConnections.set(n);

async function getMetrics() {
  return register.metrics();
}

function getContentType() {
  return register.contentType;
}

module.exports = {
  httpMetricsMiddleware,
  recordAlert,
  recordIncident,
  recordAgentCycle,
  recordLogEvent,
  setSocketCount,
  getMetrics,
  getContentType,
  dbQueryDuration,
};
