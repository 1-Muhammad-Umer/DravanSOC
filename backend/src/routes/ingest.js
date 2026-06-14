'use strict';

/**
 * Universal Log Ingestion API
 * POST /api/ingest         — generic JSON, auto-detect, single or batch
 * POST /api/ingest/hec     — Splunk HEC compatible
 * POST /api/ingest/cef     — raw CEF lines (text/plain or JSON array)
 * POST /api/ingest/gelf    — Graylog GELF HTTP format
 * GET  /api/ingest/sources — connector library (80+ tools)
 *
 * Auth (checked in order):
 *   1. JWT Bearer token (standard web-app auth)
 *   2. X-API-Key header (matching env INGEST_API_KEY)
 *   3. Authorization: Splunk <token> (HEC compat, matching env INGEST_HEC_TOKEN)
 *   4. Open (if INGEST_OPEN=true in env — for trusted internal networks)
 */

const express  = require('express');
const router   = express.Router();
const logger   = require('../utils/logger');
const jwt      = require('jsonwebtoken');
const { query } = require('../config/database');
const { normalize, CONNECTOR_CATALOG } = require('../services/logNormalizer');
const { publishEvent }   = require('../config/kafka');
const { processLogEvent } = require('../agents/detectionAgent');
const { indexLog }        = require('../services/elasticsearchService');

// ── Ingest-specific auth middleware ──────────────────────────────────────────
const ingestAuth = async (req, res, next) => {
  // 1. JWT already resolved by upstream verifyToken (web-app requests)
  if (req.user) return next();

  // 2. X-API-Key
  const apiKey = req.headers['x-api-key'];
  if (apiKey && process.env.INGEST_API_KEY && apiKey === process.env.INGEST_API_KEY) {
    req.ingestAuth = 'api_key';
    return next();
  }

  // 3. Splunk HEC token (Authorization: Splunk <token>)
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Splunk ')) {
    const token = auth.slice(7);
    if (process.env.INGEST_HEC_TOKEN && token === process.env.INGEST_HEC_TOKEN) {
      req.ingestAuth = 'hec_token';
      return next();
    }
    // HEC always returns 403 with specific code when token is wrong
    return res.status(403).json({ text: 'Invalid HEC token', code: 3 });
  }

  // 4. Try JWT fallback (token may have been stripped from Authorization header by other middleware)
  if (auth.startsWith('Bearer ')) {
    try {
      const decoded = jwt.verify(auth.slice(7), process.env.JWT_SECRET);
      if (decoded.type === 'access') {
        const result = await query(
          `SELECT u.id, u.organization_id FROM users u WHERE u.id = $1 AND u.is_active = true`,
          [decoded.sub]
        );
        if (result.rows[0]) {
          req.user = result.rows[0];
          return next();
        }
      }
    } catch { /* invalid token, fall through */ }
  }

  // 5. Open mode (trusted network / single-org deployment)
  if (process.env.INGEST_OPEN === 'true' || process.env.SYSLOG_DEFAULT_ORG_ID) {
    req.ingestAuth = 'open';
    return next();
  }

  return res.status(401).json({ error: 'Authentication required. Provide X-API-Key, HEC token, or JWT Bearer.' });
};

router.use(ingestAuth);

// ── Helpers ───────────────────────────────────────────────────────────────────

const getOrgId = (req) =>
  req.user?.organization_id ||
  req.headers['x-organization-id'] ||
  process.env.SYSLOG_DEFAULT_ORG_ID ||
  null;

const getVendorHint = (req) =>
  req.headers['x-vendor'] ||
  req.query.vendor ||
  null;

const getFormatHint = (req) =>
  req.headers['x-format'] ||
  req.query.format ||
  null;

const pipelineEvent = async (evt, orgId, io) => {
  try {
    indexLog(evt, orgId).catch(() => {});
    await publishEvent('soc.logs.raw', { ...evt, organizationId: orgId });
  } catch {
    processLogEvent(evt, orgId, io).catch(() => {});
  }
};

const processRaw = async (raw, opts, req) => {
  const io    = req.app.get('io');
  const orgId = opts.organizationId;
  const evt   = normalize(raw, opts);
  await pipelineEvent(evt, orgId, io);
  return evt;
};

// ── POST /api/ingest  (generic — JSON object, JSON array, or raw string) ─────
router.post('/', async (req, res) => {
  const orgId = getOrgId(req);
  if (!orgId) return res.status(400).json({ error: 'Organization ID required (header X-Organization-Id or env SYSLOG_DEFAULT_ORG_ID)' });

  const vendor = getVendorHint(req);
  const format = getFormatHint(req);
  const srcIp  = req.ip;

  const body = req.body;
  const opts = { vendor, format, organizationId: orgId, sourceIp: srcIp };

  try {
    // Batch: array of events
    if (Array.isArray(body)) {
      const results = await Promise.allSettled(body.map(item => processRaw(item, opts, req)));
      const ok  = results.filter(r => r.status === 'fulfilled').length;
      const err = results.filter(r => r.status === 'rejected').length;
      return res.json({ received: body.length, ok, errors: err });
    }

    // Single event — pass full body object so structured fields (source_ip etc.) are preserved
    const raw = body.raw || (typeof body === 'string' ? body : body);
    const evt = await processRaw(raw, opts, req);
    return res.json({ ok: true, format: evt.format, vendor: evt.vendor, severity: evt.severity });

  } catch (e) {
    logger.error('Ingest error:', e.message);
    return res.status(500).json({ error: 'Ingestion failed', detail: e.message });
  }
});

// ── POST /api/ingest/hec  (Splunk HEC-compatible) ─────────────────────────────
// Splunk HEC format: { time, host, source, sourcetype, index, event: {...} }
// Also handles HEC batch: newline-delimited JSON objects
router.post('/hec', async (req, res) => {
  const orgId = getOrgId(req);
  if (!orgId) return res.status(400).json({ text: 'Token required', code: 2 });

  const srcIp = req.ip;
  const io    = req.app.get('io');

  try {
    const rawBody = req.body;
    const items   = [];

    // HEC batch is multiple top-level JSON objects (rawbody may already be parsed)
    if (Array.isArray(rawBody)) {
      items.push(...rawBody);
    } else if (rawBody && typeof rawBody === 'object') {
      items.push(rawBody);
    } else {
      // Try to parse newline-delimited JSON
      const text = String(rawBody || '');
      for (const line of text.split('\n').filter(l => l.trim())) {
        try { items.push(JSON.parse(line)); } catch { /* skip malformed */ }
      }
    }

    let count = 0;
    for (const item of items) {
      const event  = item.event || item;
      const vendor = item.sourcetype?.toLowerCase().replace(/[^a-z0-9_]/g, '_') || null;
      const opts   = { vendor, organizationId: orgId, sourceIp: item.host || srcIp };

      // Inject HEC metadata into event if present
      if (item.host && typeof event === 'object') event._host = item.host;
      if (item.time && typeof event === 'object') event._time = item.time;

      await processRaw(event, opts, req);
      count++;
    }

    // Splunk HEC success response
    return res.json({ text: 'Success', code: 0, count });

  } catch (e) {
    logger.error('HEC ingest error:', e.message);
    return res.status(500).json({ text: 'Ingest error', code: 8, error: e.message });
  }
});

// ── POST /api/ingest/cef  (raw CEF lines) ─────────────────────────────────────
// Body can be: plain text with one CEF line per line, or JSON array of CEF strings
router.post('/cef', async (req, res) => {
  const orgId = getOrgId(req);
  if (!orgId) return res.status(400).json({ error: 'Organization ID required' });

  const srcIp = req.ip;
  const body  = req.body;

  try {
    let lines = [];
    if (typeof body === 'string') {
      lines = body.split('\n').map(l => l.trim()).filter(Boolean);
    } else if (Array.isArray(body)) {
      lines = body.filter(l => typeof l === 'string');
    } else if (body?.lines) {
      lines = Array.isArray(body.lines) ? body.lines : [body.lines];
    } else {
      return res.status(400).json({ error: 'Expected plain text CEF lines or JSON array' });
    }

    const results = await Promise.allSettled(
      lines.map(line => processRaw(line, { format: 'cef', organizationId: orgId, sourceIp: srcIp }, req))
    );
    const ok  = results.filter(r => r.status === 'fulfilled').length;
    const err = results.filter(r => r.status === 'rejected').length;

    return res.json({ received: lines.length, ok, errors: err });

  } catch (e) {
    logger.error('CEF ingest error:', e.message);
    return res.status(500).json({ error: e.message });
  }
});

// ── POST /api/ingest/gelf  (Graylog GELF HTTP) ────────────────────────────────
// GELF format: { version, host, short_message, full_message, timestamp, level, _* }
router.post('/gelf', async (req, res) => {
  const orgId = getOrgId(req);
  if (!orgId) return res.status(400).json({ error: 'Organization ID required' });

  const srcIp = req.ip;

  try {
    const gelf = req.body;
    if (!gelf || typeof gelf !== 'object') {
      return res.status(400).json({ error: 'GELF JSON body required' });
    }

    // Convert GELF to a normalized event directly
    const evt = {
      timestamp:       gelf.timestamp ? new Date(gelf.timestamp * 1000).toISOString() : new Date().toISOString(),
      vendor:          'gelf',
      format:          'gelf',
      event_type:      'syslog',
      hostname:        gelf.host       || null,
      message:         gelf.short_message || gelf.full_message || '',
      severity:        gelf.level !== undefined ? ['critical','critical','critical','high','medium','medium','low','low'][gelf.level] || 'low' : 'low',
      source_ip:       gelf._src_ip   || srcIp || null,
      destination_ip:  gelf._dst_ip   || null,
      source_port:     gelf._src_port ? parseInt(gelf._src_port) : null,
      destination_port:gelf._dst_port ? parseInt(gelf._dst_port) : null,
      username:        gelf._username || gelf._user || null,
      process_name:    gelf._facility || gelf.facility_name || null,
      rule_name:       gelf._rule     || null,
      category:        gelf._category || null,
      url:             gelf._url      || null,
      file_path:       gelf._file     || null,
      bytes_in:        gelf._bytes_in  ? parseInt(gelf._bytes_in)  : null,
      bytes_out:       gelf._bytes_out ? parseInt(gelf._bytes_out) : null,
      raw:             JSON.stringify(gelf),
      parsed_fields:   gelf,
    };

    const io = req.app.get('io');
    await pipelineEvent(evt, orgId, io);

    return res.status(202).end(); // GELF HTTP expects 202 Accepted

  } catch (e) {
    logger.error('GELF ingest error:', e.message);
    return res.status(500).json({ error: e.message });
  }
});

// ── GET /api/ingest/sources  (connector catalog) ──────────────────────────────
router.get('/sources', (req, res) => {
  const { category, format, transport } = req.query;

  let connectors = CONNECTOR_CATALOG;
  if (category)  connectors = connectors.filter(c => c.category.toLowerCase().includes(category.toLowerCase()));
  if (format)    connectors = connectors.filter(c => c.format.toLowerCase().includes(format.toLowerCase()));
  if (transport) connectors = connectors.filter(c => c.transport.toLowerCase().includes(transport.toLowerCase()));

  const byCategory = {};
  for (const c of connectors) {
    if (!byCategory[c.category]) byCategory[c.category] = [];
    byCategory[c.category].push(c);
  }

  return res.json({
    total: connectors.length,
    categories: Object.keys(byCategory).length,
    syslog_endpoint: { host: req.hostname, udp_port: process.env.SYSLOG_PORT || 5514, tcp_port: process.env.SYSLOG_PORT || 5514 },
    http_base: `${req.protocol}://${req.get('host')}/api/ingest`,
    kafka_topic: 'soc.logs.raw',
    connectors: byCategory,
  });
});

module.exports = router;
