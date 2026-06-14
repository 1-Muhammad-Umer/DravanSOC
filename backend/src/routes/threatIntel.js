'use strict';
const express = require('express');
const router  = express.Router();
const { query }            = require('../config/database');
const { requireMinRole } = require('../middleware/rbac');
const {
  enrichIP,
  checkVirusTotal,
  checkOTX,
  pullOTXFeed,
  batchEnrichWithVT,
  getThreatIntelStats,
} = require('../services/threatIntelService');
const logger = require('../utils/logger');

// ── GET /api/threat-intel/stats — dashboard KPIs ──────────────────────────────
router.get('/stats', async (req, res) => {
  try {
    const stats = await getThreatIntelStats(req.user.organization_id);
    res.json(stats);
  } catch (err) {
    logger.error('TI stats error:', err.message);
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

// ── GET /api/threat-intel/iocs — paginated IOC list ───────────────────────────
router.get('/iocs', async (req, res) => {
  try {
    const { search, ioc_type, severity, page = 1, limit = 50 } = req.query;
    const offset = (page - 1) * limit;
    const orgId  = req.user.organization_id;

    const conditions = ['(organization_id = $1 OR organization_id IS NULL)', 'active = TRUE'];
    const params     = [orgId];
    let idx = 2;

    if (ioc_type) { conditions.push(`ioc_type = $${idx++}`);  params.push(ioc_type); }
    if (severity)  { conditions.push(`severity = $${idx++}`); params.push(severity); }
    if (search)    { conditions.push(`value ILIKE $${idx++}`); params.push(`%${search}%`); }

    const where = conditions.join(' AND ');
    const [rows, total] = await Promise.all([
      query(
        `SELECT id, ioc_type, value, threat_type, severity, confidence, source,
                description, tags, vt_score, otx_pulse_count, first_seen, last_seen, created_at
         FROM threat_intel_iocs WHERE ${where}
         ORDER BY last_seen DESC LIMIT $${idx} OFFSET $${idx + 1}`,
        [...params, limit, offset]
      ),
      query(`SELECT COUNT(*)::int AS total FROM threat_intel_iocs WHERE ${where}`, params),
    ]);

    res.json({ data: rows.rows, pagination: { total: total.rows[0].total, page: +page, limit: +limit } });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch IOCs' });
  }
});

// ── POST /api/threat-intel/lookup — manual single-value lookup ────────────────
router.post('/lookup', async (req, res) => {
  try {
    const { value } = req.body;
    if (!value) return res.status(400).json({ error: 'value required' });

    const local = await query(
      `SELECT * FROM threat_intel_iocs
       WHERE value = $1 AND (organization_id = $2 OR organization_id IS NULL) AND active = TRUE`,
      [value, req.user.organization_id]
    );

    res.json({ found: local.rows.length > 0, iocs: local.rows });
  } catch (err) {
    res.status(500).json({ error: 'Lookup failed' });
  }
});

// ── POST /api/threat-intel/enrich — deep enrich an indicator via VT + OTX ─────
router.post('/enrich', async (req, res) => {
  try {
    const { value, type = 'ip' } = req.body;
    if (!value) return res.status(400).json({ error: 'value required' });

    let result;
    if (type === 'ip') {
      result = await enrichIP(value, req.user.organization_id);
    } else {
      const vtTypeMap = { domain: 'domains', url: 'urls', hash: 'files' };
      const otxTypeMap = { domain: 'domain', url: 'url', hash: 'file' };
      const [vt, otx] = await Promise.allSettled([
        checkVirusTotal(value, vtTypeMap[type] || 'domains'),
        checkOTX(value, otxTypeMap[type] || 'domain'),
      ]);
      result = {
        value, type,
        vt:  vt.status  === 'fulfilled' ? vt.value  : null,
        otx: otx.status === 'fulfilled' ? otx.value : null,
      };
    }

    res.json(result);
  } catch (err) {
    logger.error('Enrich error:', err.message);
    res.status(500).json({ error: 'Enrichment failed' });
  }
});

// ── POST /api/threat-intel/iocs — manually add an IOC ────────────────────────
router.post('/iocs', requireMinRole('analyst'), async (req, res) => {
  try {
    const { ioc_type, value, threat_type, severity = 'medium', confidence = 80, description, tags } = req.body;
    if (!ioc_type || !value) return res.status(400).json({ error: 'ioc_type and value required' });

    const result = await query(
      `INSERT INTO threat_intel_iocs
         (organization_id, ioc_type, value, threat_type, severity, confidence,
          source, description, tags)
       VALUES ($1,$2,$3,$4,$5,$6,'manual',$7,$8)
       ON CONFLICT (value, ioc_type) DO UPDATE
         SET active = TRUE, last_seen = NOW(), severity = $5, confidence = $6
       RETURNING *`,
      [req.user.organization_id, ioc_type, value, threat_type, severity, confidence, description, tags]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    logger.error('Add IOC error:', err.message);
    res.status(500).json({ error: 'Failed to add IOC' });
  }
});

// ── DELETE /api/threat-intel/iocs/:id — deactivate IOC ───────────────────────
router.delete('/iocs/:id', requireMinRole('analyst'), async (req, res) => {
  try {
    await query(
      `UPDATE threat_intel_iocs SET active = FALSE
       WHERE id = $1 AND (organization_id = $2 OR organization_id IS NULL)`,
      [req.params.id, req.user.organization_id]
    );
    res.json({ deactivated: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to deactivate IOC' });
  }
});

// ── GET /api/threat-intel/hits — alerts that matched IOCs ────────────────────
router.get('/hits', async (req, res) => {
  try {
    const { limit = 50 } = req.query;
    const result = await query(
      `SELECT id, title, severity, created_at, source_ip,
              enrichment_data->'ioc_match' AS ioc_match
       FROM alerts
       WHERE organization_id = $1 AND enrichment_data ? 'ioc_match'
       ORDER BY created_at DESC LIMIT $2`,
      [req.user.organization_id, Number(limit)]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch IOC hits' });
  }
});

// ── POST /api/threat-intel/feed/sync — manual OTX + VT trigger ───────────────
router.post('/feed/sync', requireMinRole('admin'), async (req, res) => {
  // Acknowledge immediately; run async
  res.json({ message: 'Feed sync started' });

  setImmediate(async () => {
    try {
      const [otxCount, vtCount] = await Promise.allSettled([
        pullOTXFeed(null),
        batchEnrichWithVT(),
      ]);
      logger.info(`Manual feed sync: OTX=${otxCount.value ?? 0} VT=${vtCount.value ?? 0}`);
    } catch (err) {
      logger.error('Manual feed sync error:', err.message);
    }
  });
});

module.exports = router;
