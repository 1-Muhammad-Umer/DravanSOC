'use strict';
/**
 * XDR Agent-facing routes — mounted BEFORE JWT middleware.
 * Authentication is via X-Agent-Key header (issued at agent registration).
 */
const express          = require('express');
const router           = express.Router();
const { query }        = require('../config/database');
const { processTelemetry } = require('../services/xdrService');
const logger           = require('../utils/logger');

async function agentKeyAuth(req, res, next) {
  try {
    const apiKey = req.headers['x-agent-key'];
    if (!apiKey) return res.status(401).json({ error: 'Missing X-Agent-Key' });

    const result = await query(
      `SELECT id, organization_id, hostname FROM xdr_agents WHERE api_key = $1`,
      [apiKey]
    );
    if (!result.rows[0]) return res.status(401).json({ error: 'Invalid agent key' });

    req.xdrAgent = result.rows[0];

    query(
      `UPDATE xdr_agents SET last_seen = NOW(), status = 'online', ip_address = $1 WHERE id = $2`,
      [req.ip, result.rows[0].id]
    ).catch(() => {});

    next();
  } catch (err) {
    logger.error('agentKeyAuth error:', err.message);
    res.status(500).json({ error: 'Auth error' });
  }
}

// POST /api/xdr/telemetry — called by the Python agent every interval
router.post('/telemetry', agentKeyAuth, async (req, res) => {
  try {
    const { processes = [], os, os_version, agent_version } = req.body;
    const { id: agentId, organization_id: orgId, hostname } = req.xdrAgent;

    if (os || agent_version) {
      await query(
        `UPDATE xdr_agents
           SET os = COALESCE($1, os), os_version = COALESCE($2, os_version),
               agent_version = COALESCE($3, agent_version)
         WHERE id = $4`,
        [os, os_version, agent_version, agentId]
      );
    }

    const io     = req.app.get('io');
    const result = await processTelemetry(agentId, orgId, hostname, processes, io);
    res.json({ received: processes.length, stored: result.stored, suspicious: result.suspicious });
  } catch (err) {
    logger.error('XDR telemetry error:', err.message);
    res.status(500).json({ error: 'Failed to process telemetry' });
  }
});

module.exports = router;
