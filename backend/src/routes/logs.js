'use strict';
const express = require('express');
const router  = express.Router();
const { query } = require('../config/database');
const { publishEvent } = require('../config/kafka');
const { processLogEvent } = require('../agents/detectionAgent');
const { indexLog, bulkIndexLogs, searchLogs } = require('../services/elasticsearchService');
const logger  = require('../utils/logger');

// POST /api/logs/ingest — receive log events from forwarders/agents
// Supports both single events and batches
router.post('/ingest', async (req, res) => {
  try {
    const { events, event, source, format = 'json' } = req.body;
    const logEvents = events || (event ? [event] : []);

    if (!logEvents.length) {
      return res.status(400).json({ error: 'No events provided' });
    }

    const orgId = req.user.organization_id;
    const io = req.app.get('io');

    // Async processing — respond immediately, process in background
    res.status(202).json({ accepted: logEvents.length, message: 'Events queued for processing' });

    // Process asynchronously — respond immediately
    setImmediate(async () => {
      try {
        // Always index to Elasticsearch regardless of Kafka availability
        bulkIndexLogs(logEvents, orgId).catch(e => logger.debug('ES bulk index:', e.message));

        // Try Kafka (consumer will run detection); fallback to direct processing
        let kafkaOk = false;
        try {
          for (const ev of logEvents) {
            await publishEvent('soc.logs.raw', { ...ev, organizationId: orgId, source });
          }
          kafkaOk = true;
        } catch {
          // Kafka unavailable — run detection inline
        }

        if (!kafkaOk) {
          for (const ev of logEvents) {
            await processLogEvent(ev, orgId, io).catch(e => logger.error('Event processing error:', e.message));
          }
        }

        await query(
          `UPDATE data_sources SET last_event_at = NOW(), events_today = events_today + $1
           WHERE organization_id = $2 AND name = $3`,
          [logEvents.length, orgId, source || 'api']
        ).catch(() => {});
      } catch (err) {
        logger.error('Background processing error:', err.message);
      }
    });
  } catch (err) {
    logger.error('Log ingest error:', err);
    res.status(500).json({ error: 'Failed to ingest logs' });
  }
});

// GET /api/logs — search logs via Elasticsearch
router.get('/', async (req, res) => {
  try {
    const { q, limit = 100, from = 0, start, end } = req.query;
    try {
      const result = await searchLogs(req.user.organization_id, { q, limit, from, start, end });
      return res.json(result);
    } catch (esErr) {
      logger.warn('Elasticsearch unavailable for log search:', esErr.message);
      return res.status(503).json({ error: 'Log search unavailable — Elasticsearch not reachable', hits: [], total: 0 });
    }
  } catch (err) {
    logger.error('Log search error:', err.message);
    res.status(500).json({ error: 'Log search failed' });
  }
});

// GET /api/logs/stats — log volume statistics
router.get('/stats', async (req, res) => {
  try {
    const result = await query(
      `SELECT ds.name, ds.type, ds.last_event_at, ds.events_today, ds.health_status
       FROM data_sources ds
       WHERE ds.organization_id = $1 AND ds.is_active = TRUE
       ORDER BY ds.events_today DESC`,
      [req.user.organization_id]
    );
    res.json({ sources: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch log stats' });
  }
});

module.exports = router;
