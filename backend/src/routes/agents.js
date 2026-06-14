'use strict';
const express = require('express');
const router  = express.Router();
const { query }       = require('../config/database');
const { requireMinRole } = require('../middleware/rbac');
const { runAgentNow, getAgentMemory } = require('../services/agentOrchestrator');
const logger          = require('../utils/logger');

// ── GET /api/agents/memory — shared inter-agent Redis state ──────────────────
router.get('/memory', async (req, res) => {
  try {
    const mem = await getAgentMemory(req.user.organization_id);
    res.json(mem);
  } catch (err) {
    res.status(500).json({ error: 'Failed to read agent memory' });
  }
});

// ── GET /api/agents/activity — must be before /:id routes ────────────────────
router.get('/activity', async (req, res) => {
  try {
    const result = await query(
      `SELECT at2.id, at2.task_type, at2.status, at2.input_data, at2.output_data,
              at2.created_at, at2.completed_at,
              aa.agent_type, aa.display_name
       FROM agent_tasks at2
       JOIN ai_agents aa ON aa.id = at2.agent_id
       WHERE aa.organization_id=$1
       ORDER BY at2.created_at DESC LIMIT 100`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch activity' });
  }
});

// ── GET /api/agents ───────────────────────────────────────────────────────────
router.get('/', async (req, res) => {
  try {
    const result = await query(
      `SELECT id, agent_type, display_name, description, status, version,
              performance, config, last_active, error_message, enabled, created_at
       FROM ai_agents WHERE organization_id=$1 ORDER BY agent_type`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch agents' });
  }
});

// ── PATCH /api/agents/:id ─────────────────────────────────────────────────────
router.patch('/:id', requireMinRole('admin'), async (req, res) => {
  try {
    const { enabled, config } = req.body;
    const result = await query(
      `UPDATE ai_agents
         SET enabled    = COALESCE($1, enabled),
             config     = COALESCE($2::jsonb, config),
             updated_at = NOW()
       WHERE id=$3 AND organization_id=$4
       RETURNING id, agent_type, display_name, status, enabled, performance, last_active, error_message`,
      [enabled, config ? JSON.stringify(config) : null, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Agent not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to update agent' });
  }
});

// ── POST /api/agents/:id/restart ──────────────────────────────────────────────
router.post('/:id/restart', requireMinRole('admin'), async (req, res) => {
  try {
    const result = await query(
      `UPDATE ai_agents SET status='idle', error_message=NULL, updated_at=NOW()
       WHERE id=$1 AND organization_id=$2 RETURNING id, agent_type, status`,
      [req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Agent not found' });
    res.json({ message: 'Agent reset to idle', agent: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: 'Failed to restart agent' });
  }
});

// ── POST /api/agents/:id/run — manually trigger one agent cycle ───────────────
router.post('/:id/run', requireMinRole('admin'), async (req, res) => {
  try {
    const agentRes = await query(
      `SELECT agent_type FROM ai_agents WHERE id=$1 AND organization_id=$2`,
      [req.params.id, req.user.organization_id]
    );
    if (!agentRes.rows[0]) return res.status(404).json({ error: 'Agent not found' });

    const { agent_type } = agentRes.rows[0];
    res.status(202).json({ message: `${agent_type} agent cycle started` });

    setImmediate(async () => {
      try {
        await runAgentNow(agent_type, req.user.organization_id);
      } catch (err) {
        logger.error(`Manual agent run failed [${agent_type}]:`, err.message);
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to trigger agent' });
  }
});

// ── GET /api/agents/:id/tasks — task history ──────────────────────────────────
router.get('/:id/tasks', async (req, res) => {
  try {
    const result = await query(
      `SELECT id, task_type, status, input_data, output_data, error,
              started_at, completed_at, created_at
       FROM agent_tasks WHERE agent_id=$1
       ORDER BY created_at DESC LIMIT 50`,
      [req.params.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch tasks' });
  }
});

module.exports = router;
