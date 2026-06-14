'use strict';
const express = require('express');
const router  = express.Router();
const { query } = require('../config/database');
const logger    = require('../utils/logger');

// Idempotent column addition — runs once at server boot via initOnboarding()
async function initOnboarding() {
  await query(
    `ALTER TABLE organizations ADD COLUMN IF NOT EXISTS onboarding JSONB DEFAULT '{}'`
  );
}

// ── GET /api/onboarding/status ────────────────────────────────────────────────
router.get('/status', async (req, res) => {
  try {
    const orgId = req.user.organization_id;

    const [orgRes, dsRes, agentRes, userRes] = await Promise.all([
      query(`SELECT onboarding, name FROM organizations WHERE id = $1`, [orgId]),
      query(`SELECT COUNT(*) AS cnt FROM data_sources   WHERE organization_id = $1`, [orgId]),
      query(`SELECT COUNT(*) AS cnt FROM xdr_agents     WHERE organization_id = $1`, [orgId]),
      query(`SELECT COUNT(*) AS cnt FROM users WHERE organization_id = $1 AND is_active = TRUE`, [orgId]),
    ]);

    const ob       = orgRes.rows[0]?.onboarding || {};
    const detected = {
      has_datasource: parseInt(dsRes.rows[0]?.cnt)   > 0,
      has_xdr_agent:  parseInt(agentRes.rows[0]?.cnt) > 0,
      has_team:       parseInt(userRes.rows[0]?.cnt)  > 1,  // >1 means more than just the owner
    };

    res.json({
      completed:    !!ob.completed,
      current_step: ob.current_step || 'welcome',
      steps_done:   ob.steps_done  || [],
      industry:     ob.industry,
      team_size:    ob.team_size,
      completed_at: ob.completed_at,
      org_name:     orgRes.rows[0]?.name,
      detected,
    });
  } catch (err) {
    logger.error('Onboarding status error:', err.message);
    res.status(500).json({ error: 'Failed to fetch onboarding status' });
  }
});

// ── POST /api/onboarding/step — save progress ─────────────────────────────────
router.post('/step', async (req, res) => {
  try {
    const { step, data = {} } = req.body;
    const orgId = req.user.organization_id;

    const VALID_STEPS = ['welcome', 'datasources', 'team', 'complete'];
    if (!VALID_STEPS.includes(step)) return res.status(400).json({ error: 'Invalid step' });

    const orgRes  = await query(`SELECT onboarding FROM organizations WHERE id = $1`, [orgId]);
    const current = orgRes.rows[0]?.onboarding || {};
    const done    = new Set(current.steps_done || []);
    done.add(step);

    const updated = {
      ...current,
      ...data,
      steps_done:   [...done],
      current_step: step,
      completed:    step === 'complete' ? true : (current.completed || false),
      completed_at: step === 'complete' ? new Date().toISOString() : (current.completed_at || null),
    };

    await query(
      `UPDATE organizations SET onboarding = $1::jsonb WHERE id = $2`,
      [JSON.stringify(updated), orgId]
    );

    res.json({ success: true, onboarding: updated });
  } catch (err) {
    logger.error('Onboarding step error:', err.message);
    res.status(500).json({ error: 'Failed to save onboarding step' });
  }
});

// ── POST /api/onboarding/reset — dev/demo helper ──────────────────────────────
router.post('/reset', async (req, res) => {
  try {
    await query(
      `UPDATE organizations SET onboarding = '{}'::jsonb WHERE id = $1`,
      [req.user.organization_id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to reset onboarding' });
  }
});

module.exports = { router, initOnboarding };
