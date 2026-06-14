'use strict';
const express = require('express');
const router  = express.Router();
const { pingAI, getProviderInfo, callAI, parseJSON } = require('../config/aiProvider');
const { analyzeIncident, triageAlert, chatWithAnalyst } = require('../services/aiAnalysisService');
const { query }  = require('../config/database');
const logger     = require('../utils/logger');
const rateLimit  = require('express-rate-limit');

// 20 AI requests per user per 5 minutes — prevent runaway spend
const aiLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 20,
  keyGenerator: (req) => req.user?.id || req.ip,
  handler: (_req, res) => res.status(429).json({ error: 'AI rate limit — max 20 requests per 5 minutes.' }),
});

router.use(aiLimiter);

// ── GET /api/ai/status ────────────────────────────────────────────────────────
router.get('/status', async (_req, res) => {
  const info = getProviderInfo();
  if (!info.available) {
    return res.json({ available: false, provider: null, model: null });
  }
  try {
    const ping = await pingAI();
    res.json({ available: true, ...info, ...ping });
  } catch (err) {
    res.json({ available: true, ...info, ok: false, error: err.message });
  }
});

// ── POST /api/ai/chat ─────────────────────────────────────────────────────────
// Body: { question, context? }
router.post('/chat', async (req, res) => {
  try {
    const { question, context = {} } = req.body;
    if (!question?.trim()) return res.status(400).json({ error: 'question is required' });

    // Inject org-scoped context automatically if incident_id or alert_id provided
    let enrichedContext = { ...context };
    if (context.incident_id) {
      const r = await query(
        `SELECT title, severity, status, description, ai_summary, root_cause, mitre_tactics, mitre_techniques
         FROM incidents WHERE id = $1 AND organization_id = $2`,
        [context.incident_id, req.user.organization_id]
      );
      if (r.rows[0]) enrichedContext.incident = r.rows[0];
    }
    if (context.alert_id) {
      const r = await query(
        `SELECT title, severity, alert_type, description, source_ip, mitre_tactics
         FROM alerts WHERE id = $1 AND organization_id = $2`,
        [context.alert_id, req.user.organization_id]
      );
      if (r.rows[0]) enrichedContext.alert = r.rows[0];
    }

    const answer = await chatWithAnalyst(question, enrichedContext);
    res.json({ answer, provider: getProviderInfo().provider });
  } catch (err) {
    logger.error('AI chat error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ── POST /api/ai/analyze/incident/:id ─────────────────────────────────────────
// Re-run analysis on an existing incident
router.post('/analyze/incident/:id', async (req, res) => {
  try {
    const r = await query(
      'SELECT id FROM incidents WHERE id = $1 AND organization_id = $2',
      [req.params.id, req.user.organization_id]
    );
    if (!r.rows[0]) return res.status(404).json({ error: 'Incident not found' });

    const analysis = await analyzeIncident(req.params.id);
    res.json({ success: true, analysis, provider: getProviderInfo().provider });
  } catch (err) {
    logger.error('AI re-analyze error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ── POST /api/ai/triage/alert/:id ────────────────────────────────────────────
router.post('/triage/alert/:id', async (req, res) => {
  try {
    const r = await query(
      'SELECT id FROM alerts WHERE id = $1 AND organization_id = $2',
      [req.params.id, req.user.organization_id]
    );
    if (!r.rows[0]) return res.status(404).json({ error: 'Alert not found' });

    const triage = await triageAlert(req.params.id);
    res.json({ success: true, triage, provider: getProviderInfo().provider });
  } catch (err) {
    logger.error('AI triage error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ── POST /api/ai/summarize/alerts ────────────────────────────────────────────
// Summarise a batch of alert IDs into a threat narrative
router.post('/summarize/alerts', async (req, res) => {
  try {
    const { alert_ids = [] } = req.body;
    if (!alert_ids.length) return res.status(400).json({ error: 'alert_ids required' });

    const r = await query(
      `SELECT title, severity, alert_type, source_ip, description, mitre_tactics, mitre_techniques, created_at
       FROM alerts
       WHERE id = ANY($1) AND organization_id = $2
       ORDER BY created_at
       LIMIT 20`,
      [alert_ids, req.user.organization_id]
    );

    if (!r.rows.length) return res.status(404).json({ error: 'No alerts found' });

    const system = `You are a SOC analyst. Summarise a group of related security alerts into a single threat narrative. Return ONLY valid JSON.`;
    const prompt = `Summarise these ${r.rows.length} alerts into a cohesive threat narrative. Return JSON:
{
  "threat_narrative": "<2-3 sentence description of the overall attack>",
  "attack_pattern": "<name of likely attack pattern>",
  "severity_assessment": "<critical|high|medium|low>",
  "recommended_incident_title": "<concise incident title>",
  "key_observables": ["observable 1", "observable 2"]
}

Alerts: ${JSON.stringify(r.rows)}`;

    const raw  = await callAI(system, prompt, 800);
    const data = parseJSON(raw, { threat_narrative: raw });
    res.json({ success: true, ...data, alert_count: r.rows.length, provider: getProviderInfo().provider });
  } catch (err) {
    logger.error('AI summarize alerts error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
