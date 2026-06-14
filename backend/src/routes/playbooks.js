'use strict';
const express = require('express');
const router  = express.Router();
const { query }        = require('../config/database');
const { requireMinRole } = require('../middleware/rbac');
const { executePlaybook, PLAYBOOK_TEMPLATES, ACTION_CATALOG } = require('../services/playbookEngine');
const { createAuditLog } = require('../services/auditService');
const logger = require('../utils/logger');

// Convert React Flow graph → linear steps array (for legacy executor fallback)
const graphToSteps = (graph) => {
  if (!graph?.nodes?.length) return [];
  const { nodes, edges } = graph;
  const adj = {};
  nodes.forEach(n => { adj[n.id] = []; });
  edges?.forEach(e => adj[e.source]?.push(e.target));
  const inDeg = {};
  nodes.forEach(n => { inDeg[n.id] = 0; });
  edges?.forEach(e => { inDeg[e.target] = (inDeg[e.target] || 0) + 1; });
  const trigger = nodes.find(n => n.type === 'triggerNode') || nodes.find(n => inDeg[n.id] === 0);
  if (!trigger) return [];
  const order = [], visited = new Set(), queue = [trigger.id];
  while (queue.length) {
    const id = queue.shift();
    if (visited.has(id)) continue;
    visited.add(id); order.push(id);
    (adj[id] || []).forEach(nid => queue.push(nid));
  }
  return order.filter(id => id !== trigger.id).map(id => {
    const n = nodes.find(x => x.id === id);
    return { id: n.id, name: n.data?.label || n.data?.action, action: n.data?.action, params: n.data?.params || {}, on_failure: n.data?.on_failure || 'continue' };
  });
};

// GET /api/playbooks — list with execution stats
router.get('/', async (req, res) => {
  try {
    const result = await query(
      `SELECT p.*,
              u.first_name || ' ' || u.last_name AS created_by_name,
              (SELECT COUNT(*)::int  FROM playbook_executions pe WHERE pe.playbook_id = p.id)                              AS total_runs,
              (SELECT COUNT(*)::int  FROM playbook_executions pe WHERE pe.playbook_id = p.id AND pe.status = 'completed') AS successful_runs,
              (SELECT MAX(pe.started_at) FROM playbook_executions pe WHERE pe.playbook_id = p.id)                        AS last_executed_at
       FROM playbooks p
       LEFT JOIN users u ON u.id = p.created_by
       WHERE p.organization_id = $1
       ORDER BY p.created_at DESC`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) {
    logger.error('Fetch playbooks error:', err.message);
    res.status(500).json({ error: 'Failed to fetch playbooks' });
  }
});

// GET /api/playbooks/templates — built-in templates (must be before /:id)
router.get('/templates', (_req, res) => res.json(PLAYBOOK_TEMPLATES));

// GET /api/playbooks/action-types — node palette catalog for visual builder
router.get('/action-types', (_req, res) => res.json(ACTION_CATALOG));

// GET /api/playbooks/executions/recent — org-wide recent executions
router.get('/executions/recent', async (req, res) => {
  try {
    const result = await query(
      `SELECT pe.*, p.name AS playbook_name
       FROM playbook_executions pe
       JOIN playbooks p ON p.id = pe.playbook_id
       WHERE pe.organization_id = $1
       ORDER BY pe.started_at DESC LIMIT 50`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch executions' });
  }
});

// GET /api/playbooks/stats — summary KPIs
router.get('/stats', async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const [totals, execToday] = await Promise.all([
      query(
        `SELECT
           COUNT(*)::int                                          AS total,
           COUNT(*) FILTER (WHERE is_active)::int                AS active,
           SUM(run_count)::int                                    AS total_runs,
           ROUND(AVG(CASE WHEN run_count > 0 THEN (success_count::float/run_count)*100 ELSE NULL END)::numeric,1) AS avg_success_rate
         FROM playbooks WHERE organization_id = $1`,
        [orgId]
      ),
      query(
        `SELECT COUNT(*)::int AS cnt FROM playbook_executions
         WHERE organization_id = $1 AND started_at > NOW() - INTERVAL '24 hours'`,
        [orgId]
      ),
    ]);
    res.json({ ...totals.rows[0], executions_today: execToday.rows[0].cnt });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

// GET /api/playbooks/:id
router.get('/:id', async (req, res) => {
  try {
    const [pb, execs] = await Promise.all([
      query(`SELECT * FROM playbooks WHERE id = $1 AND organization_id = $2`, [req.params.id, req.user.organization_id]),
      query(
        `SELECT id, status, triggered_by, dry_run, started_at, completed_at, steps_executed, alert_id
         FROM playbook_executions WHERE playbook_id = $1 ORDER BY started_at DESC LIMIT 20`,
        [req.params.id]
      ),
    ]);
    if (!pb.rows[0]) return res.status(404).json({ error: 'Playbook not found' });
    res.json({ ...pb.rows[0], executions: execs.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch playbook' });
  }
});

// POST /api/playbooks — create
router.post('/', requireMinRole('analyst'), async (req, res) => {
  try {
    const { name, description, category, trigger_conditions, steps, graph, is_active = true } = req.body;
    if (!name) return res.status(400).json({ error: 'name is required' });

    // Derive steps from graph if no explicit steps provided
    const resolvedSteps = steps || (graph ? graphToSteps(graph) : []);

    const result = await query(
      `INSERT INTO playbooks
         (organization_id, name, description, category, trigger_conditions, steps, graph, is_active, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [
        req.user.organization_id, name, description, category,
        JSON.stringify(trigger_conditions || { logic: 'any', conditions: [] }),
        JSON.stringify(resolvedSteps),
        graph ? JSON.stringify(graph) : null,
        is_active, req.user.id,
      ]
    );
    await createAuditLog({ organizationId: req.user.organization_id, userId: req.user.id, action: 'create', resourceType: 'playbook', resourceId: result.rows[0].id });
    res.status(201).json(result.rows[0]);
  } catch (err) {
    logger.error('Create playbook error:', err.message);
    res.status(500).json({ error: 'Failed to create playbook' });
  }
});

// POST /api/playbooks/from-template — install a built-in template
router.post('/from-template', requireMinRole('analyst'), async (req, res) => {
  try {
    const { templateIndex } = req.body;
    const template = PLAYBOOK_TEMPLATES[parseInt(templateIndex)];
    if (!template) return res.status(400).json({ error: 'Invalid template index' });

    const result = await query(
      `INSERT INTO playbooks
         (organization_id, name, description, category, trigger_conditions, steps, is_active, is_template, created_by)
       VALUES ($1,$2,$3,$4,$5,$6,TRUE,TRUE,$7) RETURNING *`,
      [
        req.user.organization_id,
        template.name, template.description, template.category,
        JSON.stringify(template.trigger_conditions),
        JSON.stringify(template.steps),
        req.user.id,
      ]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to install template' });
  }
});

// PATCH /api/playbooks/:id — update (supports graph field)
router.patch('/:id', requireMinRole('analyst'), async (req, res) => {
  try {
    const { name, description, category, trigger_conditions, steps, graph, is_active } = req.body;
    const resolvedSteps = steps || (graph ? graphToSteps(graph) : null);

    const result = await query(
      `UPDATE playbooks SET
         name               = COALESCE($1, name),
         description        = COALESCE($2, description),
         category           = COALESCE($3, category),
         trigger_conditions = COALESCE($4::jsonb, trigger_conditions),
         steps              = COALESCE($5::jsonb, steps),
         graph              = COALESCE($6::jsonb, graph),
         is_active          = COALESCE($7, is_active),
         updated_at         = NOW()
       WHERE id = $8 AND organization_id = $9 RETURNING *`,
      [
        name, description, category,
        trigger_conditions ? JSON.stringify(trigger_conditions) : null,
        resolvedSteps ? JSON.stringify(resolvedSteps) : null,
        graph ? JSON.stringify(graph) : null,
        is_active, req.params.id, req.user.organization_id,
      ]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Playbook not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to update playbook' });
  }
});

// DELETE /api/playbooks/:id
router.delete('/:id', requireMinRole('admin'), async (req, res) => {
  try {
    const result = await query(
      `DELETE FROM playbooks WHERE id = $1 AND organization_id = $2 RETURNING id`,
      [req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Playbook not found' });
    res.json({ deleted: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete playbook' });
  }
});

// POST /api/playbooks/:id/test — dry run with optional mock context
router.post('/:id/test', requireMinRole('analyst'), async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const io    = req.app.get('io');
    const mockContext = req.body.context || {
      alert: { id: 'test-alert', rule_name: 'TEST_RULE', severity: 'high', source_ip: '1.2.3.4', destination_ip: '10.0.0.1', hostname: 'test-host', username: 'testuser', message: 'Test alert for dry run', risk_score: 75 },
    };

    res.status(202).json({ message: 'Dry run started', playbookId: req.params.id });

    setImmediate(async () => {
      try {
        const result = await executePlaybook(req.params.id, orgId, `test:${req.user.email}`, mockContext, io, true);
        if (io) io.to(`org:${orgId}`).emit('playbook:test_complete', { playbookId: req.params.id, ...result });
      } catch (err) {
        if (io) io.to(`org:${orgId}`).emit('playbook:test_complete', { playbookId: req.params.id, status: 'failed', error: err.message });
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to start test run' });
  }
});

// POST /api/playbooks/:id/execute — Task 3.1: manual trigger
router.post('/:id/execute', requireMinRole('responder'), async (req, res) => {
  try {
    const { dry_run = false, context = {} } = req.body;
    const orgId = req.user.organization_id;
    const io    = req.app.get('io');

    // Acknowledge immediately; execute async
    res.status(202).json({ message: dry_run ? 'Dry run started' : 'Execution started', playbookId: req.params.id });

    setImmediate(async () => {
      try {
        await executePlaybook(req.params.id, orgId, `manual:${req.user.email}`, { ...context, organization_id: orgId }, io, dry_run);
      } catch (err) {
        logger.error(`Manual playbook ${req.params.id} failed:`, err.message);
      }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to start execution' });
  }
});

// GET /api/playbooks/:id/executions — Task 3.4: execution history
router.get('/:id/executions', async (req, res) => {
  try {
    const { limit = 20, offset = 0 } = req.query;
    const result = await query(
      `SELECT pe.*, a.title AS alert_title, a.severity AS alert_severity
       FROM playbook_executions pe
       LEFT JOIN alerts a ON a.id = pe.alert_id
       WHERE pe.playbook_id = $1 AND pe.organization_id = $2
       ORDER BY pe.started_at DESC LIMIT $3 OFFSET $4`,
      [req.params.id, req.user.organization_id, limit, offset]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch execution history' });
  }
});

module.exports = router;
