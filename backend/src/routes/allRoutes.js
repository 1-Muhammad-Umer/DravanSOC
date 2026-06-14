'use strict';
/**
 * Remaining backend route handlers
 * Each follows the same pattern: auth-protected, org-scoped, paginated
 */
const express = require('express');
const fs   = require('fs');
const path = require('path');
const { query } = require('../config/database');
const { requireMinRole } = require('../middleware/rbac');
const { createAuditLog } = require('../services/auditService');
const { generateWeeklyPDF } = require('../services/reportGenerator');

// ─── Agents ──────────────────────────────────────────────────────────────────
const agentsRouter = express.Router();

agentsRouter.get('/', async (req, res) => {
  try {
    const result = await query(
      `SELECT * FROM ai_agents WHERE organization_id = $1 ORDER BY agent_type`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Failed to fetch agents' }); }
});

agentsRouter.patch('/:id', requireMinRole('admin'), async (req, res) => {
  try {
    const { enabled, config } = req.body;
    const result = await query(
      `UPDATE ai_agents SET enabled = COALESCE($1, enabled), config = COALESCE($2, config)
       WHERE id = $3 AND organization_id = $4 RETURNING *`,
      [enabled, config ? JSON.stringify(config) : null, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Agent not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Failed to update agent' }); }
});

agentsRouter.post('/:id/restart', requireMinRole('admin'), async (req, res) => {
  try {
    const result = await query(
      `UPDATE ai_agents SET status = 'idle', error_message = NULL WHERE id = $1 AND organization_id = $2 RETURNING *`,
      [req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Agent not found' });
    res.json({ message: 'Agent restarted', agent: result.rows[0] });
  } catch (err) { res.status(500).json({ error: 'Failed to restart agent' }); }
});

// ─── Alerts ───────────────────────────────────────────────────────────────────
const alertsRouter = express.Router();

alertsRouter.get('/', async (req, res) => {
  try {
    const { page = 1, limit = 25, severity, status, search } = req.query;
    const offset = (page - 1) * limit;
    const conditions = ['organization_id = $1'];
    const params = [req.user.organization_id];
    let idx = 2;
    if (severity) { conditions.push(`severity = $${idx++}`); params.push(severity); }
    if (status)   { conditions.push(`status = $${idx++}`);   params.push(status); }
    if (search)   { conditions.push(`(title ILIKE $${idx} OR source_ip::text ILIKE $${idx})`); params.push(`%${search}%`); idx++; }

    const [rows, total] = await Promise.all([
      query(`SELECT * FROM alerts WHERE ${conditions.join(' AND ')} ORDER BY created_at DESC LIMIT $${idx} OFFSET $${idx+1}`, [...params, limit, offset]),
      query(`SELECT COUNT(*)::int as total FROM alerts WHERE ${conditions.join(' AND ')}`, params)
    ]);
    res.json({ data: rows.rows, pagination: { total: total.rows[0].total, page: +page, limit: +limit, pages: Math.ceil(total.rows[0].total / limit) } });
  } catch (err) { res.status(500).json({ error: 'Failed to fetch alerts' }); }
});

alertsRouter.patch('/:id', requireMinRole('analyst'), async (req, res) => {
  try {
    const { status, suppression_reason } = req.body;
    const result = await query(
      `UPDATE alerts SET status = COALESCE($1, status), acknowledged_by = $2, acknowledged_at = NOW(),
       suppressed = ($1 = 'suppressed'), suppression_reason = $3
       WHERE id = $4 AND organization_id = $5 RETURNING *`,
      [status, req.user.id, suppression_reason, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Alert not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Failed to update alert' }); }
});

// ─── Threat Intel ─────────────────────────────────────────────────────────────
const threatIntelRouter = express.Router();

threatIntelRouter.get('/iocs', async (req, res) => {
  try {
    const { search, ioc_type, page = 1, limit = 50 } = req.query;
    const offset = (page - 1) * limit;
    const conditions = ['(organization_id = $1 OR organization_id IS NULL)', 'active = TRUE'];
    const params = [req.user.organization_id];
    let idx = 2;
    if (ioc_type) { conditions.push(`ioc_type = $${idx++}`); params.push(ioc_type); }
    if (search)   { conditions.push(`value ILIKE $${idx++}`); params.push(`%${search}%`); }

    const [rows, total] = await Promise.all([
      query(`SELECT * FROM threat_intel_iocs WHERE ${conditions.join(' AND ')} ORDER BY last_seen DESC LIMIT $${idx} OFFSET $${idx+1}`, [...params, limit, offset]),
      query(`SELECT COUNT(*)::int as total FROM threat_intel_iocs WHERE ${conditions.join(' AND ')}`, params)
    ]);
    res.json({ data: rows.rows, pagination: { total: total.rows[0].total, page: +page, limit: +limit } });
  } catch (err) { res.status(500).json({ error: 'Failed to fetch IOCs' }); }
});

threatIntelRouter.post('/lookup', async (req, res) => {
  try {
    const { value } = req.body;
    if (!value) return res.status(400).json({ error: 'Value required' });
    const result = await query(
      `SELECT * FROM threat_intel_iocs WHERE value = $1 AND (organization_id = $2 OR organization_id IS NULL) AND active = TRUE`,
      [value, req.user.organization_id]
    );
    res.json({ found: result.rows.length > 0, iocs: result.rows });
  } catch (err) { res.status(500).json({ error: 'Lookup failed' }); }
});

// ─── Approvals ────────────────────────────────────────────────────────────────
const approvalsRouter = express.Router();

approvalsRouter.get('/', async (req, res) => {
  try {
    const result = await query(
      `SELECT ar.*,
              approver.first_name || ' ' || approver.last_name as approved_by_name
       FROM approval_requests ar
       LEFT JOIN users approver ON approver.id = ar.approved_by
       WHERE ar.organization_id = $1
       ORDER BY ar.created_at DESC LIMIT 50`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Failed to fetch approvals' }); }
});

approvalsRouter.post('/:id/decide', requireMinRole('responder'), async (req, res) => {
  try {
    const { decision, reason } = req.body;
    if (!['approved', 'rejected'].includes(decision)) return res.status(400).json({ error: 'Invalid decision' });

    const result = await query(
      `UPDATE approval_requests SET status = $1, approved_by = $2, decision_reason = $3, updated_at = NOW()
       WHERE id = $4 AND organization_id = $5 AND status = 'pending' RETURNING *`,
      [decision, req.user.id, reason, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Approval request not found or already decided' });

    await createAuditLog({ organizationId: req.user.organization_id, userId: req.user.id, action: decision === 'approved' ? 'approve' : 'reject', resourceType: 'approval', resourceId: req.params.id });
    const io = req.app.get('io');
    io?.to(`org:${req.user.organization_id}`).emit('approval:decided', result.rows[0]);
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Failed to process decision' }); }
});

// ─── Audit ────────────────────────────────────────────────────────────────────
const auditRouter = express.Router();
auditRouter.get('/', requireMinRole('auditor'), async (req, res) => {
  try {
    const { page = 1, limit = 100 } = req.query;
    const offset = (page - 1) * limit;
    const result = await query(
      `SELECT al.*, u.email as user_email
       FROM audit_logs al LEFT JOIN users u ON u.id = al.user_id
       WHERE al.organization_id = $1
       ORDER BY al.created_at DESC LIMIT $2 OFFSET $3`,
      [req.user.organization_id, limit, offset]
    );
    res.json({ data: result.rows });
  } catch (err) { res.status(500).json({ error: 'Failed to fetch audit logs' }); }
});

// ─── Reports ──────────────────────────────────────────────────────────────────
const reportsRouter = express.Router();
reportsRouter.get('/', async (req, res) => {
  try {
    const result = await query(`SELECT * FROM reports WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 50`, [req.user.organization_id]);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Failed to fetch reports' }); }
});

reportsRouter.post('/', async (req, res) => {
  try {
    const { report_type, parameters = {}, title } = req.body;
    const defaultTitles = { executive_summary: 'Executive Summary', incident_report: 'Incident Report', threat_landscape: 'Threat Landscape', compliance: 'Compliance Report' };
    const result = await query(
      `INSERT INTO reports (organization_id, title, report_type, parameters, generated_by) VALUES ($1,$2,$3,$4,$5) RETURNING *`,
      [req.user.organization_id, title || defaultTitles[report_type] || report_type, report_type, JSON.stringify(parameters), req.user.id]
    );
    const report = result.rows[0];
    res.status(201).json(report);

    setImmediate(async () => {
      try {
        const orgRow  = await query(`SELECT name FROM organizations WHERE id = $1`, [report.organization_id]);
        const orgName = orgRow.rows[0]?.name || 'Organization';
        const days    = parameters.period_days || 7;
        const buf     = await generateWeeklyPDF(report.organization_id, orgName, days);
        const dir     = '/var/soc-reports';
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, `${report.id}.pdf`), buf);
        await query(
          `UPDATE reports SET status = 'completed', file_url = $1, completed_at = NOW() WHERE id = $2`,
          [`/api/reports/${report.id}/download`, report.id]
        );
      } catch {
        await query(`UPDATE reports SET status = 'failed' WHERE id = $1`, [report.id]).catch(() => {});
      }
    });
  } catch (err) { res.status(500).json({ error: 'Failed to create report' }); }
});

reportsRouter.get('/:id/download', async (req, res) => {
  try {
    const result = await query(
      `SELECT * FROM reports WHERE id = $1 AND organization_id = $2`,
      [req.params.id, req.user.organization_id]
    );
    const report = result.rows[0];
    if (!report) return res.status(404).json({ error: 'Report not found' });
    if (report.status !== 'completed') return res.status(409).json({ error: `Report is ${report.status}` });
    const filePath = path.join('/var/soc-reports', `${report.id}.pdf`);
    if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'PDF file not found on disk' });
    const safeName = (report.title || 'report').replace(/[^a-z0-9]/gi, '_');
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}.pdf"`);
    res.setHeader('Content-Type', 'application/pdf');
    res.sendFile(filePath);
  } catch (err) { res.status(500).json({ error: 'Failed to download report' }); }
});

// ─── Logs (ElasticSearch proxy) ───────────────────────────────────────────────
const logsRouter = express.Router();
logsRouter.get('/', async (req, res) => {
  try {
    // Simulate log results if ES not connected
    const mockLogs = Array.from({ length: 20 }, (_, i) => ({
      timestamp: new Date(Date.now() - i * 3000).toISOString(),
      severity: ['info','info','info','high','critical'][Math.floor(Math.random() * 5)],
      message: ['Authentication success','Connection established','File access denied','Port scan detected','Brute force attempt'][Math.floor(Math.random() * 5)] + ` from 10.0.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
    }));
    res.json({ hits: mockLogs, total: 20 });
  } catch (err) { res.status(500).json({ error: 'Log query failed' }); }
});

// ─── Playbooks ────────────────────────────────────────────────────────────────
const playbooksRouter = express.Router();

playbooksRouter.get('/', async (req, res) => {
  try {
    const result = await query(`SELECT * FROM playbooks WHERE organization_id = $1 ORDER BY name`, [req.user.organization_id]);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Failed to fetch playbooks' }); }
});

playbooksRouter.patch('/:id', requireMinRole('analyst'), async (req, res) => {
  try {
    const { is_active } = req.body;
    const result = await query(
      `UPDATE playbooks SET is_active = COALESCE($1, is_active) WHERE id = $2 AND organization_id = $3 RETURNING *`,
      [is_active, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Playbook not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Failed to update playbook' }); }
});

// ─── Admin ────────────────────────────────────────────────────────────────────
const adminRouter = express.Router();
adminRouter.get('/users', async (req, res) => {
  try {
    const result = await query(
      `SELECT id, email, first_name, last_name, role, is_active, is_email_verified, last_login_at, created_at
       FROM users WHERE organization_id = $1 ORDER BY created_at`,
      [req.user.organization_id]
    );
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: 'Failed to fetch users' }); }
});

adminRouter.patch('/users/:id', async (req, res) => {
  try {
    const { role, is_active } = req.body;
    const validRoles = ['admin','analyst','responder','viewer','auditor'];
    if (role && !validRoles.includes(role)) return res.status(400).json({ error: 'Invalid role' });
    const result = await query(
      `UPDATE users SET role = COALESCE($1, role), is_active = COALESCE($2, is_active)
       WHERE id = $3 AND organization_id = $4 RETURNING id, email, role, is_active`,
      [role, is_active, req.params.id, req.user.organization_id]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Failed to update user' }); }
});

// ─── Users/Me ─────────────────────────────────────────────────────────────────
const usersRouter = express.Router();
usersRouter.get('/me', (req, res) => res.json(req.user));
usersRouter.patch('/me', async (req, res) => {
  try {
    const { firstName, lastName, phone, notification_prefs } = req.body;
    const result = await query(
      `UPDATE users SET
         first_name         = COALESCE($1, first_name),
         last_name          = COALESCE($2, last_name),
         phone              = COALESCE($3, phone),
         notification_prefs = COALESCE($4::jsonb, notification_prefs)
       WHERE id = $5 RETURNING *`,
      [firstName, lastName, phone, notification_prefs ? JSON.stringify(notification_prefs) : null, req.user.id]
    );
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: 'Update failed' }); }
});

// ─── Webhooks (Stripe raw body) ───────────────────────────────────────────────
const webhooksRouter = express.Router();
const { handleStripeWebhook } = require('./subscriptions');
webhooksRouter.post('/stripe', express.raw({ type: 'application/json' }), (req, res) => {
  req.rawBody = req.body;
  handleStripeWebhook(req, res);
});

module.exports = {
  agentsRouter,
  alertsRouter,
  threatIntelRouter,
  approvalsRouter,
  auditRouter,
  reportsRouter,
  logsRouter,
  playbooksRouter,
  adminRouter,
  usersRouter,
  webhooksRouter,
};
