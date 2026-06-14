'use strict';
const axios  = require('axios');
const { query, transaction } = require('../config/database');
const { sendEmail }     = require('./emailService');
const { sendTelegram, notifyApprovalRequired } = require('./notificationService');
const { enrichIP }      = require('./threatIntelService');
const { createAuditLog } = require('./auditService');
const logger = require('../utils/logger');

// ─── AI Provider (lazy require to avoid circular) ─────────────────────────────
const getAI = () => { try { return require('../config/aiProvider'); } catch { return null; } };

// ─── Table bootstrap ───────────────────────────────────────────────────────────
const initSOAR = async () => {
  const cols = [
    `ALTER TABLE playbook_executions ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE`,
    `ALTER TABLE playbook_executions ADD COLUMN IF NOT EXISTS alert_id        UUID REFERENCES alerts(id) ON DELETE SET NULL`,
    `ALTER TABLE playbook_executions ADD COLUMN IF NOT EXISTS dry_run         BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE playbook_executions ADD COLUMN IF NOT EXISTS context_snapshot JSONB DEFAULT '{}'`,
    `ALTER TABLE playbooks           ADD COLUMN IF NOT EXISTS graph JSONB DEFAULT NULL`,
    `CREATE INDEX IF NOT EXISTS idx_pe_org    ON playbook_executions(organization_id, started_at DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_pe_status ON playbook_executions(status)`,
  ];
  for (const sql of cols) {
    await query(sql).catch(() => {});
  }
  logger.info('SOAR tables ready');
};

// ─── Template variable interpolation ─────────────────────────────────────────
// Replaces {{alert.source_ip}}, {{incident.id}}, {{org.name}} etc.
const interpolate = (value, ctx) => {
  if (typeof value === 'string') {
    return value.replace(/\{\{([\w.]+)\}\}/g, (_, path) => {
      const val = path.split('.').reduce((o, k) => o?.[k], ctx);
      return val !== undefined && val !== null ? String(val) : `{{${path}}}`;
    });
  }
  if (Array.isArray(value)) return value.map(v => interpolate(v, ctx));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, interpolate(v, ctx)]));
  }
  return value;
};

// ─── Trigger condition evaluator ──────────────────────────────────────────────
// Condition format: { logic: 'any'|'all', conditions: [{ field, op, value }] }
const evaluateCondition = (cond, ctx) => {
  const raw = cond.field.split('.').reduce((o, k) => o?.[k], ctx);
  const actual = raw !== undefined ? raw : null;

  switch (cond.op) {
    case 'eq':      return actual == cond.value;
    case 'neq':     return actual != cond.value;
    case 'gt':      return Number(actual) > Number(cond.value);
    case 'gte':     return Number(actual) >= Number(cond.value);
    case 'lt':      return Number(actual) < Number(cond.value);
    case 'lte':     return Number(actual) <= Number(cond.value);
    case 'in':      return Array.isArray(cond.value) && cond.value.includes(actual);
    case 'nin':     return Array.isArray(cond.value) && !cond.value.includes(actual);
    case 'contains':return typeof actual === 'string' && actual.toLowerCase().includes(String(cond.value).toLowerCase());
    case 'matches': try { return new RegExp(cond.value, 'i').test(String(actual)); } catch { return false; }
    case 'exists':  return actual !== null && actual !== undefined;
    case 'not_exists': return actual === null || actual === undefined;
    default:        return false;
  }
};

const evaluateTrigger = (triggerConditions, context) => {
  if (!triggerConditions || typeof triggerConditions !== 'object') return false;
  const conditions = triggerConditions.conditions || [];
  if (conditions.length === 0) return true; // no conditions = always trigger

  const logic = (triggerConditions.logic || 'any').toLowerCase();
  const results = conditions.map(c => {
    try { return evaluateCondition(c, context); } catch { return false; }
  });

  return logic === 'all' ? results.every(Boolean) : results.some(Boolean);
};

// ─── Action handlers ───────────────────────────────────────────────────────────

// Task 3.2-A: Block IP
const actionBlockIP = async (params, ctx, dry) => {
  const ip     = interpolate(params.ip || '{{alert.source_ip}}', ctx);
  const reason = interpolate(params.reason || 'Automated block via SOAR playbook', ctx);
  const duration = params.duration || '24h';

  if (dry) return { status: 'dry_run', message: `Would block IP ${ip} for ${duration}` };

  const url = process.env.SOAR_BLOCK_IP_URL;
  if (url) {
    await axios.post(url, { ip, reason, duration, source: 'DravonSOC' }, { timeout: 10000 });
    return { status: 'success', message: `IP ${ip} blocked via webhook for ${duration}`, ip };
  }

  // Fallback: create a firewall_rule record in approval_requests for manual execution
  await query(
    `INSERT INTO approval_requests (organization_id, action_type, action_params, description, risk_level, status)
     VALUES ($1, 'block_ip', $2, $3, 'high', 'pending')`,
    [ctx.org?.id || ctx.organization_id, JSON.stringify({ ip, duration }), `Block IP ${ip}: ${reason}`]
  );
  return { status: 'pending_approval', message: `Block IP ${ip} queued for approval (no SOAR_BLOCK_IP_URL configured)` };
};

// Task 3.2-B: Isolate host
const actionIsolateHost = async (params, ctx, dry) => {
  const host   = interpolate(params.host || params.hostname || '{{alert.hostname}}', ctx);
  const reason = interpolate(params.reason || 'Automated isolation via SOAR', ctx);

  if (dry) return { status: 'dry_run', message: `Would isolate host ${host}` };

  const url = process.env.SOAR_ISOLATE_HOST_URL;
  if (url) {
    await axios.post(url, { host, reason, source: 'DravonSOC' }, { timeout: 10000 });
    return { status: 'success', message: `Host ${host} isolation triggered`, host };
  }

  await query(
    `INSERT INTO approval_requests (organization_id, action_type, action_params, description, risk_level, status)
     VALUES ($1, 'isolate_host', $2, $3, 'critical', 'pending')`,
    [ctx.organization_id, JSON.stringify({ host }), `Isolate host ${host}: ${reason}`]
  );
  return { status: 'pending_approval', message: `Isolate ${host} queued for approval` };
};

// Task 3.2-C: Reset / disable credentials
const actionResetCredentials = async (params, ctx, dry) => {
  const username = interpolate(params.username || '{{alert.username}}', ctx);
  const reason   = interpolate(params.reason || 'Automated credential reset via SOAR', ctx);

  if (dry) return { status: 'dry_run', message: `Would disable account: ${username}` };

  const url = process.env.SOAR_RESET_CREDS_URL;
  if (url) {
    await axios.post(url, { username, reason }, { timeout: 10000 });
    return { status: 'success', message: `Credential reset triggered for ${username}` };
  }

  // Disable account in local DB if user exists
  const result = await query(
    `UPDATE users SET is_active = FALSE WHERE email = $1 OR (username IS NOT NULL AND username = $1)
     AND organization_id = $2 RETURNING id, email`,
    [username, ctx.organization_id]
  );

  if (result.rows.length > 0) {
    return { status: 'success', message: `Account disabled in platform DB: ${username}`, affected: result.rows };
  }

  await query(
    `INSERT INTO approval_requests (organization_id, action_type, action_params, description, risk_level, status)
     VALUES ($1, 'reset_credentials', $2, $3, 'high', 'pending')`,
    [ctx.organization_id, JSON.stringify({ username }), `Disable account ${username}: ${reason}`]
  );
  return { status: 'pending_approval', message: `Credential reset for ${username} queued for approval` };
};

// Send notification (email + telegram)
const actionSendNotification = async (params, ctx, dry) => {
  const message = interpolate(params.message || 'SOAR automated alert', ctx);
  const subject = interpolate(params.subject || '[SOC] Automated SOAR Notification', ctx);

  if (dry) return { status: 'dry_run', message: `Would send notification: ${subject}` };

  const channels = params.channels || ['email'];
  const sent = [];

  if (channels.includes('telegram')) {
    await sendTelegram(`🤖 <b>SOAR Playbook</b>\n\n${message}`).catch(() => {});
    sent.push('telegram');
  }

  if (channels.includes('email') && ctx.organization_id) {
    const admins = await query(
      `SELECT u.email FROM users u
       WHERE u.organization_id = $1 AND u.role IN ('admin','responder') AND u.is_active = TRUE LIMIT 10`,
      [ctx.organization_id]
    );
    for (const u of admins.rows) {
      await sendEmail({ to: u.email, subject, html: `<div style="font-family:sans-serif"><p>${message.replace(/\n/g, '<br>')}</p></div>` }).catch(() => {});
    }
    sent.push('email');
  }

  return { status: 'success', message: `Notification sent via ${sent.join(', ')}`, channels: sent };
};

// Generic webhook call
const actionWebhook = async (params, ctx, dry) => {
  const url     = interpolate(params.url, ctx);
  const method  = (params.method || 'POST').toUpperCase();
  const payload = interpolate(params.body || {}, ctx);
  const headers = interpolate(params.headers || {}, ctx);

  if (!url) return { status: 'error', message: 'No webhook URL configured' };
  if (dry)  return { status: 'dry_run', message: `Would ${method} ${url}` };

  const resp = await axios({ method, url, data: payload, headers, timeout: 15000 });
  return { status: 'success', message: `Webhook ${method} ${url} → ${resp.status}`, httpStatus: resp.status };
};

// Require approval — pauses execution
const actionRequireApproval = async (params, ctx, dry, executionId) => {
  const description = interpolate(params.description || 'Playbook action requires approval', ctx);
  const riskLevel   = params.risk_level || 'high';

  if (dry) return { status: 'dry_run', message: `Would request approval: ${description}` };

  const result = await query(
    `INSERT INTO approval_requests
       (organization_id, action_type, action_params, description, risk_level, status)
     VALUES ($1, 'custom', $2, $3, $4, 'pending')
     RETURNING id`,
    [ctx.organization_id, JSON.stringify({ executionId, ctx }), description, riskLevel]
  );

  await notifyApprovalRequired({ organization_id: ctx.organization_id, action_type: 'custom', description, risk_level: riskLevel }).catch(() => {});

  return {
    status: 'awaiting_approval',
    message: `Approval requested: ${description}`,
    approvalId: result.rows[0]?.id,
    pauses_execution: true,
  };
};

// Create incident from playbook
const actionCreateIncident = async (params, ctx, dry) => {
  const title    = interpolate(params.title || 'Automated Incident — SOAR Response', ctx);
  const severity = params.severity || ctx.alert?.severity || 'high';
  const desc     = interpolate(params.description || 'Auto-created by SOAR playbook', ctx);

  if (dry) return { status: 'dry_run', message: `Would create incident: ${title} [${severity}]` };

  const result = await query(
    `INSERT INTO incidents
       (organization_id, title, description, severity, source_ip, risk_score, status, confidence_score, sla_due_at)
     VALUES ($1,$2,$3,$4,$5,$6,'open',85, NOW() + INTERVAL '4 hours' * CASE WHEN $4='critical' THEN 1 ELSE 4 END)
     RETURNING id, title`,
    [ctx.organization_id, title, desc, severity, ctx.alert?.source_ip, ctx.alert?.risk_score || 50]
  );

  // Link alert to new incident if present
  if (ctx.alert?.id && result.rows[0]?.id) {
    await query(`UPDATE alerts SET incident_id = $1 WHERE id = $2`, [result.rows[0].id, ctx.alert.id]).catch(() => {});
  }

  return { status: 'success', message: `Incident created: ${title}`, incidentId: result.rows[0]?.id };
};

// Enrich IP threat intelligence
const actionEnrichIndicator = async (params, ctx, dry) => {
  const ip = interpolate(params.ip || params.indicator || '{{alert.source_ip}}', ctx);
  if (dry) return { status: 'dry_run', message: `Would enrich indicator: ${ip}` };

  const result = await enrichIP(ip, ctx.organization_id);
  return {
    status: 'success',
    message: `Enriched ${ip}: ${result.isMalicious ? 'MALICIOUS' : 'clean'}`,
    enrichment: result,
  };
};

// AI Analysis — call Claude API with context
const actionAIAnalysis = async (params, ctx, dry) => {
  const prompt = interpolate(params.prompt || 'Analyze this security alert and provide triage recommendations.', ctx);
  if (dry) return { status: 'dry_run', message: 'Would run AI analysis' };

  const ai = getAI();
  if (!ai || !ai.getProviderInfo().available) {
    return { status: 'skipped', message: 'No AI provider configured' };
  }

  const contextSummary = [
    ctx.alert && `Alert: ${ctx.alert.rule_name} | ${ctx.alert.severity} | ${ctx.alert.source_ip} → ${ctx.alert.destination_ip || 'N/A'}`,
    ctx.alert?.message && `Message: ${ctx.alert.message}`,
    ctx.alert?.threat_name && `Threat: ${ctx.alert.threat_name}`,
  ].filter(Boolean).join('\n');

  const { callAI } = ai;
  const analysis = await callAI('You are a security analyst. Be concise and actionable.', `${contextSummary}\n\n${prompt}`, 800);

  if (ctx.alert?.id && params.save_to_alert !== false) {
    await query(`UPDATE alerts SET ai_explanation = $1 WHERE id = $2`, [analysis, ctx.alert.id]).catch(() => {});
  }

  return { status: 'success', message: 'AI analysis complete', analysis: analysis.slice(0, 500) };
};

// Delay — wait N seconds before continuing
const actionDelay = async (params, ctx, dry) => {
  const seconds = parseInt(params.seconds || 5);
  if (dry) return { status: 'dry_run', message: `Would wait ${seconds}s` };
  await new Promise(r => setTimeout(r, Math.min(seconds, 300) * 1000));
  return { status: 'success', message: `Waited ${seconds}s` };
};

// Condition — evaluate expression, returns true/false in result
const actionCondition = async (params, ctx, dry) => {
  const { conditions = [], logic = 'all' } = params;
  const results = conditions.map(c => { try { return evaluateCondition(c, ctx); } catch { return false; } });
  const passed = logic === 'all' ? results.every(Boolean) : results.some(Boolean);
  return { status: 'success', condition_result: passed, message: `Condition ${passed ? 'PASSED' : 'FAILED'}` };
};

// Set context variable
const actionSetVariable = async (params, ctx, dry) => {
  const key   = params.key;
  const value = interpolate(params.value, ctx);
  if (!key) return { status: 'error', message: 'No key specified' };
  ctx[key] = value;
  return { status: 'success', message: `Set ${key} = ${value}` };
};

// Tag / update alert status
const actionTagAlert = async (params, ctx, dry) => {
  const alertId = ctx.alert?.id;
  if (!alertId) return { status: 'skipped', message: 'No alert in context' };
  if (dry) return { status: 'dry_run', message: `Would tag alert ${alertId}` };

  const status = params.status || 'acknowledged';
  await query(`UPDATE alerts SET status = $1 WHERE id = $2`, [status, alertId]);
  return { status: 'success', message: `Alert ${alertId} status → ${status}` };
};

// ─── Step executor ─────────────────────────────────────────────────────────────
const ACTION_HANDLERS = {
  block_ip:           actionBlockIP,
  isolate_host:       actionIsolateHost,
  reset_credentials:  actionResetCredentials,
  send_notification:  actionSendNotification,
  webhook:            actionWebhook,
  require_approval:   actionRequireApproval,
  create_incident:    actionCreateIncident,
  enrich_indicator:   actionEnrichIndicator,
  tag_alert:          actionTagAlert,
  ai_analysis:        actionAIAnalysis,
  delay:              actionDelay,
  condition:          actionCondition,
  set_variable:       actionSetVariable,
};

const executeStep = async (step, ctx, executionId, dry) => {
  const started = Date.now();
  try {
    const handler = ACTION_HANDLERS[step.action];
    if (!handler) throw new Error(`Unknown action: ${step.action}`);

    const interpolatedParams = interpolate(step.params || {}, ctx);
    const result = await handler(interpolatedParams, ctx, dry, executionId);

    return {
      stepId: step.id,
      name: step.name,
      action: step.action,
      status: result.status,
      result,
      duration_ms: Date.now() - started,
    };
  } catch (err) {
    return {
      stepId: step.id,
      name: step.name,
      action: step.action,
      status: 'error',
      error: err.message,
      duration_ms: Date.now() - started,
    };
  }
};

// ─── Task 3.1: Main execution engine ──────────────────────────────────────────
const executePlaybook = async (playbookId, orgId, trigger, context, io, dry = false) => {
  // Load playbook
  const pbRes = await query(
    `SELECT * FROM playbooks WHERE id = $1 AND organization_id = $2 AND is_active = TRUE`,
    [playbookId, orgId]
  );
  if (!pbRes.rows[0]) throw new Error('Playbook not found or inactive');
  const playbook = pbRes.rows[0];

  const steps = Array.isArray(playbook.steps) ? playbook.steps : JSON.parse(playbook.steps || '[]');
  const ctx   = { ...context, organization_id: orgId };

  // Create execution record
  const execRes = await query(
    `INSERT INTO playbook_executions
       (playbook_id, organization_id, alert_id, triggered_by, status, dry_run, context_snapshot, started_at)
     VALUES ($1,$2,$3,$4,'running',$5,$6,NOW())
     RETURNING id`,
    [playbookId, orgId, context.alert?.id || null, trigger, dry, JSON.stringify({ alert: ctx.alert, incident: ctx.incident })]
  );
  const executionId = execRes.rows[0].id;

  // Emit real-time start event
  if (io) io.to(`org:${orgId}`).emit('playbook:started', { executionId, playbookId, name: playbook.name, dry });

  const stepsExecuted = [];
  let finalStatus = 'completed';
  let paused = false;

  for (const step of steps) {
    if (paused) {
      stepsExecuted.push({ ...step, status: 'skipped', reason: 'Execution paused awaiting approval' });
      continue;
    }

    const stepResult = await executeStep(step, ctx, executionId, dry);
    stepsExecuted.push(stepResult);

    // Emit step result in real-time
    if (io) io.to(`org:${orgId}`).emit('playbook:step', { executionId, step: stepResult });

    if (stepResult.status === 'awaiting_approval') {
      paused = true;
      finalStatus = 'awaiting_approval';
    } else if (stepResult.status === 'error') {
      if (step.on_failure === 'abort') {
        finalStatus = 'failed';
        break;
      } else {
        finalStatus = finalStatus === 'completed' ? 'partial' : finalStatus;
      }
    }
  }

  // Update execution record
  await query(
    `UPDATE playbook_executions
     SET status = $1, steps_executed = $2, completed_at = NOW()
     WHERE id = $3`,
    [finalStatus, JSON.stringify(stepsExecuted), executionId]
  );

  // Update playbook stats (skip for dry runs)
  if (!dry) {
    await query(
      `UPDATE playbooks SET
         last_run_at   = NOW(),
         run_count     = run_count + 1,
         success_count = success_count + CASE WHEN $1 = 'completed' THEN 1 ELSE 0 END
       WHERE id = $2`,
      [finalStatus, playbookId]
    );
  }

  // Audit log
  await createAuditLog({
    organizationId: orgId,
    userId:         null,
    action:         'create',
    resourceType:   'playbook_execution',
    resourceId:     executionId,
    metadata:       { playbookId, trigger, status: finalStatus, dry, stepCount: stepsExecuted.length },
  }).catch(() => {});

  if (io) io.to(`org:${orgId}`).emit('playbook:completed', { executionId, playbookId, status: finalStatus, dry });

  return { executionId, status: finalStatus, stepsExecuted };
};

// ─── Task 3.3: Auto-trigger against alert ─────────────────────────────────────
const autoTrigger = async (alert, orgId, io) => {
  try {
    const active = await query(
      `SELECT id, name, trigger_conditions FROM playbooks
       WHERE organization_id = $1 AND is_active = TRUE`,
      [orgId]
    );

    const context = { alert, organization_id: orgId };
    let triggered = 0;

    for (const pb of active.rows) {
      const conditions = typeof pb.trigger_conditions === 'string'
        ? JSON.parse(pb.trigger_conditions)
        : pb.trigger_conditions;

      if (evaluateTrigger(conditions, context)) {
        logger.info(`Playbook auto-trigger: "${pb.name}" for alert ${alert.id} (${alert.severity})`);
        await executePlaybook(pb.id, orgId, 'auto:alert', context, io, false).catch(e =>
          logger.error(`Playbook ${pb.id} execution error:`, e.message)
        );
        triggered++;
      }
    }

    return triggered;
  } catch (err) {
    logger.error('Playbook auto-trigger error:', err.message);
    return 0;
  }
};

// ─── Built-in playbook templates ──────────────────────────────────────────────
const PLAYBOOK_TEMPLATES = [
  {
    name: 'SSH Brute Force Response',
    description: 'Automatically block the attacking IP and notify the security team.',
    category: 'Network',
    trigger_conditions: {
      logic: 'any',
      conditions: [
        { field: 'alert.rule_id', op: 'in', value: ['BRUTE_FORCE_SSH', 'BRUTE_FORCE_RDP'] },
        { field: 'alert.severity', op: 'in', value: ['high', 'critical'] },
      ],
    },
    steps: [
      { id: 's1', name: 'Block Source IP', action: 'block_ip',          params: { ip: '{{alert.source_ip}}', duration: '24h', reason: 'SSH brute force attack' }, on_failure: 'continue' },
      { id: 's2', name: 'Tag Alert',       action: 'tag_alert',          params: { status: 'acknowledged' }, on_failure: 'continue' },
      { id: 's3', name: 'Notify Team',     action: 'send_notification',  params: { subject: '[SOAR] Brute Force Blocked', message: 'Source IP {{alert.source_ip}} has been blocked after {{alert.rule_name}} detection. Severity: {{alert.severity}}', channels: ['email', 'telegram'] }, on_failure: 'continue' },
    ],
  },
  {
    name: 'Data Exfiltration Response',
    description: 'Isolate the source host, create a critical incident, and notify the team.',
    category: 'Data Protection',
    trigger_conditions: {
      logic: 'any',
      conditions: [
        { field: 'alert.rule_id', op: 'eq', value: 'LARGE_DATA_EXFILTRATION' },
        { field: 'alert.risk_score', op: 'gte', value: 85 },
      ],
    },
    steps: [
      { id: 's1', name: 'Enrich Source IP',   action: 'enrich_indicator', params: { ip: '{{alert.source_ip}}' }, on_failure: 'continue' },
      { id: 's2', name: 'Isolate Host',        action: 'isolate_host',     params: { host: '{{alert.hostname}}', reason: 'Suspected data exfiltration' }, on_failure: 'continue' },
      { id: 's3', name: 'Create Incident',     action: 'create_incident',  params: { title: 'Data Exfiltration — {{alert.source_ip}}', severity: 'critical', description: 'Automated incident for exfiltration alert {{alert.id}}.' }, on_failure: 'continue' },
      { id: 's4', name: 'Alert Team',          action: 'send_notification', params: { subject: '[CRITICAL] Data Exfiltration Detected', message: 'Host {{alert.hostname}} ({{alert.source_ip}}) has been isolated. Risk score: {{alert.risk_score}}.', channels: ['email', 'telegram'] }, on_failure: 'continue' },
    ],
  },
  {
    name: 'Ransomware Response',
    description: 'Immediate isolation, require human approval before any further action, then create a P1 incident.',
    category: 'Malware',
    trigger_conditions: {
      logic: 'all',
      conditions: [
        { field: 'alert.rule_id', op: 'eq', value: 'RANSOMWARE_INDICATOR' },
      ],
    },
    steps: [
      { id: 's1', name: 'Isolate Host Immediately', action: 'isolate_host',       params: { host: '{{alert.hostname}}', reason: 'Ransomware detected' }, on_failure: 'continue' },
      { id: 's2', name: 'Block Source IP',           action: 'block_ip',           params: { ip: '{{alert.source_ip}}', duration: '72h' }, on_failure: 'continue' },
      { id: 's3', name: 'Require Analyst Approval',  action: 'require_approval',   params: { description: 'Ransomware on {{alert.hostname}}: verify isolation before continuing recovery.', risk_level: 'critical' }, on_failure: 'abort' },
      { id: 's4', name: 'Create P1 Incident',        action: 'create_incident',    params: { title: 'RANSOMWARE P1 — {{alert.hostname}}', severity: 'critical' }, on_failure: 'continue' },
      { id: 's5', name: 'Notify All Responders',     action: 'send_notification',  params: { subject: '[P1 RANSOMWARE] Immediate Response Required', message: 'Ransomware detected on {{alert.hostname}}. Host isolated. Analyst approval required to proceed.', channels: ['email', 'telegram'] }, on_failure: 'continue' },
    ],
  },
  {
    name: 'Credential Dumping Alert',
    description: 'Force credential reset for the affected user and create a high-priority incident.',
    category: 'Identity',
    trigger_conditions: {
      logic: 'any',
      conditions: [
        { field: 'alert.rule_id', op: 'eq', value: 'CREDENTIAL_DUMPING' },
        { field: 'alert.rule_id', op: 'eq', value: 'PRIVILEGE_ESCALATION' },
      ],
    },
    steps: [
      { id: 's1', name: 'Disable Compromised Account', action: 'reset_credentials', params: { username: '{{alert.username}}', reason: 'Credential dumping detected' }, on_failure: 'continue' },
      { id: 's2', name: 'Create Incident',              action: 'create_incident',   params: { title: 'Credential Compromise — {{alert.username}}', severity: 'high' }, on_failure: 'continue' },
      { id: 's3', name: 'Notify Security Team',         action: 'send_notification', params: { subject: '[SOC] Credential Compromise Detected', message: 'User {{alert.username}} credentials may be compromised. Account has been disabled pending investigation.', channels: ['email'] }, on_failure: 'continue' },
    ],
  },
  {
    name: 'C2 Beacon Response',
    description: 'Block C2 communications and create an incident for investigation.',
    category: 'Network',
    trigger_conditions: {
      logic: 'any',
      conditions: [
        { field: 'alert.rule_id', op: 'in', value: ['C2_BEACON', 'C2_LONG_CONNECTION'] },
      ],
    },
    steps: [
      { id: 's1', name: 'Enrich C2 IP',    action: 'enrich_indicator', params: { ip: '{{alert.destination_ip}}' }, on_failure: 'continue' },
      { id: 's2', name: 'Block C2 IP',     action: 'block_ip',         params: { ip: '{{alert.destination_ip}}', duration: '7d', reason: 'C2 beacon detected' }, on_failure: 'continue' },
      { id: 's3', name: 'Isolate Source',  action: 'isolate_host',     params: { host: '{{alert.hostname}}', reason: 'Active C2 communication' }, on_failure: 'continue' },
      { id: 's4', name: 'Create Incident', action: 'create_incident',  params: { title: 'C2 Beacon — {{alert.source_ip}} → {{alert.destination_ip}}', severity: 'critical' }, on_failure: 'continue' },
    ],
  },
];

// ─── Graph-based execution (visual builder) ───────────────────────────────────
// graph = { nodes: [...ReactFlow nodes], edges: [...ReactFlow edges] }
// Traverses graph from trigger node, respecting condition branches.
const executeGraph = async (graph, orgId, trigger, ctx, io, executionId, dry) => {
  const { nodes, edges } = graph;

  // Build adjacency: nodeId -> [{ targetId, edgeLabel }]
  const adj = {};
  nodes.forEach(n => { adj[n.id] = []; });
  edges.forEach(e => { (adj[e.source] = adj[e.source] || []).push({ id: e.target, label: e.label || e.sourceHandle || 'default' }); });

  // Find start node
  const incomingCount = {};
  nodes.forEach(n => { incomingCount[n.id] = 0; });
  edges.forEach(e => { incomingCount[e.target] = (incomingCount[e.target] || 0) + 1; });
  const startNode = nodes.find(n => n.type === 'triggerNode') || nodes.find(n => incomingCount[n.id] === 0);
  if (!startNode) return [];

  const visited  = new Set();
  const executed = [];
  const queue    = [startNode.id];

  while (queue.length) {
    const nodeId = queue.shift();
    if (visited.has(nodeId)) continue;
    visited.add(nodeId);

    const node = nodes.find(n => n.id === nodeId);
    if (!node) continue;

    // Skip trigger node — it's already "done" (it fired to start this execution)
    if (node.type === 'triggerNode') {
      for (const next of adj[nodeId] || []) queue.push(next.id);
      continue;
    }

    const action = node.data?.action;
    if (!action) continue;

    // Execute the step
    const step = {
      id:         node.id,
      name:       node.data?.label || action,
      action,
      params:     node.data?.params || {},
      on_failure: node.data?.on_failure || 'continue',
    };

    const stepResult = await executeStep(step, ctx, executionId, dry);
    executed.push(stepResult);

    if (io) io.to(`org:${orgId}`).emit('playbook:step', { executionId, step: stepResult });

    // For condition nodes: only follow the matching branch
    if (action === 'condition') {
      const passed = stepResult.result?.condition_result === true;
      const nextEdge = adj[nodeId]?.find(e => e.label === (passed ? 'true' : 'false')) || adj[nodeId]?.[0];
      if (nextEdge) queue.push(nextEdge.id);
    } else if (stepResult.status === 'awaiting_approval') {
      break; // Pause execution
    } else if (stepResult.status === 'error' && step.on_failure === 'abort') {
      break;
    } else {
      for (const next of adj[nodeId] || []) queue.push(next.id);
    }
  }

  return executed;
};

// ─── Enhanced executePlaybook: supports both steps[] and graph {} ─────────────
const executePlaybookV2 = async (playbookId, orgId, trigger, context, io, dry = false) => {
  const pbRes = await query(
    `SELECT * FROM playbooks WHERE id = $1 AND organization_id = $2 AND is_active = TRUE`,
    [playbookId, orgId]
  );
  if (!pbRes.rows[0]) throw new Error('Playbook not found or inactive');
  const playbook = pbRes.rows[0];

  const ctx = { ...context, organization_id: orgId };

  const execRes = await query(
    `INSERT INTO playbook_executions
       (playbook_id, organization_id, alert_id, triggered_by, status, dry_run, context_snapshot, started_at)
     VALUES ($1,$2,$3,$4,'running',$5,$6,NOW()) RETURNING id`,
    [playbookId, orgId, context.alert?.id || null, trigger, dry, JSON.stringify({ alert: ctx.alert, incident: ctx.incident })]
  );
  const executionId = execRes.rows[0].id;

  if (io) io.to(`org:${orgId}`).emit('playbook:started', { executionId, playbookId, name: playbook.name, dry });

  let stepsExecuted = [];
  let finalStatus   = 'completed';

  try {
    const graph = playbook.graph && typeof playbook.graph === 'object' ? playbook.graph : null;

    if (graph?.nodes?.length) {
      stepsExecuted = await executeGraph(graph, orgId, trigger, ctx, io, executionId, dry);
    } else {
      // Legacy linear steps
      const steps = Array.isArray(playbook.steps) ? playbook.steps : JSON.parse(playbook.steps || '[]');
      let paused = false;
      for (const step of steps) {
        if (paused) { stepsExecuted.push({ ...step, status: 'skipped', reason: 'Awaiting approval' }); continue; }
        const r = await executeStep(step, ctx, executionId, dry);
        stepsExecuted.push(r);
        if (io) io.to(`org:${orgId}`).emit('playbook:step', { executionId, step: r });
        if (r.status === 'awaiting_approval') { paused = true; finalStatus = 'awaiting_approval'; }
        else if (r.status === 'error' && step.on_failure === 'abort') { finalStatus = 'failed'; break; }
      }
    }

    // Determine final status from steps
    if (finalStatus === 'completed') {
      const hasError = stepsExecuted.some(s => s.status === 'error');
      if (hasError) finalStatus = 'partial';
    }
  } catch (err) {
    finalStatus = 'failed';
    logger.error('Playbook graph execution error:', err.message);
  }

  await query(
    `UPDATE playbook_executions SET status=$1, steps_executed=$2, completed_at=NOW() WHERE id=$3`,
    [finalStatus, JSON.stringify(stepsExecuted), executionId]
  );

  if (!dry) {
    await query(
      `UPDATE playbooks SET last_run_at=NOW(), run_count=run_count+1,
         success_count=success_count+CASE WHEN $1='completed' THEN 1 ELSE 0 END WHERE id=$2`,
      [finalStatus, playbookId]
    );
  }

  await createAuditLog({
    organizationId: orgId, userId: null, action: 'create', resourceType: 'playbook_execution',
    resourceId: executionId, metadata: { playbookId, trigger, status: finalStatus, dry },
  }).catch(() => {});

  if (io) io.to(`org:${orgId}`).emit('playbook:completed', { executionId, playbookId, status: finalStatus, dry });

  return { executionId, status: finalStatus, stepsExecuted };
};

// ─── Node action type catalog (used by frontend palette) ─────────────────────
const ACTION_CATALOG = [
  // Triggers
  { type: 'trigger', action: 'alert_trigger', label: 'Alert Trigger', description: 'Fires when an alert matches conditions', color: '#3b82f6', category: 'Triggers', icon: 'zap', params: { conditions: [], logic: 'any' } },
  { type: 'trigger', action: 'schedule',      label: 'Schedule',      description: 'Run on a cron schedule',                  color: '#3b82f6', category: 'Triggers', icon: 'clock', params: { cron: '0 9 * * 1', timezone: 'UTC' } },
  { type: 'trigger', action: 'manual',        label: 'Manual Trigger',description: 'Run manually from the UI',                 color: '#3b82f6', category: 'Triggers', icon: 'hand', params: {} },
  // Security Actions
  { type: 'action', action: 'block_ip',          label: 'Block IP',           description: 'Block an IP at the firewall',        color: '#ef4444', category: 'Security Response', icon: 'shield-off', params: { ip: '{{alert.source_ip}}', duration: '24h', reason: 'Automated block' } },
  { type: 'action', action: 'isolate_host',       label: 'Isolate Host',       description: 'Quarantine a host from the network', color: '#ef4444', category: 'Security Response', icon: 'wifi-off', params: { host: '{{alert.hostname}}', reason: 'Suspected compromise' } },
  { type: 'action', action: 'reset_credentials',  label: 'Reset Credentials',  description: 'Disable a compromised account',      color: '#ef4444', category: 'Security Response', icon: 'key-round', params: { username: '{{alert.username}}', reason: 'Credential compromise' } },
  // Investigation
  { type: 'action', action: 'enrich_indicator',  label: 'Enrich Indicator',   description: 'Threat intel lookup for IP/domain',  color: '#8b5cf6', category: 'Investigation', icon: 'search', params: { ip: '{{alert.source_ip}}' } },
  { type: 'action', action: 'ai_analysis',        label: 'AI Analysis',        description: 'Claude AI triage & recommendations', color: '#8b5cf6', category: 'Investigation', icon: 'brain', params: { prompt: 'Analyze this security alert and provide triage recommendations including severity, likely attack technique, and recommended response actions.' } },
  { type: 'action', action: 'tag_alert',          label: 'Tag Alert',          description: 'Update alert status or add tags',    color: '#8b5cf6', category: 'Investigation', icon: 'tag', params: { status: 'acknowledged' } },
  // Case Management
  { type: 'action', action: 'create_incident',    label: 'Create Incident',    description: 'Create a new security incident',     color: '#a855f7', category: 'Case Management', icon: 'folder-plus', params: { title: 'Automated Incident — {{alert.rule_name}}', severity: '{{alert.severity}}', description: 'Auto-created by SOAR playbook' } },
  // Communication
  { type: 'action', action: 'send_notification',  label: 'Send Notification',  description: 'Email or Telegram alert',            color: '#10b981', category: 'Communication', icon: 'send', params: { subject: '[SOC Alert] {{alert.rule_name}}', message: 'Alert from {{alert.source_ip}}: {{alert.message}}', channels: ['email'] } },
  { type: 'action', action: 'webhook',             label: 'HTTP Request',       description: 'POST/GET to any endpoint',           color: '#10b981', category: 'Communication', icon: 'globe', params: { url: 'https://hooks.example.com/alert', method: 'POST', body: { alert_id: '{{alert.id}}', severity: '{{alert.severity}}' } } },
  // Control Flow
  { type: 'action', action: 'require_approval',   label: 'Require Approval',   description: 'Pause and wait for human approval',  color: '#f59e0b', category: 'Control Flow', icon: 'user-check', params: { description: 'Approve action on {{alert.hostname}}', risk_level: 'high' } },
  { type: 'action', action: 'condition',           label: 'Condition (If/Else)',description: 'Branch based on a condition',        color: '#f59e0b', category: 'Control Flow', icon: 'git-branch', params: { conditions: [{ field: 'alert.severity', op: 'eq', value: 'critical' }], logic: 'all' } },
  { type: 'action', action: 'delay',               label: 'Delay',              description: 'Wait before the next step',          color: '#64748b', category: 'Control Flow', icon: 'timer', params: { seconds: 30 } },
  { type: 'action', action: 'set_variable',        label: 'Set Variable',       description: 'Store a value in context',           color: '#64748b', category: 'Control Flow', icon: 'variable', params: { key: 'myvar', value: '{{alert.source_ip}}' } },
];

module.exports = { initSOAR, evaluateTrigger, executePlaybook: executePlaybookV2, autoTrigger, PLAYBOOK_TEMPLATES, ACTION_CATALOG, executeGraph };
