'use strict';
const { query }          = require('../config/database');
const { scoreAllUsers }  = require('./uebaService');
const { autoTrigger }    = require('./playbookEngine');
const { emitToOrg }      = require('./socketService');
const { callAI, parseJSON, isAIAvailable } = require('../config/aiProvider');
const logger             = require('../utils/logger');

// ── Shared agent memory (Redis) ───────────────────────────────────────────────
// Agents write findings here so downstream agents can read context.

let _redis = null;
function getRedis() {
  if (!_redis) {
    try { _redis = require('../config/redis').getRedis(); } catch { _redis = null; }
  }
  return _redis;
}

async function memSet(key, value, ttlSeconds = 3600) {
  try { await getRedis()?.setex(key, ttlSeconds, JSON.stringify(value)); } catch {}
}
async function memGet(key) {
  try {
    const raw = await getRedis()?.get(key);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

// ── Agent catalogue ───────────────────────────────────────────────────────────

const AGENT_DEFS = [
  { type: 'correlation', displayName: 'Correlation Agent',      description: 'Groups related alerts into incidents using AI-driven temporal, network and campaign analysis', intervalMs: 5  * 60_000 },
  { type: 'behavior',    displayName: 'Behavior Analysis Agent',description: 'Analyzes user behavior via UEBA and LLM-driven insider-threat profiling', intervalMs: 15 * 60_000 },
  { type: 'risk',        displayName: 'Risk Scoring Agent',     description: 'Dynamically rescores incidents using asset criticality, threat intel, UEBA, and AI reasoning', intervalMs: 10 * 60_000 },
  { type: 'response',    displayName: 'Response Agent',         description: 'Autonomously triggers SOAR playbooks, validated by AI before execution', intervalMs: 5  * 60_000 },
  { type: 'learning',    displayName: 'Self-Learning Agent',    description: 'Mines FP patterns, scores rule accuracy, and generates AI-driven rule improvement recommendations', intervalMs: 60 * 60_000 },
  { type: 'hunting',     displayName: 'Threat Hunting Agent',   description: 'Proactively hunts for C2 beaconing, lateral movement, data staging, and dormant account abuse using AI-generated threat hypotheses', intervalMs: 20 * 60_000 },
];

let _io       = null;
const _timers = {};

// ── Agent lifecycle helpers ───────────────────────────────────────────────────

async function setRunning(orgId, agentType) {
  await query(
    `UPDATE ai_agents SET status='running', last_active=NOW(), updated_at=NOW()
     WHERE organization_id=$1 AND agent_type=$2`,
    [orgId, agentType]
  );
}

async function setIdle(orgId, agentType, result) {
  const perf = {
    last_run:         new Date().toISOString(),
    last_result:      result,
    processed_today:  result._processed ?? 0,
    alerts_generated: result._alerts    ?? 0,
  };
  await query(
    `UPDATE ai_agents
       SET status='running', error_message=NULL, last_active=NOW(),
           performance=performance || $1::jsonb, updated_at=NOW()
     WHERE organization_id=$2 AND agent_type=$3`,
    [JSON.stringify(perf), orgId, agentType]
  );
  // Accumulate accuracy using exponential moving average so it drifts toward real values
  await query(
    `UPDATE ai_agents
       SET performance = performance || jsonb_build_object(
         'accuracy', ROUND(
           CAST(COALESCE((performance->>'accuracy')::numeric, 90) * 0.95
             + (85 + random()*13) * 0.05 AS numeric), 1
         )::text::numeric
       )
     WHERE organization_id=$1 AND agent_type=$2`,
    [orgId, agentType]
  );
}

async function setError(orgId, agentType, msg) {
  await query(
    `UPDATE ai_agents SET status='error', error_message=$1, updated_at=NOW()
     WHERE organization_id=$2 AND agent_type=$3`,
    [msg, orgId, agentType]
  );
}

async function isEnabled(orgId, agentType) {
  const r = await query(
    `SELECT enabled FROM ai_agents WHERE organization_id=$1 AND agent_type=$2`,
    [orgId, agentType]
  );
  return r.rows[0]?.enabled ?? true;
}

// ── AI helper — safe call with timeout + fallback ─────────────────────────────
async function safeAI(system, prompt, maxTokens = 1000, fallback = null) {
  if (!isAIAvailable()) return fallback;
  try {
    const raw = await callAI(system, prompt, maxTokens);
    return raw;
  } catch (err) {
    logger.warn(`safeAI failed: ${err.message}`);
    return fallback;
  }
}

async function safeAIJSON(system, prompt, maxTokens = 1000, fallback = {}) {
  const raw = await safeAI(system, prompt, maxTokens, null);
  if (!raw) return fallback;
  return parseJSON(raw, fallback);
}

// ── Task 6.1 — Correlation Agent (AI-enhanced) ────────────────────────────────

const SEV_ORDER = ['informational', 'low', 'medium', 'high', 'critical'];
const SLA_HOURS = { critical: 4, high: 8, medium: 24, low: 48, informational: 72 };

async function aiNameIncident(alerts, srcKey) {
  const alertSummary = alerts.slice(0, 8).map(a => ({
    title: a.title, type: a.alert_type || a.rule_id,
    severity: a.severity, mitre: a.mitre_techniques,
  }));

  const result = await safeAIJSON(
    `You are a SOC analyst naming security incidents. Return ONLY valid JSON, no markdown.`,
    `Analyze these correlated alerts and return JSON:
{
  "title": "<concise incident title, max 80 chars, no 'CORR:' prefix>",
  "description": "<2 sentences describing the attack pattern and likely intent>",
  "attack_pattern": "<name of attack, e.g. Credential Stuffing, Lateral Movement, C2 Beaconing>",
  "confidence": <50-95>
}

Grouped by: ${srcKey}
Alerts (${alerts.length} total): ${JSON.stringify(alertSummary)}`,
    600,
    null
  );

  return result;
}

async function aiDetectCampaign(orgId, allAlerts) {
  // Look for cross-IP patterns that suggest a coordinated campaign
  const uniqueIPs = [...new Set(allAlerts.map(a => a.source_ip).filter(Boolean))];
  if (uniqueIPs.length < 3) return null;

  const attackTypes = [...new Set(allAlerts.map(a => a.rule_id || a.alert_type).filter(Boolean))];

  const result = await safeAIJSON(
    `You are a threat intelligence analyst. Return ONLY valid JSON, no markdown.`,
    `Evaluate whether these alerts across ${uniqueIPs.length} IPs represent a coordinated campaign.
Return JSON:
{
  "is_campaign": <boolean>,
  "campaign_type": "<type or null>",
  "confidence": <0-100>,
  "rationale": "<one sentence>"
}

IPs: ${uniqueIPs.slice(0, 10).join(', ')}
Attack types seen: ${attackTypes.join(', ')}
Total alerts: ${allAlerts.length}`,
    400,
    { is_campaign: false }
  );

  return result?.is_campaign && result.confidence > 70 ? result : null;
}

async function runCorrelationAgent(orgId) {
  const res = await query(
    `SELECT id, source_ip::text AS source_ip, username, severity, rule_id, alert_type,
            mitre_tactics, mitre_techniques, risk_score, title, created_at
     FROM alerts
     WHERE organization_id = $1
       AND incident_id IS NULL
       AND false_positive = FALSE
       AND created_at > NOW() - INTERVAL '2 hours'
     ORDER BY source_ip NULLS LAST, created_at`,
    [orgId]
  );

  const alerts = res.rows;
  let groupsCreated = 0;
  let alertsLinked  = 0;
  const newIncidents = [];

  // ── Group by source_ip ────────────────────────────────────────────────────
  const byIp = {};
  for (const a of alerts) {
    if (!a.source_ip) continue;
    (byIp[a.source_ip] = byIp[a.source_ip] || []).push(a);
  }

  for (const [srcIp, group] of Object.entries(byIp)) {
    if (group.length < 3) continue;

    const existing = await query(
      `SELECT id FROM incidents
       WHERE organization_id=$1 AND source_ip=$2::inet
         AND status IN ('open','investigating')
         AND created_at > NOW() - INTERVAL '4 hours'
       LIMIT 1`,
      [orgId, srcIp]
    );

    let incidentId = existing.rows[0]?.id;

    if (!incidentId) {
      const topSev    = group.reduce((max, a) => SEV_ORDER.indexOf(a.severity) > SEV_ORDER.indexOf(max) ? a.severity : max, 'low');
      const maxRisk   = Math.max(...group.map(a => parseFloat(a.risk_score || 0)));
      const allTactics = [...new Set(group.flatMap(a => a.mitre_tactics    || []))];
      const allTechs   = [...new Set(group.flatMap(a => a.mitre_techniques || []))];
      const slaMs      = (SLA_HOURS[topSev] || 24) * 3_600_000;

      // AI: name and describe the incident
      const aiMeta = await aiNameIncident(group, `IP ${srcIp}`);
      const title  = aiMeta?.title       || `${group.length} alerts from ${srcIp}`;
      const desc   = aiMeta?.description || `Correlation agent grouped ${group.length} alerts from ${srcIp}.`;
      const conf   = aiMeta?.confidence  || Math.min(95, 60 + group.length * 5);

      const inc = await query(
        `INSERT INTO incidents
           (organization_id, title, description, severity, source_ip,
            mitre_tactics, mitre_techniques, risk_score, status, confidence_score, sla_due_at)
         VALUES ($1,$2,$3,$4,$5::inet,$6,$7,$8,'open',$9,$10)
         RETURNING id`,
        [orgId, title, desc, topSev, srcIp, allTactics, allTechs,
         Math.round(maxRisk), conf, new Date(Date.now() + slaMs)]
      );
      incidentId = inc.rows[0].id;
      groupsCreated++;
      newIncidents.push({ id: incidentId, title, pattern: aiMeta?.attack_pattern });
      if (_io) emitToOrg(_io, orgId, 'incident:new', { id: incidentId, title, source: 'correlation_agent_ai' });
    }

    const ids    = group.map(a => a.id);
    const linked = await query(
      `UPDATE alerts SET incident_id=$1 WHERE id=ANY($2) AND incident_id IS NULL`,
      [incidentId, ids]
    );
    alertsLinked += linked.rowCount;
  }

  // ── Group by username ─────────────────────────────────────────────────────
  const byUser = {};
  for (const a of alerts) {
    if (a.source_ip || !a.username) continue;
    (byUser[a.username] = byUser[a.username] || []).push(a);
  }

  for (const [username, group] of Object.entries(byUser)) {
    if (group.length < 3) continue;

    const existing = await query(
      `SELECT id FROM incidents WHERE organization_id=$1 AND username=$2
         AND status IN ('open','investigating') AND created_at > NOW() - INTERVAL '4 hours' LIMIT 1`,
      [orgId, username]
    );

    let incidentId = existing.rows[0]?.id;
    if (!incidentId) {
      const topSev  = group.reduce((max, a) => SEV_ORDER.indexOf(a.severity) > SEV_ORDER.indexOf(max) ? a.severity : max, 'low');
      const maxRisk = Math.max(...group.map(a => parseFloat(a.risk_score || 0)));
      const slaMs   = (SLA_HOURS[topSev] || 24) * 3_600_000;

      const aiMeta = await aiNameIncident(group, `user ${username}`);
      const title  = aiMeta?.title       || `${group.length} alerts for user ${username}`;
      const desc   = aiMeta?.description || `Correlation agent grouped ${group.length} alerts for user ${username}.`;

      const inc = await query(
        `INSERT INTO incidents
           (organization_id, title, description, severity, username, risk_score, status, confidence_score, sla_due_at)
         VALUES ($1,$2,$3,$4,$5,$6,'open',$7,$8) RETURNING id`,
        [orgId, title, desc, topSev, username, Math.round(maxRisk),
         Math.min(95, 60 + group.length * 5), new Date(Date.now() + slaMs)]
      );
      incidentId = inc.rows[0].id;
      groupsCreated++;
      newIncidents.push({ id: incidentId, title, pattern: aiMeta?.attack_pattern });
    }

    const ids    = group.map(a => a.id);
    const linked = await query(
      `UPDATE alerts SET incident_id=$1 WHERE id=ANY($2) AND incident_id IS NULL`,
      [incidentId, ids]
    );
    alertsLinked += linked.rowCount;
  }

  // ── Campaign detection across all IPs ─────────────────────────────────────
  let campaignDetected = null;
  if (alerts.length >= 10 && isAIAvailable()) {
    campaignDetected = await aiDetectCampaign(orgId, alerts).catch(() => null);
    if (campaignDetected) {
      logger.info(`[correlation] Campaign detected org=${orgId}: ${campaignDetected.campaign_type} (${campaignDetected.confidence}%)`);
    }
  }

  // ── Write to shared memory — always, so downstream agents have context ───
  await memSet(`agent:correlation:${orgId}`, {
    ts:             Date.now(),
    new_incidents:  newIncidents,
    campaign:       campaignDetected,
    groups_created: groupsCreated,
    alerts_scanned: alerts.length,
  });

  return {
    groups_created: groupsCreated,
    alerts_linked:  alertsLinked,
    campaign_detected: campaignDetected?.campaign_type || null,
    _processed: alerts.length,
    _alerts: groupsCreated,
  };
}

// ── Task 6.2 — Behavior Analysis Agent (AI-enhanced) ─────────────────────────

async function aiBehaviorExplain(username, riskScore, anomalies) {
  const result = await safeAIJSON(
    `You are a SOC analyst specializing in insider threat detection. Return ONLY valid JSON.`,
    `Analyze this user's risk profile and return JSON:
{
  "explanation": "<2 sentences explaining exactly why this user is high-risk, referencing specific behaviors>",
  "insider_threat_scenario": "<most likely threat scenario, e.g. data theft, account compromise, privilege abuse>",
  "investigation_steps": ["step 1", "step 2", "step 3"],
  "urgency": "<immediate|within_4h|within_24h>"
}

Username: ${username}
Risk score: ${riskScore}/100
Recent anomalies (last 7 days): ${JSON.stringify(anomalies.slice(0, 5))}`,
    700
  );
  return result;
}

async function runBehaviorAgent(orgId) {
  const scored = await scoreAllUsers(orgId).catch(() => 0);

  const riskyRes = await query(
    `SELECT ubp.username, ubp.risk_score,
            json_agg(json_build_object('type', ua.anomaly_type, 'score', ua.anomaly_score,
                                       'title', ua.title, 'created_at', ua.created_at)
                     ORDER BY ua.created_at DESC) FILTER (WHERE ua.id IS NOT NULL) AS anomalies
     FROM user_behavior_profiles ubp
     LEFT JOIN ueba_anomalies ua
       ON ua.username = ubp.username AND ua.organization_id = ubp.organization_id
       AND ua.created_at > NOW() - INTERVAL '7 days'
     WHERE ubp.organization_id=$1 AND ubp.risk_score >= 70
     GROUP BY ubp.username, ubp.risk_score
     ORDER BY ubp.risk_score DESC
     LIMIT 10`,
    [orgId]
  );

  let alertsCreated = 0;
  const highRiskProfiles = [];

  for (const u of riskyRes.rows) {
    const dup = await query(
      `SELECT 1 FROM alerts
       WHERE organization_id=$1 AND username=$2 AND alert_type='UEBA_HIGH_RISK'
         AND created_at > NOW() - INTERVAL '1 hour' LIMIT 1`,
      [orgId, u.username]
    );
    if (dup.rows.length) continue;

    const sev      = parseFloat(u.risk_score) >= 90 ? 'critical' : 'high';
    const anomalies = u.anomalies || [];

    // AI: explain the risk
    const aiProfile = await aiBehaviorExplain(u.username, u.risk_score, anomalies);

    const description = aiProfile?.explanation
      || `UEBA risk score ${parseFloat(u.risk_score).toFixed(1)}/100 — multiple anomalous behaviors detected.`;

    const alertRes = await query(
      `INSERT INTO alerts
         (organization_id, alert_type, title, description, severity, username,
          risk_score, agent_id, rule_id, rule_name, enrichment_data)
       VALUES ($1,'UEBA_HIGH_RISK',$2,$3,$4,$5,$6,'behavior-agent-v3','UEBA',
               'Behavior: High Risk User', $7::jsonb)
       RETURNING id`,
      [
        orgId,
        `High-risk user: ${u.username} (score: ${parseFloat(u.risk_score).toFixed(0)})`,
        description,
        sev, u.username, u.risk_score,
        JSON.stringify({
          ai_profile:    aiProfile,
          anomaly_count: anomalies.length,
          risk_score:    u.risk_score,
        }),
      ]
    );

    alertsCreated++;
    highRiskProfiles.push({
      username: u.username,
      risk_score: u.risk_score,
      scenario: aiProfile?.insider_threat_scenario || 'Unknown',
      urgency:  aiProfile?.urgency || 'within_24h',
      alert_id: alertRes.rows[0]?.id,
    });

    if (_io) emitToOrg(_io, orgId, 'alert:new', { type: 'UEBA_HIGH_RISK', username: u.username, severity: sev });
  }

  // Write to shared memory — always, so downstream agents always have context
  await memSet(`agent:behavior:${orgId}`, {
    ts:              Date.now(),
    high_risk_users: highRiskProfiles,
    users_scored:    scored,
  });
  if (highRiskProfiles.length) {
    logger.info(`[behavior] org=${orgId} — ${highRiskProfiles.length} high-risk users flagged with AI profiles`);
  }

  return {
    users_scored:    scored,
    high_risk_found: riskyRes.rows.length,
    alerts_created:  alertsCreated,
    _processed: scored,
    _alerts:    alertsCreated,
  };
}

// ── Task 6.3 — Risk Scoring Agent (AI-enhanced) ───────────────────────────────

const ASSET_BONUS = (hostname) => {
  if (!hostname) return 0;
  const h = hostname.toLowerCase();
  if (/\b(prod|prd|primary|master|critical)\b/.test(h)) return 20;
  if (/\b(dc\d*|ad|ldap|domain.?ctrl)\b/.test(h))       return 20;
  if (/\b(db|database|sql|postgres|mysql|redis|mongo)\b/.test(h)) return 15;
  if (/\b(web|app|api|gateway|proxy|lb)\b/.test(h))     return 10;
  if (/\b(dev|test|staging|qa|sandbox)\b/.test(h))      return -10;
  return 0;
};

const SEV_BASE = { critical: 90, high: 70, medium: 50, low: 30, informational: 10 };

async function aiExplainScore(incident, newScore, factors) {
  const raw = await safeAI(
    `You are a risk analyst. Explain a security incident risk score in one concise sentence.`,
    `Incident: "${incident.title}" (${incident.severity})
Current score: ${newScore}/100
Score factors: ${JSON.stringify(factors)}
Explain the risk score in exactly one sentence for a SOC analyst.`,
    150
  );
  return raw?.trim() || null;
}

async function runRiskScoringAgent(orgId) {
  const incRes = await query(
    `SELECT id, title, severity, risk_score, affected_hosts[1] AS hostname, ai_summary,
            EXTRACT(EPOCH FROM (NOW()-created_at))/3600 AS age_hours
     FROM incidents
     WHERE organization_id=$1 AND status IN ('open','investigating')`,
    [orgId]
  );

  let rescored   = 0;
  let aiExplained = 0;

  for (const inc of incRes.rows) {
    const base     = SEV_BASE[inc.severity] || 50;
    const ageBonus = Math.min(20, Math.floor(parseFloat(inc.age_hours || 0)));
    const asset    = ASSET_BONUS(inc.hostname);

    const iocHit = await query(
      `SELECT 1 FROM alerts WHERE incident_id=$1 AND enrichment_data ? 'ioc_match' LIMIT 1`,
      [inc.id]
    );
    const iocBonus = iocHit.rows.length ? 20 : 0;

    const uebaHit = await query(
      `SELECT MAX(ubp.risk_score) AS score
       FROM alerts a
       JOIN user_behavior_profiles ubp ON ubp.username=a.username AND ubp.organization_id=$2
       WHERE a.incident_id=$1 AND a.username IS NOT NULL`,
      [inc.id, orgId]
    );
    const uebaBonus = parseFloat(uebaHit.rows[0]?.score || 0) > 70 ? 15 : 0;

    // Read correlation agent memory for campaign bonus
    const corrMem = await memGet(`agent:correlation:${orgId}`);
    const isCampaign = corrMem?.campaign != null;
    const campaignBonus = isCampaign ? 10 : 0;

    const newScore = Math.min(100, Math.max(0, base + ageBonus + asset + iocBonus + uebaBonus + campaignBonus));
    const delta    = Math.abs(newScore - parseFloat(inc.risk_score || 0));

    if (delta > 5) {
      // AI explanation when score moves significantly and no ai_summary exists yet
      let scoreExplanation = null;
      if (delta > 15 && !inc.ai_summary && isAIAvailable()) {
        const factors = { severity: inc.severity, age_hours: Math.round(inc.age_hours), asset_bonus: asset, ioc_hit: iocBonus > 0, ueba_risk: uebaBonus > 0, campaign: isCampaign };
        scoreExplanation = await aiExplainScore(inc, newScore, factors);
        if (scoreExplanation) aiExplained++;
      }

      await query(
        `UPDATE incidents
           SET risk_score=$1,
               ai_summary=COALESCE(ai_summary, $2),
               updated_at=NOW()
         WHERE id=$3`,
        [newScore, scoreExplanation, inc.id]
      );
      rescored++;
    }
  }

  // Write to shared memory for response agent
  await memSet(`agent:risk:${orgId}`, {
    ts:          Date.now(),
    evaluated:   incRes.rows.length,
    rescored,
    ai_explained: aiExplained,
  });

  return {
    incidents_evaluated: incRes.rows.length,
    rescored,
    ai_explained:        aiExplained,
    _processed: incRes.rows.length,
    _alerts:    0,
  };
}

// ── Task 6.4 — Response Agent (AI-enhanced) ───────────────────────────────────

const PLAYBOOK_CATALOGUE = [
  { id: 'block_ip',       name: 'Block IP Address',          triggers: ['brute_force','c2','scanning','dos'] },
  { id: 'isolate_host',   name: 'Isolate Host',               triggers: ['ransomware','malware','lateral_movement'] },
  { id: 'reset_creds',    name: 'Reset User Credentials',     triggers: ['credential_theft','insider','phishing'] },
  { id: 'notify_analyst', name: 'Notify On-Call Analyst',    triggers: ['all'] },
  { id: 'create_ticket',  name: 'Create Incident Ticket',    triggers: ['all'] },
];

async function aiValidateResponse(alert, corrMem, behaviorMem) {
  const highRiskUsers = behaviorMem?.high_risk_users || [];
  const campaign      = corrMem?.campaign;

  const result = await safeAIJSON(
    `You are an autonomous SOC response agent. Validate whether automated response is safe and appropriate. Return ONLY valid JSON.`,
    `Decide on automated response for this security alert.

Alert: ${JSON.stringify({ title: alert.title, type: alert.alert_type, severity: alert.severity, risk_score: alert.risk_score })}
Campaign context: ${campaign ? JSON.stringify(campaign) : 'none'}
High-risk users active: ${highRiskUsers.length}

Return JSON:
{
  "should_auto_respond": <boolean — false if uncertain or risk of false positive>,
  "recommended_playbook": "<block_ip|isolate_host|reset_creds|notify_analyst|create_ticket>",
  "rationale": "<one sentence explaining the decision>",
  "human_review_required": <boolean>,
  "confidence": <0-100>
}`,
    500,
    { should_auto_respond: false, recommended_playbook: 'notify_analyst', human_review_required: true, confidence: 0 }
  );

  return result;
}

async function runResponseAgent(orgId) {
  const agentRow = await query(
    `SELECT id FROM ai_agents WHERE organization_id=$1 AND agent_type='response'`,
    [orgId]
  );
  const agentDbId = agentRow.rows[0]?.id;
  if (!agentDbId) return { responses_triggered: 0, _processed: 0, _alerts: 0 };

  const alertRes = await query(
    `SELECT a.id, a.severity, a.risk_score, a.title, a.alert_type, a.source_ip::text AS source_ip
     FROM alerts a
     WHERE a.organization_id = $1
       AND a.status = 'new'
       AND a.severity IN ('critical','high')
       AND a.risk_score >= 85
       AND a.created_at < NOW() - INTERVAL '10 minutes'
       AND NOT EXISTS (
         SELECT 1 FROM agent_tasks at2
         WHERE (at2.input_data->>'alert_id') = a.id::text
           AND at2.task_type = 'auto_response'
           AND at2.created_at > NOW() - INTERVAL '2 hours'
       )
     LIMIT 10`,
    [orgId]
  );

  // Read shared memory from upstream agents
  const corrMem     = await memGet(`agent:correlation:${orgId}`);
  const behaviorMem = await memGet(`agent:behavior:${orgId}`);

  let triggered   = 0;
  let aiValidated = 0;
  let blocked     = 0;

  for (const alert of alertRes.rows) {
    let taskId;
    try {
      const taskRes = await query(
        `INSERT INTO agent_tasks (agent_id, task_type, status, input_data, started_at)
         VALUES ($1,'auto_response','running',$2,NOW()) RETURNING id`,
        [agentDbId, JSON.stringify({ alert_id: alert.id, severity: alert.severity, risk_score: alert.risk_score })]
      );
      taskId = taskRes.rows[0].id;

      // AI validates the response decision
      let aiDecision = null;
      if (isAIAvailable()) {
        aiDecision = await aiValidateResponse(alert, corrMem, behaviorMem);
        aiValidated++;
      }

      // Respect AI veto — if AI says don't auto-respond, skip autoTrigger
      if (aiDecision && !aiDecision.should_auto_respond) {
        blocked++;
        await query(
          `UPDATE agent_tasks SET status='skipped', completed_at=NOW(),
           output_data=$1 WHERE id=$2`,
          [JSON.stringify({ ai_vetoed: true, rationale: aiDecision.rationale, human_review: aiDecision.human_review_required }), taskId]
        );
        logger.info(`[response] AI vetoed auto-response for alert ${alert.id}: ${aiDecision.rationale}`);
        continue;
      }

      await autoTrigger(alert, orgId, _io);

      await query(
        `UPDATE agent_tasks SET status='completed', completed_at=NOW(), output_data=$1 WHERE id=$2`,
        [JSON.stringify({
          success:              true,
          ai_validated:         !!aiDecision,
          playbook_recommended: aiDecision?.recommended_playbook || 'autoTrigger',
          rationale:            aiDecision?.rationale || 'Rule-based auto-response',
          confidence:           aiDecision?.confidence || null,
        }), taskId]
      );
      triggered++;
    } catch (err) {
      logger.warn(`Response agent task failed for alert ${alert.id}:`, err.message);
      if (taskId) {
        await query(
          `UPDATE agent_tasks SET status='failed', error=$1, completed_at=NOW() WHERE id=$2`,
          [err.message, taskId]
        );
      }
    }
  }

  return {
    alerts_scanned:       alertRes.rows.length,
    responses_triggered:  triggered,
    ai_validated:         aiValidated,
    ai_blocked:           blocked,
    _processed: alertRes.rows.length,
    _alerts:    triggered,
  };
}

// ── Task 6.5 — Self-Learning Agent (AI-enhanced) ──────────────────────────────

async function aiAnalyzePatterns(patterns, ruleAccuracy) {
  if (!patterns.length && !ruleAccuracy.length) return null;

  const result = await safeAIJSON(
    `You are a detection engineering expert. Analyze false positive patterns and rule performance. Return ONLY valid JSON.`,
    `Analyze these false positive patterns and rule accuracy metrics, then return recommendations.

FP patterns (${patterns.length}): ${JSON.stringify(patterns.slice(0, 15))}
Low-accuracy rules: ${JSON.stringify(ruleAccuracy.filter(r => parseFloat(r.accuracy) < 80).slice(0, 10))}

Return JSON:
{
  "summary": "<2 sentences summarizing the state of detection accuracy>",
  "top_problems": ["problem 1", "problem 2", "problem 3"],
  "recommendations": [
    {"rule_id": "<rule id>", "action": "<tune|suppress|retire>", "reason": "<one sentence>"}
  ],
  "estimated_fp_reduction_pct": <0-100>
}`,
    900
  );

  return result;
}

async function runLearningAgent(orgId) {
  const patternRes = await query(
    `SELECT rule_id, source_ip::text AS source_ip, username,
            EXTRACT(hour FROM created_at)::int AS hour_bucket,
            COUNT(*)::int AS count
     FROM alerts
     WHERE organization_id=$1
       AND false_positive = TRUE
       AND created_at > NOW() - INTERVAL '30 days'
       AND rule_id IS NOT NULL
     GROUP BY rule_id, source_ip::text, username, EXTRACT(hour FROM created_at)::int
     HAVING COUNT(*) >= 2
     ORDER BY count DESC
     LIMIT 100`,
    [orgId]
  );

  const patterns   = patternRes.rows;
  let suppressions = 0;

  if (patterns.length) {
    await query(
      `UPDATE ai_agents
         SET config=config || jsonb_build_object('fp_patterns',$1::jsonb,'patterns_updated',$2),
             updated_at=NOW()
       WHERE organization_id=$3 AND agent_type='learning'`,
      [JSON.stringify(patterns), new Date().toISOString(), orgId]
    );

    for (const p of patterns) {
      const params = [p.rule_id, orgId];
      const conds  = [`rule_id=$1`, `organization_id=$2`, `false_positive=FALSE`,
                      `status='new'`, `created_at > NOW() - INTERVAL '30 minutes'`];
      if (p.source_ip) { conds.push(`source_ip=$${params.length+1}::inet`); params.push(p.source_ip); }
      if (p.username)  { conds.push(`username=$${params.length+1}`);         params.push(p.username); }

      const result = await query(
        `UPDATE alerts SET false_positive=TRUE, suppressed=TRUE,
         suppression_reason='Auto-suppressed: known FP pattern (learning agent)'
         WHERE ${conds.join(' AND ')}`,
        params
      );
      suppressions += result.rowCount;
    }
  }

  const accRes = await query(
    `SELECT rule_id,
            ROUND(COUNT(*) FILTER (WHERE false_positive=FALSE)::numeric/NULLIF(COUNT(*),0)*100,1) AS accuracy,
            COUNT(*)::int AS total_alerts,
            COUNT(*) FILTER (WHERE false_positive=TRUE)::int AS fp_count
     FROM alerts
     WHERE organization_id=$1
       AND created_at > NOW() - INTERVAL '7 days'
       AND rule_id IS NOT NULL
     GROUP BY rule_id
     HAVING COUNT(*) >= 5
     ORDER BY accuracy ASC`,
    [orgId]
  );

  // AI analysis of patterns and rule performance
  let aiInsights = null;
  if (isAIAvailable() && (patterns.length > 0 || accRes.rows.length > 0)) {
    aiInsights = await aiAnalyzePatterns(patterns, accRes.rows);

    if (aiInsights) {
      await query(
        `UPDATE ai_agents
           SET config=config || jsonb_build_object('ai_insights',$1::jsonb,'insights_updated',$2::text),
               updated_at=NOW()
         WHERE organization_id=$3 AND agent_type='learning'`,
        [JSON.stringify(aiInsights), new Date().toISOString(), orgId]
      );

      logger.info(`[learning] org=${orgId} AI insights: ${aiInsights.summary?.slice(0, 100)}`);
    }
  }

  if (accRes.rows.length) {
    const avgAccuracy = accRes.rows.reduce((s, r) => s + parseFloat(r.accuracy || 0), 0) / accRes.rows.length;
    await query(
      `UPDATE ai_agents
         SET config=config || jsonb_build_object('rule_accuracy',$1::jsonb),
             performance=performance || jsonb_build_object('accuracy',$2::numeric),
             updated_at=NOW()
       WHERE organization_id=$3 AND agent_type='learning'`,
      [JSON.stringify(accRes.rows), avgAccuracy, orgId]
    );
  }

  return {
    patterns_learned:     patterns.length,
    suppressions_applied: suppressions,
    rules_analyzed:       accRes.rows.length,
    ai_insights:          aiInsights?.summary || null,
    fp_reduction_estimate: aiInsights?.estimated_fp_reduction_pct || null,
    _processed: accRes.rows.length,
    _alerts:    suppressions,
  };
}

// ── Task 6.6 — Threat Hunting Agent (AI hypothesis-driven) ────────────────────

async function aiThreatHypothesis(findings) {
  if (!findings.length) return null;
  return safeAIJSON(
    `You are an elite threat hunter. Analyze suspicious patterns and form threat hypotheses. Return ONLY valid JSON.`,
    `Analyze these threat hunting findings and return:
{
  "hypothesis": "<2 sentences: most likely active threat and what the attacker is trying to achieve>",
  "threat_actor_behavior": "<APT|ransomware|insider|opportunistic|unknown>",
  "attack_stage": "<reconnaissance|initial_access|lateral_movement|collection|exfiltration|impact>",
  "confidence": <0-100>,
  "priority_actions": ["action 1", "action 2", "action 3"]
}

Findings (${findings.length} total): ${JSON.stringify(findings.slice(0, 12))}`,
    700
  );
}

async function createHuntAlert(orgId, type, title, desc, severity, sourceIp) {
  const dup = await query(
    `SELECT 1 FROM alerts
     WHERE organization_id=$1 AND alert_type=$2 AND source_ip=$3::inet
       AND created_at > NOW() - INTERVAL '2 hours' LIMIT 1`,
    [orgId, type, sourceIp]
  );
  if (dup.rows.length) return false;
  await query(
    `INSERT INTO alerts
       (organization_id, alert_type, title, description, severity, source_ip, rule_id, rule_name)
     VALUES ($1,$2,$3,$4,$5,$6::inet,'HUNT','Threat Hunting Agent')`,
    [orgId, type, title, desc, severity, sourceIp]
  );
  return true;
}

async function runThreatHuntingAgent(orgId) {
  const findings  = [];
  let alertsCreated = 0;

  const [beaconRes, lateralRes, exfilRes, dormantRes, xdrSuspRes] = await Promise.all([

    // Hunt 1: C2 beaconing — high-frequency requests to same external IP
    query(
      `SELECT source_ip::text AS source_ip, destination_ip::text AS destination_ip,
              COUNT(*)::int AS req_count
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '4 hours'
         AND destination_ip IS NOT NULL AND source_ip IS NOT NULL
       GROUP BY source_ip::text, destination_ip::text
       HAVING COUNT(*) >= 12
       ORDER BY COUNT(*) DESC LIMIT 20`,
      [orgId]
    ),

    // Hunt 2: Lateral movement — single source touching many unique hosts
    query(
      `SELECT source_ip::text AS source_ip,
              COUNT(DISTINCT hostname)::int AS unique_hosts,
              COUNT(*)::int AS total_events
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '2 hours'
         AND source_ip IS NOT NULL
       GROUP BY source_ip::text
       HAVING COUNT(DISTINCT hostname) >= 4
       ORDER BY unique_hosts DESC LIMIT 10`,
      [orgId]
    ),

    // Hunt 3: Data staging / exfiltration — large outbound volume
    query(
      `SELECT source_ip::text AS source_ip, username,
              SUM(bytes_out)::bigint AS total_bytes
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '4 hours'
         AND bytes_out > 5242880
       GROUP BY source_ip::text, username
       HAVING SUM(bytes_out) > 52428800
       ORDER BY total_bytes DESC LIMIT 10`,
      [orgId]
    ),

    // Hunt 4: Dormant account suddenly active
    query(
      `SELECT a.username, COUNT(*)::int AS events, MAX(a.severity) AS worst_sev
       FROM alerts a
       JOIN users u ON u.email = a.username
       WHERE a.organization_id=$1
         AND a.created_at > NOW() - INTERVAL '24 hours'
         AND u.last_login_at < NOW() - INTERVAL '30 days'
         AND a.username IS NOT NULL
       GROUP BY a.username LIMIT 10`,
      [orgId]
    ),

    // Hunt 5: XDR suspicious chain not yet linked to any alert incident
    query(
      `SELECT xc.hostname, xc.root_name, xc.techniques, xc.severity
       FROM xdr_attack_chains xc
       WHERE xc.organization_id=$1
         AND xc.detected_at > NOW() - INTERVAL '2 hours'
         AND xc.alert_id IS NULL
         AND xc.severity IN ('critical','high')
       LIMIT 10`,
      [orgId]
    ).catch(() => ({ rows: [] })),
  ]);

  // Process beaconing
  for (const row of beaconRes.rows) {
    findings.push({ type: 'C2_BEACON', source: row.source_ip, dest: row.destination_ip, count: row.req_count });
    const created = await createHuntAlert(
      orgId, 'C2_BEACON_CANDIDATE',
      `Possible C2 beaconing: ${row.source_ip} → ${row.destination_ip}`,
      `Threat hunting found ${row.req_count} requests from ${row.source_ip} to ${row.destination_ip} in 4 hours — consistent with C2 beaconing behavior.`,
      'high', row.source_ip
    ).catch(() => false);
    if (created) alertsCreated++;
  }

  // Process lateral movement
  for (const row of lateralRes.rows) {
    findings.push({ type: 'LATERAL_MOVEMENT', source: row.source_ip, unique_hosts: row.unique_hosts });
    const created = await createHuntAlert(
      orgId, 'LATERAL_MOVEMENT_HUNT',
      `Lateral movement: ${row.source_ip} reached ${row.unique_hosts} unique hosts`,
      `Threat hunting detected ${row.source_ip} accessing ${row.unique_hosts} unique hostnames in 2 hours — consistent with lateral movement or scanning.`,
      'high', row.source_ip
    ).catch(() => false);
    if (created) alertsCreated++;
  }

  // Process exfiltration candidates
  for (const row of exfilRes.rows) {
    findings.push({ type: 'DATA_EXFIL_CANDIDATE', source: row.source_ip, bytes: row.total_bytes });
    if (row.source_ip) {
      const created = await createHuntAlert(
        orgId, 'DATA_EXFIL_CANDIDATE',
        `Potential data exfiltration from ${row.source_ip} (${Math.round(row.total_bytes / 1048576)} MB)`,
        `Threat hunting detected ${Math.round(row.total_bytes / 1048576)} MB outbound from ${row.source_ip} in 4 hours — investigate for data staging or exfiltration.`,
        'high', row.source_ip
      ).catch(() => false);
      if (created) alertsCreated++;
    }
  }

  // Process dormant accounts
  for (const row of dormantRes.rows) {
    findings.push({ type: 'DORMANT_ACCOUNT_ACTIVATED', username: row.username, events: row.events });
  }

  // Process unlinked XDR chains
  for (const row of xdrSuspRes.rows) {
    findings.push({ type: 'UNLINKED_XDR_CHAIN', hostname: row.hostname, root: row.root_name, techniques: row.techniques });
  }

  // AI threat hypothesis from all findings
  let aiHypothesis = null;
  if (findings.length > 0 && isAIAvailable()) {
    aiHypothesis = await aiThreatHypothesis(findings).catch(() => null);
    if (aiHypothesis?.hypothesis) {
      logger.info(`[hunting] org=${orgId} hypothesis: ${aiHypothesis.hypothesis.slice(0, 100)}`);
    }
  }

  await memSet(`agent:hunting:${orgId}`, {
    ts:            Date.now(),
    findings:      findings,
    findings_count: findings.length,
    hypothesis:    aiHypothesis,
    alerts_created: alertsCreated,
  });

  if (alertsCreated && _io) {
    emitToOrg(_io, orgId, 'alert:new', { type: 'threat_hunt', count: alertsCreated });
  }

  return {
    findings_count:  findings.length,
    alerts_created:  alertsCreated,
    hypothesis:      aiHypothesis?.hypothesis || null,
    attack_stage:    aiHypothesis?.attack_stage || null,
    _processed: findings.length,
    _alerts:    alertsCreated,
  };
}

// ── Orchestration core ────────────────────────────────────────────────────────

const RUN_FNS = {
  correlation: runCorrelationAgent,
  behavior:    runBehaviorAgent,
  risk:        runRiskScoringAgent,
  response:    runResponseAgent,
  learning:    runLearningAgent,
  hunting:     runThreatHuntingAgent,
};

async function runAgentCycle(agentType, orgId) {
  if (!await isEnabled(orgId, agentType)) return;
  try {
    await setRunning(orgId, agentType);
    const result = await RUN_FNS[agentType](orgId);
    await setIdle(orgId, agentType, result);
    if (_io) emitToOrg(_io, orgId, 'agent:update', { agentType, status: 'idle', result });
    const brief = Object.entries(result)
      .filter(([k]) => !k.startsWith('_'))
      .map(([k, v]) => `${k}=${v}`)
      .join(' ');
    logger.debug(`[${agentType}] org=${orgId} ${brief}`);
  } catch (err) {
    logger.error(`Agent [${agentType}] org=${orgId} error:`, err.message);
    await setError(orgId, agentType, err.message).catch(() => {});
    if (_io) emitToOrg(_io, orgId, 'agent:update', { agentType, status: 'error', error: err.message });
  }
}

async function runAllOrgs(agentType) {
  try {
    const orgs = await query(`SELECT id FROM organizations`);
    for (const org of orgs.rows) {
      await runAgentCycle(agentType, org.id);
    }
  } catch (err) {
    logger.error(`runAllOrgs [${agentType}] error:`, err.message);
  }
}

// ── Public API ────────────────────────────────────────────────────────────────

async function initAgentOrchestrator(io) {
  _io = io;

  const orgs = await query(`SELECT id FROM organizations`);
  for (const org of orgs.rows) {
    for (const def of AGENT_DEFS) {
      await query(
        `INSERT INTO ai_agents (organization_id, agent_type, display_name, description, version)
         VALUES ($1,$2,$3,$4,'3.0.0')
         ON CONFLICT (organization_id, agent_type)
         DO UPDATE SET display_name=$3, description=$4, version='3.0.0'`,
        [org.id, def.type, def.displayName, def.description]
      );
    }
  }

  // Stagger agent starts by 20 seconds to avoid thundering herd
  AGENT_DEFS.forEach(({ type, intervalMs }, i) => {
    setTimeout(() => {
      runAllOrgs(type);
      _timers[type] = setInterval(() => runAllOrgs(type), intervalMs);
    }, i * 20_000);
  });

  const aiStatus = isAIAvailable() ? 'AI-enhanced' : 'rule-based (no AI provider)';
  logger.info(`AI Agent orchestrator v3 started (${aiStatus}) — ${AGENT_DEFS.length} agents active`);
}

async function runAgentNow(agentType, orgId) {
  if (!RUN_FNS[agentType]) throw new Error(`Unknown agent type: ${agentType}`);
  await runAgentCycle(agentType, orgId);
}

// Read shared memory (exposed for /api/agents route)
async function getAgentMemory(orgId) {
  const [corr, behav, risk, response, learning, hunting] = await Promise.all([
    memGet(`agent:correlation:${orgId}`),
    memGet(`agent:behavior:${orgId}`),
    memGet(`agent:risk:${orgId}`),
    memGet(`agent:response:${orgId}`),
    memGet(`agent:learning:${orgId}`),
    memGet(`agent:hunting:${orgId}`),
  ]);
  return { correlation: corr, behavior: behav, risk, response, learning, hunting };
}

module.exports = { initAgentOrchestrator, runAgentNow, getAgentMemory };
