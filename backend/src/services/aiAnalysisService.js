'use strict';
const { callAI, parseJSON, isAIAvailable } = require('../config/aiProvider');
const { query } = require('../config/database');
const logger    = require('../utils/logger');

// ── Incident analysis ─────────────────────────────────────────────────────────
// Called after incident creation — populates ai_summary, attack_chain, root_cause, iocs
const analyzeIncident = async (incidentId) => {
  if (!isAIAvailable()) {
    logger.warn('analyzeIncident: no AI provider configured, skipping');
    return null;
  }

  const result = await query(
    `SELECT i.*,
            json_agg(
              json_build_object(
                'title', a.title, 'severity', a.severity, 'alert_type', a.alert_type,
                'source_ip', a.source_ip, 'description', a.description,
                'mitre_tactics', a.mitre_tactics, 'mitre_techniques', a.mitre_techniques,
                'created_at', a.created_at
              )
            ) FILTER (WHERE a.id IS NOT NULL) AS alerts
     FROM incidents i
     LEFT JOIN alerts a ON a.incident_id = i.id
     WHERE i.id = $1
     GROUP BY i.id`,
    [incidentId]
  );

  const incident = result.rows[0];
  if (!incident) throw new Error('Incident not found');

  const context = {
    title:           incident.title,
    description:     incident.description,
    severity:        incident.severity,
    source_ip:       incident.source_ip,
    affected_hosts:  incident.affected_hosts,
    mitre_tactics:   incident.mitre_tactics,
    mitre_techniques: incident.mitre_techniques,
    alert_count:     incident.alerts?.length || 0,
    alerts:          (incident.alerts || []).slice(0, 8),
  };

  const system = `You are an expert SOC analyst with 15 years of experience in incident response and threat intelligence.
Analyze security incidents precisely and return ONLY valid JSON — no markdown, no explanation outside the JSON.`;

  const prompt = `Analyze this security incident and return a JSON object with exactly these fields:
{
  "summary": "2-3 sentence executive summary of what happened and the business impact",
  "attackChain": [{"stage": "kill chain stage", "description": "what happened", "indicators": ["IOC or observable"]}],
  "rootCause": "single sentence identifying the root cause",
  "riskScore": <integer 0-100>,
  "recommendations": ["immediate action 1", "immediate action 2", "immediate action 3"],
  "iocs": [{"type": "ip|domain|hash|url", "value": "indicator value", "description": "why it is malicious"}]
}

Incident data:
${JSON.stringify(context, null, 2)}`;

  let parsed;
  try {
    const raw = await callAI(system, prompt, 2000);
    parsed = parseJSON(raw, null);
    if (!parsed?.summary) throw new Error('Bad structure');
  } catch (err) {
    logger.error('analyzeIncident parse error:', err.message);
    return null;
  }

  await query(
    `UPDATE incidents SET
       ai_summary       = $1,
       attack_chain     = $2::jsonb,
       root_cause       = $3,
       risk_score       = $4,
       iocs             = $5::jsonb,
       confidence_score = 88
     WHERE id = $6`,
    [
      parsed.summary,
      JSON.stringify(parsed.attackChain || []),
      parsed.rootCause || null,
      Math.min(100, Math.max(0, parseInt(parsed.riskScore) || 50)),
      JSON.stringify(parsed.iocs || []),
      incidentId,
    ]
  );

  logger.info(`AI incident analysis complete: ${incidentId} | risk=${parsed.riskScore}`);
  return parsed;
};

// ── Log / alert triage ────────────────────────────────────────────────────────
// Called by detection agent for events that matched NO rules (rule-based is primary)
const analyzeLogEntry = async (logEntry, orgContext) => {
  if (!isAIAvailable()) return { isThreat: false, severity: 'informational', confidence: 0 };

  const system = `You are an expert cybersecurity analyst specializing in log-based threat detection.
Return ONLY valid JSON — no markdown, no preamble.`;

  const prompt = `Analyze this log entry for security threats.

Return JSON with exactly:
{
  "isThreat": <boolean>,
  "threatType": "<string or null>",
  "severity": "<critical|high|medium|low|informational>",
  "confidence": <0-100>,
  "riskScore": <0-100>,
  "description": "<one sentence explanation>",
  "recommendedAction": "<one sentence action>"
}

Log entry: ${JSON.stringify(logEntry)}
Org context: ${JSON.stringify(orgContext)}`;

  try {
    const raw = await callAI(system, prompt, 512);
    const parsed = parseJSON(raw, null);
    if (!parsed || typeof parsed.isThreat !== 'boolean') {
      return { isThreat: false, severity: 'informational', confidence: 0 };
    }
    return parsed;
  } catch (err) {
    logger.error('analyzeLogEntry error:', err.message);
    return { isThreat: false, severity: 'informational', confidence: 0 };
  }
};

// ── Executive report narrative ────────────────────────────────────────────────
const generateIncidentReport = async (incidents, period) => {
  if (!isAIAvailable()) throw new Error('No AI provider configured');

  const system = `You are a senior cybersecurity analyst writing board-level security reports.
Be professional, precise, and action-oriented. Format as clean markdown.`;

  const prompt = `Write an executive security report for the period: ${period}

Incident summary (${incidents.length} incidents):
${JSON.stringify(incidents.slice(0, 20), null, 2)}

Structure:
# Executive Summary
(2-3 paragraphs — business impact focus)

# Key Findings
(bullet points)

# Threat Landscape
(1-2 paragraphs on attack patterns observed)

# Top 3 Risks
(name, likelihood, impact for each)

# Recommended Actions
(prioritised bullet list)`;

  return callAI(system, prompt, 3000);
};

// ── Alert triage suggestion ───────────────────────────────────────────────────
// Analyst-facing: given an alert, return triage steps and likely false-positive probability
const triageAlert = async (alertId) => {
  if (!isAIAvailable()) return null;

  const result = await query(
    `SELECT a.*, i.title AS incident_title
     FROM alerts a
     LEFT JOIN incidents i ON i.id = a.incident_id
     WHERE a.id = $1`,
    [alertId]
  );
  const alert = result.rows[0];
  if (!alert) return null;

  const system = `You are a Tier-2 SOC analyst providing triage guidance. Return ONLY valid JSON.`;

  const prompt = `Triage this security alert and return JSON:
{
  "verdict": "<true_positive|false_positive|needs_investigation>",
  "fp_probability": <0-100>,
  "triage_steps": ["step 1", "step 2", "step 3"],
  "likely_cause": "<one sentence>",
  "escalate": <boolean>,
  "escalation_reason": "<reason or null>"
}

Alert: ${JSON.stringify({
    title:       alert.title,
    alert_type:  alert.alert_type,
    severity:    alert.severity,
    source_ip:   alert.source_ip,
    description: alert.description,
    mitre_tactics:    alert.mitre_tactics,
    mitre_techniques: alert.mitre_techniques,
    raw_log_snippet:  (alert.raw_log || '').slice(0, 500),
  })}`;

  try {
    const raw = await callAI(system, prompt, 700);
    return parseJSON(raw, null);
  } catch (err) {
    logger.error('triageAlert error:', err.message);
    return null;
  }
};

// ── Chat / analyst Q&A ────────────────────────────────────────────────────────
// Takes a freeform question + optional context (incident/alert data)
const chatWithAnalyst = async (question, context = {}) => {
  if (!isAIAvailable()) throw new Error('No AI provider configured');

  const system = `You are an expert SOC analyst assistant embedded in a security operations platform.
You have access to the current incident and alert context provided below.
Answer concisely and accurately. Format key technical terms in backticks.
If you are unsure, say so — do not hallucinate IOCs or CVEs.`;

  const contextStr = Object.keys(context).length
    ? `\nCurrent context:\n${JSON.stringify(context, null, 2)}\n`
    : '';

  const response = await callAI(system, `${contextStr}\nAnalyst question: ${question}`, 1200);
  return response;
};

module.exports = {
  analyzeIncident,
  analyzeLogEntry,
  generateIncidentReport,
  triageAlert,
  chatWithAnalyst,
};
