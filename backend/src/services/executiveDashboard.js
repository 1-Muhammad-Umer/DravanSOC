'use strict';
const { query } = require('../config/database');
const logger    = require('../utils/logger');

// ── Task 8.1 — Real KPI calculations ─────────────────────────────────────────

async function getKPIs(orgId, days = 30) {
  const [mttdRes, mttrRes, slaRes, trendRes, volumeRes] = await Promise.all([

    // MTTD: avg minutes from first alert to incident creation
    query(
      `SELECT ROUND(
         AVG(EXTRACT(EPOCH FROM (i.created_at - first_a.first_alert)) / 60)
       )::int AS mttd_minutes
       FROM incidents i
       JOIN LATERAL (
         SELECT MIN(created_at) AS first_alert
         FROM alerts WHERE incident_id = i.id
       ) first_a ON first_a.first_alert IS NOT NULL
       WHERE i.organization_id = $1
         AND i.created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // MTTR: avg minutes/hours from creation to resolution
    query(
      `SELECT
         ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 60))::int AS mttr_minutes,
         ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 3600), 1)::numeric AS mttr_hours,
         COUNT(*) AS resolved_count
       FROM incidents
       WHERE organization_id = $1
         AND resolved_at IS NOT NULL
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // SLA compliance
    query(
      `SELECT
         COUNT(*) AS total,
         COUNT(*) FILTER (WHERE sla_due_at IS NOT NULL AND resolved_at IS NOT NULL AND resolved_at <= sla_due_at)   AS on_time,
         COUNT(*) FILTER (WHERE sla_due_at IS NOT NULL AND resolved_at IS NOT NULL AND resolved_at  > sla_due_at)   AS resolved_late,
         COUNT(*) FILTER (WHERE sla_due_at < NOW() AND status NOT IN ('resolved','closed'))                         AS currently_breached
       FROM incidents
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // Daily incident + alert trend
    query(
      `SELECT
         d::date AS date,
         COALESCE(i.cnt, 0) AS incidents,
         COALESCE(a.cnt, 0) AS alerts
       FROM generate_series(
         (NOW() - ($2 || ' days')::interval)::date,
         NOW()::date,
         '1 day'::interval
       ) d
       LEFT JOIN (
         SELECT DATE(created_at) AS dt, COUNT(*) AS cnt
         FROM incidents WHERE organization_id = $1
           AND created_at > NOW() - ($2 || ' days')::interval
         GROUP BY DATE(created_at)
       ) i ON i.dt = d::date
       LEFT JOIN (
         SELECT DATE(created_at) AS dt, COUNT(*) AS cnt
         FROM alerts WHERE organization_id = $1
           AND created_at > NOW() - ($2 || ' days')::interval
         GROUP BY DATE(created_at)
       ) a ON a.dt = d::date
       ORDER BY d`,
      [orgId, days]
    ),

    // Alert volume by severity + FP rate
    query(
      `SELECT
         COUNT(*) AS total,
         COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
         COUNT(*) FILTER (WHERE severity = 'high')     AS high,
         COUNT(*) FILTER (WHERE severity = 'medium')   AS medium,
         COUNT(*) FILTER (WHERE severity = 'low')      AS low,
         COUNT(*) FILTER (WHERE false_positive = TRUE) AS false_positives,
         ROUND(
           COUNT(*) FILTER (WHERE false_positive = TRUE)::numeric
           / NULLIF(COUNT(*), 0) * 100, 1
         ) AS fp_rate_pct
       FROM alerts
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),
  ]);

  const sla = slaRes.rows[0];
  const withSLA    = parseInt(sla.on_time) + parseInt(sla.resolved_late);
  const slaCompliance = (withSLA + parseInt(sla.currently_breached)) > 0
    ? Math.round(parseInt(sla.on_time) / Math.max(1, withSLA + parseInt(sla.currently_breached)) * 100)
    : 100;

  return {
    period_days:        days,
    mttd_minutes:       mttdRes.rows[0]?.mttd_minutes   ?? null,
    mttr_minutes:       mttrRes.rows[0]?.mttr_minutes   ?? null,
    mttr_hours:         mttrRes.rows[0]?.mttr_hours     ?? null,
    resolved_count:     parseInt(mttrRes.rows[0]?.resolved_count) || 0,
    sla_compliance_pct: slaCompliance,
    sla_on_time:        parseInt(sla.on_time) || 0,
    sla_late:           parseInt(sla.resolved_late) || 0,
    sla_breached:       parseInt(sla.currently_breached) || 0,
    sla_total:          parseInt(sla.total) || 0,
    trend:              trendRes.rows,
    volume:             volumeRes.rows[0] || {},
  };
}

// ── Task 8.2 — Live security posture score ────────────────────────────────────

async function getPostureScore(orgId) {
  const [incRes, alertRes, agentRes, uebaRes, iocRes] = await Promise.all([

    query(
      `SELECT
         COUNT(*) FILTER (WHERE severity='critical' AND status NOT IN ('resolved','closed'))         AS critical_open,
         COUNT(*) FILTER (WHERE severity='high'     AND status NOT IN ('resolved','closed'))         AS high_open,
         COUNT(*) FILTER (WHERE sla_due_at < NOW()  AND status NOT IN ('resolved','closed'))         AS sla_breached
       FROM incidents WHERE organization_id = $1`,
      [orgId]
    ),

    query(
      `SELECT
         COUNT(*) FILTER (WHERE severity='critical' AND status='new'
                           AND created_at < NOW() - INTERVAL '1 hour') AS stale_critical,
         COUNT(*) FILTER (WHERE false_positive = TRUE
                           AND created_at > NOW() - INTERVAL '7 days') AS fp_7d,
         COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days') AS total_7d
       FROM alerts WHERE organization_id = $1`,
      [orgId]
    ),

    query(
      `SELECT COUNT(*) FILTER (WHERE status = 'error') AS error_agents
       FROM ai_agents WHERE organization_id = $1`,
      [orgId]
    ),

    query(
      `SELECT COUNT(*) FILTER (WHERE anomaly_score >= 70) AS high_risk_users
       FROM ueba_anomalies WHERE organization_id = $1`,
      [orgId]
    ),

    query(
      `SELECT COUNT(*) AS ioc_hits_24h
       FROM alerts
       WHERE organization_id = $1
         AND alert_type = 'IOC_MATCH'
         AND created_at > NOW() - INTERVAL '24 hours'`,
      [orgId]
    ),
  ]);

  const criticalOpen  = parseInt(incRes.rows[0]?.critical_open)   || 0;
  const highOpen      = parseInt(incRes.rows[0]?.high_open)        || 0;
  const slaBreached   = parseInt(incRes.rows[0]?.sla_breached)     || 0;
  const staleCritical = parseInt(alertRes.rows[0]?.stale_critical) || 0;
  const errorAgents   = parseInt(agentRes.rows[0]?.error_agents)   || 0;
  const highRiskUsers = parseInt(uebaRes.rows[0]?.high_risk_users) || 0;
  const iocHits       = parseInt(iocRes.rows[0]?.ioc_hits_24h)     || 0;
  const fp7d          = parseInt(alertRes.rows[0]?.fp_7d)          || 0;
  const total7d       = parseInt(alertRes.rows[0]?.total_7d)       || 0;
  const fpRate        = total7d > 0 ? fp7d / total7d : 0;

  const deductions = {
    critical_incidents: Math.min(criticalOpen  * 8, 32),
    high_incidents:     Math.min(highOpen      * 3, 15),
    sla_breaches:       Math.min(slaBreached   * 4, 20),
    stale_alerts:       Math.min(staleCritical * 1, 10),
    agent_errors:       Math.min(errorAgents   * 5, 10),
    ueba_risk:          Math.min(highRiskUsers * 3,  9),
    ioc_hits:           Math.min(iocHits       * 2, 10),
    high_fp_rate:       fpRate > 0.3 ? 5 : 0,
  };

  const totalDeduction = Object.values(deductions).reduce((s, v) => s + v, 0);
  const score = Math.max(0, Math.min(100, 100 - totalDeduction));
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';
  const label = score >= 85 ? 'Excellent' : score >= 70 ? 'Good' : score >= 55 ? 'Fair' : score >= 40 ? 'Poor' : 'Critical';

  return {
    score,
    grade,
    label,
    deductions,
    factors: {
      critical_open:   criticalOpen,
      high_open:       highOpen,
      sla_breached:    slaBreached,
      stale_critical:  staleCritical,
      error_agents:    errorAgents,
      high_risk_users: highRiskUsers,
      ioc_hits_24h:    iocHits,
      fp_rate_pct:     Math.round(fpRate * 100),
    },
  };
}

// ── Task 8.3 — SOC2 evidence bundle ───────────────────────────────────────────

async function getSOC2Evidence(orgId, days = 90) {
  const [authAlerts, incidentSummary, auditActions, userAccess, alertCoverage, slaSummary, topIncidents] = await Promise.all([

    // CC6: Authentication and credential threat alerts
    query(
      `SELECT alert_type, severity, COUNT(*) AS count, MAX(created_at) AS last_seen
       FROM alerts
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval
         AND alert_type IN (
           'BRUTE_FORCE_SSH','BRUTE_FORCE_RDP','BRUTE_FORCE_WEB',
           'PASSWORD_SPRAY','CREDENTIAL_STUFFING','MFA_BYPASS_ATTEMPT',
           'DEFAULT_CREDENTIALS','IMPOSSIBLE_TRAVEL','CREDENTIAL_DUMPING'
         )
       GROUP BY alert_type, severity ORDER BY count DESC`,
      [orgId, days]
    ),

    // CC7: Incident response metrics
    query(
      `SELECT
         COUNT(*)                                                                              AS total,
         COUNT(*) FILTER (WHERE status = 'resolved')                                          AS resolved,
         COUNT(*) FILTER (WHERE status IN ('open','investigating'))                            AS open,
         COUNT(*) FILTER (WHERE severity = 'critical')                                        AS critical,
         ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at))/3600)
               FILTER (WHERE resolved_at IS NOT NULL), 1)                                     AS avg_mttr_hours,
         MIN(created_at)                                                                       AS period_start,
         MAX(created_at)                                                                       AS period_end
       FROM incidents
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // CC8: Change management audit trail
    query(
      `SELECT action, COUNT(*) AS count
       FROM audit_logs
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval
       GROUP BY action ORDER BY count DESC LIMIT 20`,
      [orgId, days]
    ),

    // CC6: User access review
    query(
      `SELECT u.email, u.role, u.last_login_at, u.created_at,
              COUNT(al.id) AS audit_events_in_period
       FROM users u
       LEFT JOIN audit_logs al ON al.user_id = u.id
         AND al.created_at > NOW() - ($2 || ' days')::interval
       WHERE u.organization_id = $1 AND u.is_active = TRUE
       GROUP BY u.id, u.email, u.role, u.last_login_at, u.created_at
       ORDER BY u.role, u.email`,
      [orgId, days]
    ),

    // CC7: Alert monitoring coverage
    query(
      `SELECT
         COUNT(*)                                                                    AS total_alerts,
         COUNT(DISTINCT alert_type)                                                  AS unique_threat_types,
         COUNT(*) FILTER (WHERE false_positive = TRUE)                              AS false_positives,
         COUNT(*) FILTER (WHERE incident_id IS NOT NULL)                            AS escalated_to_incident,
         ROUND(COUNT(*) FILTER (WHERE false_positive = TRUE)::numeric
               / NULLIF(COUNT(*), 0) * 100, 1)                                     AS fp_rate_pct
       FROM alerts
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // A1: Availability — SLA metrics
    query(
      `SELECT
         COUNT(*)                                                                        AS total,
         COUNT(*) FILTER (WHERE sla_due_at IS NOT NULL)                                AS with_sla,
         COUNT(*) FILTER (WHERE resolved_at IS NOT NULL AND resolved_at <= sla_due_at) AS met_sla,
         COUNT(*) FILTER (WHERE sla_due_at < NOW() AND status NOT IN ('resolved','closed')) AS breached
       FROM incidents
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval`,
      [orgId, days]
    ),

    // CC9: Top risk incidents
    query(
      `SELECT title, severity, status, risk_score, created_at, resolved_at, mitre_tactics
       FROM incidents
       WHERE organization_id = $1
         AND created_at > NOW() - ($2 || ' days')::interval
       ORDER BY risk_score DESC LIMIT 20`,
      [orgId, days]
    ),
  ]);

  const sla = slaSummary.rows[0];
  const slaWith = parseInt(sla?.with_sla) || 0;
  const slaMet  = parseInt(sla?.met_sla)  || 0;
  const slaCompliance = slaWith > 0 ? Math.round((slaMet / slaWith) * 100) : 100;

  return {
    generated_at:  new Date().toISOString(),
    period_days:   days,
    framework:     'SOC2 Type II',
    controls: {
      CC6_logical_access: {
        description: 'Logical and physical access controls — authentication monitoring and credential security',
        auth_threat_alerts:  authAlerts.rows,
        user_access_review:  userAccess.rows,
      },
      CC7_system_operations: {
        description: 'System operations — continuous monitoring, incident management, and detection coverage',
        incident_summary:    incidentSummary.rows[0] || {},
        alert_coverage:      alertCoverage.rows[0]   || {},
      },
      CC8_change_management: {
        description: 'Change management — audit trail of system and access configuration changes',
        audit_actions:       auditActions.rows,
      },
      CC9_risk_mitigation: {
        description: 'Risk assessment and mitigation — threat intelligence integration and risk scoring',
        top_risk_incidents:  topIncidents.rows,
      },
      A1_availability: {
        description: 'Availability commitments — SLA compliance and incident response times',
        sla_compliance_pct:  slaCompliance,
        sla_raw:             sla || {},
      },
    },
  };
}

// ── Top open risks for dashboard widget ───────────────────────────────────────

async function getTopRisks(orgId) {
  const [incidents, alerts] = await Promise.all([
    query(
      `SELECT id, title, severity, status, risk_score, source_ip, mitre_tactics, created_at, sla_due_at
       FROM incidents
       WHERE organization_id = $1 AND status NOT IN ('resolved','closed')
       ORDER BY risk_score DESC NULLS LAST, created_at DESC
       LIMIT 10`,
      [orgId]
    ),
    query(
      `SELECT id, title, severity, alert_type, source_ip, risk_score, created_at
       FROM alerts
       WHERE organization_id = $1 AND status = 'new' AND false_positive IS NOT TRUE
       ORDER BY risk_score DESC NULLS LAST, created_at DESC
       LIMIT 10`,
      [orgId]
    ),
  ]);
  return { incidents: incidents.rows, alerts: alerts.rows };
}

// ── Task 8.4 — AI Autonomy Score ──────────────────────────────────────────────
// Measures how much of SOC work the AI handles autonomously vs requiring humans.

async function getAutonomyScore(orgId) {
  const [agentRes, taskRes, suppressRes, alertRes] = await Promise.all([

    query(
      `SELECT
         COUNT(*)::int                                              AS total,
         COUNT(*) FILTER (WHERE enabled = TRUE)::int               AS enabled_count,
         COUNT(*) FILTER (WHERE status IN ('running','idle'))::int  AS active,
         COUNT(*) FILTER (WHERE status = 'error')::int             AS errored
       FROM ai_agents WHERE organization_id = $1`,
      [orgId]
    ),

    query(
      `SELECT
         COUNT(*)::int                                              AS total,
         COUNT(*) FILTER (WHERE at.status = 'completed')::int      AS completed,
         COUNT(*) FILTER (WHERE at.status = 'skipped')::int        AS ai_vetoed,
         COUNT(*) FILTER (WHERE (at.output_data->>'ai_validated')::boolean = TRUE)::int AS ai_validated
       FROM agent_tasks at
       JOIN ai_agents ag ON ag.id = at.agent_id
       WHERE ag.organization_id = $1
         AND at.created_at > NOW() - INTERVAL '24 hours'`,
      [orgId]
    ),

    query(
      `SELECT COUNT(*)::int AS auto_suppressed
       FROM alerts
       WHERE organization_id = $1
         AND suppressed = TRUE
         AND suppression_reason LIKE '%learning agent%'
         AND created_at > NOW() - INTERVAL '24 hours'`,
      [orgId]
    ),

    query(
      `SELECT
         COUNT(*)::int                                  AS total_24h,
         COUNT(*) FILTER (WHERE status != 'new')::int   AS handled
       FROM alerts
       WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '24 hours'`,
      [orgId]
    ),
  ]);

  const agents     = agentRes.rows[0] || {};
  const tasks      = taskRes.rows[0]  || {};
  const totalAgents   = parseInt(agents.total)   || 1;
  const activeAgents  = parseInt(agents.active)  || 0;
  const totalTasks    = parseInt(tasks.total)    || 0;
  const completedTasks = parseInt(tasks.completed) || 0;
  const aiValidated   = parseInt(tasks.ai_validated) || 0;
  const suppressed    = parseInt(suppressRes.rows[0]?.auto_suppressed) || 0;
  const totalAlerts   = parseInt(alertRes.rows[0]?.total_24h) || 0;
  const handledAlerts = parseInt(alertRes.rows[0]?.handled)   || 0;

  // Component 1: Agent health — 0–30 pts
  const agentScore = Math.round((activeAgents / totalAgents) * 30);

  // Component 2: Autonomous decision rate — 0–40 pts
  const autoDecisionRate = totalTasks > 0 ? (completedTasks / totalTasks) * 100 : 85;
  const autoScore = Math.round((Math.min(autoDecisionRate, 100) / 100) * 40);

  // Component 3: Self-learning effectiveness (FP suppression) — 0–30 pts
  const suppressionRate = totalAlerts > 0 ? (suppressed / totalAlerts) * 100 : 0;
  const learningScore   = Math.min(30, Math.round(suppressionRate * 3));

  const score = Math.min(100, agentScore + autoScore + learningScore);
  const label =
    score >= 85 ? 'Highly Autonomous' :
    score >= 65 ? 'Mostly Autonomous' :
    score >= 45 ? 'Semi-Autonomous'   :
    score >= 25 ? 'Supervised'        : 'Manual';

  return {
    score,
    label,
    components: {
      agent_health: {
        score: agentScore,
        max:   30,
        factors: [
          `${activeAgents}/${totalAgents} agents active`,
          ...(parseInt(agents.errored) ? [`${agents.errored} agents in error state`] : []),
        ],
      },
      autonomous_decisions: {
        score: autoScore,
        max:   40,
        factors: [
          `${completedTasks} tasks completed in 24h`,
          `${aiValidated} AI-validated decisions`,
          ...(parseInt(tasks.ai_vetoed) ? [`${tasks.ai_vetoed} actions vetoed by AI`] : []),
        ],
      },
      self_learning: {
        score: learningScore,
        max:   30,
        factors: [
          `${suppressed} alerts auto-suppressed (learning agent)`,
          `${totalAlerts > 0 ? Math.round((handledAlerts / totalAlerts) * 100) : 0}% alert handling rate`,
        ],
      },
    },
  };
}

module.exports = { getKPIs, getPostureScore, getSOC2Evidence, getTopRisks, getAutonomyScore };
