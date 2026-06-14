'use strict';
const express = require('express');
const router = express.Router();
const { query } = require('../config/database');

// GET /api/dashboard/stats
router.get('/stats', async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const [
      incidentStats, alertStats, agentStats, trendData, topThreats, recentActivity
    ] = await Promise.all([
      // Incident statistics
      query(`
        SELECT
          COUNT(*) FILTER (WHERE status IN ('open','investigating')) as open_incidents,
          COUNT(*) FILTER (WHERE status = 'open' AND severity = 'critical') as critical_open,
          COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours') as incidents_24h,
          COUNT(*) FILTER (WHERE status = 'resolved' AND resolved_at > NOW() - INTERVAL '7 days') as resolved_7d,
          ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at))/3600) FILTER (WHERE resolved_at IS NOT NULL)::numeric, 1) as avg_resolution_hours,
          COUNT(*) FILTER (WHERE sla_due_at < NOW() AND status NOT IN ('resolved','closed')) as sla_breached
        FROM incidents WHERE organization_id = $1`, [orgId]),

      // Alert statistics
      query(`
        SELECT
          COUNT(*) FILTER (WHERE status = 'new') as new_alerts,
          COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '1 hour') as alerts_1h,
          COUNT(*) FILTER (WHERE severity = 'critical' AND status = 'new') as critical_alerts,
          COUNT(*) FILTER (WHERE false_positive = TRUE AND created_at > NOW() - INTERVAL '7 days') as fp_7d,
          COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours') as alerts_24h
        FROM alerts WHERE organization_id = $1`, [orgId]),

      // Agent health
      query(`
        SELECT
          COUNT(*) as total_agents,
          COUNT(*) FILTER (WHERE status = 'running') as running_agents,
          COUNT(*) FILTER (WHERE status = 'error') as error_agents,
          ROUND(AVG((performance->>'accuracy')::numeric), 1) as avg_accuracy
        FROM ai_agents WHERE organization_id = $1 AND enabled = TRUE`, [orgId]),

      // 7-day incident trend
      query(`
        SELECT DATE(created_at) as date,
               COUNT(*) as total,
               COUNT(*) FILTER (WHERE severity = 'critical') as critical,
               COUNT(*) FILTER (WHERE severity = 'high') as high
        FROM incidents
        WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '7 days'
        GROUP BY DATE(created_at)
        ORDER BY date`, [orgId]),

      // Top threat types
      query(`
        SELECT alert_type, COUNT(*) as count,
               COUNT(*) FILTER (WHERE severity IN ('critical','high')) as high_severity
        FROM alerts
        WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '30 days'
        GROUP BY alert_type
        ORDER BY count DESC LIMIT 5`, [orgId]),

      // Recent critical incidents
      query(`
        SELECT id, title, severity, status, created_at, risk_score
        FROM incidents
        WHERE organization_id = $1
        ORDER BY created_at DESC LIMIT 10`, [orgId]),
    ]);

    res.json({
      incidents: incidentStats.rows[0],
      alerts: alertStats.rows[0],
      agents: agentStats.rows[0],
      trend: trendData.rows,
      topThreats: topThreats.rows,
      recentActivity: recentActivity.rows
    });
  } catch (err) {
    console.error('Dashboard stats error:', err);
    res.status(500).json({ error: 'Failed to fetch dashboard stats' });
  }
});

// GET /api/dashboard/threat-map
router.get('/threat-map', async (req, res) => {
  try {
    const result = await query(`
      SELECT source_ip, destination_ip, severity, COUNT(*) as count,
             MAX(created_at) as last_seen
      FROM alerts
      WHERE organization_id = $1 AND source_ip IS NOT NULL AND created_at > NOW() - INTERVAL '24 hours'
      GROUP BY source_ip, destination_ip, severity
      ORDER BY count DESC LIMIT 50`, [req.user.organization_id]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch threat map' });
  }
});

module.exports = router;
