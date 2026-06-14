'use strict';
const express = require('express');
const router  = express.Router();
const { query }  = require('../config/database');
const { scoreAllUsers, scoreUser, analyzeEvent } = require('../services/uebaService');
const { requireMinRole } = require('../middleware/rbac');
const logger = require('../utils/logger');

// GET /api/ueba/stats — summary KPIs
router.get('/stats', async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const [totals, anomaliesToday, anomaliesWeek] = await Promise.all([
      query(
        `SELECT
           COUNT(*)::int                                                           AS total_users,
           COUNT(*) FILTER (WHERE risk_level = 'critical')::int                  AS critical_users,
           COUNT(*) FILTER (WHERE risk_level = 'high')::int                      AS high_users,
           COUNT(*) FILTER (WHERE risk_level IN ('critical','high'))::int         AS high_risk_users,
           ROUND(AVG(risk_score)::numeric, 1)                                     AS avg_risk_score
         FROM user_behavior_profiles WHERE organization_id = $1`,
        [orgId]
      ),
      query(
        `SELECT COUNT(*)::int AS cnt FROM ueba_anomalies
         WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '24 hours'`,
        [orgId]
      ),
      query(
        `SELECT COUNT(*)::int AS cnt FROM ueba_anomalies
         WHERE organization_id = $1 AND created_at > NOW() - INTERVAL '7 days'`,
        [orgId]
      ),
    ]);

    res.json({
      ...totals.rows[0],
      anomalies_today: anomaliesToday.rows[0].cnt,
      anomalies_week:  anomaliesWeek.rows[0].cnt,
    });
  } catch (err) {
    logger.error('UEBA stats error:', err.message);
    res.status(500).json({ error: 'Failed to fetch UEBA stats' });
  }
});

// GET /api/ueba/profiles — high-risk user list
router.get('/profiles', async (req, res) => {
  try {
    const { limit = 50, offset = 0, min_score = 0 } = req.query;
    const result = await query(
      `SELECT
         p.username, p.risk_score, p.risk_level, p.risk_factors,
         p.anomaly_count_7d, p.anomaly_count_30d, p.alert_count_30d,
         p.failed_auth_7d, p.evt_count, p.vol_max,
         p.last_event_at, p.last_scored_at, p.created_at,
         u.email, u.first_name, u.last_name, u.role
       FROM user_behavior_profiles p
       LEFT JOIN users u ON u.id = p.user_id
       WHERE p.organization_id = $1 AND p.risk_score >= $2
       ORDER BY p.risk_score DESC
       LIMIT $3 OFFSET $4`,
      [req.user.organization_id, min_score, limit, offset]
    );
    res.json({ data: result.rows, total: result.rows.length });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch profiles' });
  }
});

// GET /api/ueba/profiles/:username — single user profile with anomaly history
router.get('/profiles/:username', async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const { username } = req.params;

    const [profile, anomalies, recentAlerts] = await Promise.all([
      query(
        `SELECT p.*, u.email, u.first_name, u.last_name, u.role
         FROM user_behavior_profiles p
         LEFT JOIN users u ON u.id = p.user_id
         WHERE p.organization_id = $1 AND p.username = $2`,
        [orgId, username]
      ),
      query(
        `SELECT * FROM ueba_anomalies
         WHERE organization_id = $1 AND username = $2
         ORDER BY created_at DESC LIMIT 20`,
        [orgId, username]
      ),
      query(
        `SELECT id, title, severity, risk_score, created_at, rule_id
         FROM alerts WHERE organization_id = $1 AND username = $2
         ORDER BY created_at DESC LIMIT 10`,
        [orgId, username]
      ),
    ]);

    if (!profile.rows[0]) return res.status(404).json({ error: 'Profile not found' });

    res.json({
      profile: profile.rows[0],
      anomalies: anomalies.rows,
      recentAlerts: recentAlerts.rows,
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch user profile' });
  }
});

// GET /api/ueba/anomalies — recent anomalies feed
router.get('/anomalies', async (req, res) => {
  try {
    const { limit = 100, offset = 0, username, severity, type } = req.query;
    const conditions = ['organization_id = $1'];
    const params = [req.user.organization_id];
    let idx = 2;

    if (username) { conditions.push(`username = $${idx++}`); params.push(username); }
    if (severity)  { conditions.push(`severity = $${idx++}`); params.push(severity); }
    if (type)      { conditions.push(`anomaly_type = $${idx++}`); params.push(type); }

    const result = await query(
      `SELECT * FROM ueba_anomalies
       WHERE ${conditions.join(' AND ')}
       ORDER BY created_at DESC
       LIMIT $${idx} OFFSET $${idx + 1}`,
      [...params, limit, offset]
    );
    res.json({ data: result.rows });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch anomalies' });
  }
});

// GET /api/ueba/risk-distribution — for bar chart
router.get('/risk-distribution', async (req, res) => {
  try {
    const result = await query(
      `SELECT
         COUNT(*) FILTER (WHERE risk_score < 21)::int  AS low,
         COUNT(*) FILTER (WHERE risk_score BETWEEN 21 AND 40)::int AS medium,
         COUNT(*) FILTER (WHERE risk_score BETWEEN 41 AND 65)::int AS high,
         COUNT(*) FILTER (WHERE risk_score > 65)::int  AS critical
       FROM user_behavior_profiles WHERE organization_id = $1`,
      [req.user.organization_id]
    );
    const { low = 0, medium = 0, high = 0, critical = 0 } = result.rows[0];
    res.json([
      { label: 'Low',      count: low,      color: '#10b981' },
      { label: 'Medium',   count: medium,   color: '#f59e0b' },
      { label: 'High',     count: high,     color: '#f97316' },
      { label: 'Critical', count: critical, color: '#ef4444' },
    ]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch risk distribution' });
  }
});

// POST /api/ueba/score — trigger manual re-scoring (admin)
router.post('/score', requireMinRole('admin'), async (req, res) => {
  try {
    const { username } = req.body;
    const orgId = req.user.organization_id;

    if (username) {
      const result = await scoreUser(username, orgId);
      return res.json({ message: 'User scored', ...result });
    }

    const count = await scoreAllUsers(orgId);
    res.json({ message: `Scored ${count} users` });
  } catch (err) {
    res.status(500).json({ error: 'Scoring failed' });
  }
});

// POST /api/ueba/ingest — push a single behavior event into UEBA analysis
// Body: { username, source_ip, action, bytes_out?, records_accessed? }
router.post('/ingest', async (req, res) => {
  try {
    const { username, source_ip, action = 'login', bytes_out, records_accessed, timestamp } = req.body;
    if (!username) return res.status(400).json({ error: 'username required' });

    const event = { username, source_ip, action, bytes_out, records_accessed, timestamp: timestamp || new Date().toISOString() };
    const anomalies = await analyzeEvent(username, req.user.organization_id, event, null);
    res.json({ anomalies_detected: anomalies.length, anomalies });
  } catch (err) {
    logger.error('UEBA ingest error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// POST /api/ueba/test/impossible-travel — simulate impossible travel for a user
// Creates two login events 30 min apart from opposite sides of the globe
router.post('/test/impossible-travel', requireMinRole('admin'), async (req, res) => {
  try {
    const { username = 'test.traveler' } = req.body;
    const orgId = req.user.organization_id;

    // Simulate first login from US (New York) — use a real public IP in NYC range
    const loginUS = {
      username, source_ip: '72.229.28.185',
      action: 'login', timestamp: new Date(Date.now() - 30 * 60_000).toISOString(),
    };
    // Simulate second login from China (Shanghai) — 30 min later, 11,000+ km away
    const loginCN = {
      username, source_ip: '223.5.5.5',
      action: 'login', timestamp: new Date().toISOString(),
    };

    const a1 = await analyzeEvent(username, orgId, loginUS, null);
    const a2 = await analyzeEvent(username, orgId, loginCN, null);

    const all = [...a1, ...a2];
    const travel = all.find(a => a.type === 'IMPOSSIBLE_TRAVEL');

    res.json({
      success: true,
      impossible_travel_triggered: !!travel,
      anomalies: all,
      note: travel
        ? `Triggered: ${travel.desc}`
        : 'Not triggered — geo lookup may have failed or IPs resolved to same region',
    });
  } catch (err) {
    logger.error('Impossible travel test error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
