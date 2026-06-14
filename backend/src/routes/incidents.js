'use strict';
const express = require('express');
const router = express.Router();
const { query, transaction } = require('../config/database');
const { createAuditLog } = require('../services/auditService');
const { analyzeIncident } = require('../services/aiAnalysisService');
const { notifyIncident } = require('../services/notificationService');
const { requireMinRole } = require('../middleware/rbac');
const logger = require('../utils/logger');

// GET /api/incidents - List incidents with filtering
router.get('/', async (req, res) => {
  try {
    const {
      page = 1, limit = 20, status, severity, assignedTo,
      search, startDate, endDate, sortBy = 'created_at', sortDir = 'DESC'
    } = req.query;

    const offset = (page - 1) * limit;
    const conditions = ['i.organization_id = $1'];
    const params = [req.user.organization_id];
    let paramIdx = 2;

    if (status) { conditions.push(`i.status = $${paramIdx++}`); params.push(status); }
    if (severity) { conditions.push(`i.severity = $${paramIdx++}`); params.push(severity); }
    if (assignedTo) { conditions.push(`i.assigned_to = $${paramIdx++}`); params.push(assignedTo); }
    if (startDate) { conditions.push(`i.created_at >= $${paramIdx++}`); params.push(startDate); }
    if (endDate) { conditions.push(`i.created_at <= $${paramIdx++}`); params.push(endDate); }
    if (search) {
      conditions.push(`(i.title ILIKE $${paramIdx} OR i.description ILIKE $${paramIdx})`);
      params.push(`%${search}%`); paramIdx++;
    }

    const allowedSorts = ['created_at', 'updated_at', 'severity', 'risk_score', 'status'];
    const safeSort = allowedSorts.includes(sortBy) ? sortBy : 'created_at';
    const safeSortDir = sortDir.toUpperCase() === 'ASC' ? 'ASC' : 'DESC';

    const whereClause = conditions.join(' AND ');

    const [incidentsResult, countResult] = await Promise.all([
      query(
        `SELECT i.*, 
                u.first_name || ' ' || u.last_name as assigned_name,
                creator.first_name || ' ' || creator.last_name as created_by_name,
                COUNT(a.id)::int as alert_count
         FROM incidents i
         LEFT JOIN users u ON u.id = i.assigned_to
         LEFT JOIN users creator ON creator.id = i.created_by
         LEFT JOIN alerts a ON a.incident_id = i.id
         WHERE ${whereClause}
         GROUP BY i.id, u.first_name, u.last_name, creator.first_name, creator.last_name
         ORDER BY i.${safeSort} ${safeSortDir}
         LIMIT $${paramIdx} OFFSET $${paramIdx + 1}`,
        [...params, limit, offset]
      ),
      query(`SELECT COUNT(*)::int as total FROM incidents i WHERE ${whereClause}`, params)
    ]);

    res.json({
      data: incidentsResult.rows,
      pagination: {
        total: countResult.rows[0].total,
        page: parseInt(page),
        limit: parseInt(limit),
        pages: Math.ceil(countResult.rows[0].total / limit)
      }
    });
  } catch (err) {
    logger.error('List incidents error:', err);
    res.status(500).json({ error: 'Failed to fetch incidents' });
  }
});

// GET /api/incidents/:id
router.get('/:id', async (req, res) => {
  try {
    const result = await query(
      `SELECT i.*,
              u.first_name || ' ' || u.last_name as assigned_name,
              u.email as assigned_email,
              creator.first_name || ' ' || creator.last_name as created_by_name,
              json_agg(DISTINCT a.*) FILTER (WHERE a.id IS NOT NULL) as alerts,
              json_agg(DISTINCT ic.*) FILTER (WHERE ic.id IS NOT NULL) as comments
       FROM incidents i
       LEFT JOIN users u ON u.id = i.assigned_to
       LEFT JOIN users creator ON creator.id = i.created_by
       LEFT JOIN alerts a ON a.incident_id = i.id
       LEFT JOIN incident_comments ic ON ic.incident_id = i.id
       WHERE i.id = $1 AND i.organization_id = $2
       GROUP BY i.id, u.first_name, u.last_name, u.email, creator.first_name, creator.last_name`,
      [req.params.id, req.user.organization_id]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Incident not found' });
    }
    res.json(result.rows[0]);
  } catch (err) {
    logger.error('Get incident error:', err);
    res.status(500).json({ error: 'Failed to fetch incident' });
  }
});

// POST /api/incidents - Create incident
router.post('/', requireMinRole('analyst'), async (req, res) => {
  try {
    const {
      title, description, severity = 'medium', sourceIp, destinationIp,
      affectedHosts, attackVectors, mitreTactics, mitreTechniques, tags, assignedTo
    } = req.body;

    if (!title) return res.status(400).json({ error: 'Title is required' });

    const result = await query(
      `INSERT INTO incidents (organization_id, title, description, severity, source_ip, destination_ip,
       affected_hosts, attack_vectors, mitre_tactics, mitre_techniques, tags, assigned_to, created_by,
       sla_due_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
               NOW() + INTERVAL '4 hours' * CASE WHEN $4='critical' THEN 1 WHEN $4='high' THEN 4 WHEN $4='medium' THEN 24 ELSE 72 END)
       RETURNING *`,
      [req.user.organization_id, title, description, severity, sourceIp, destinationIp,
       affectedHosts, attackVectors, mitreTactics, mitreTechniques, tags, assignedTo, req.user.id]
    );

    const incident = result.rows[0];

    // Trigger async AI analysis
    analyzeIncident(incident.id).catch(err => logger.error('AI analysis error:', err));

    // Send notifications
    notifyIncident(incident, 'created').catch(err => logger.error('Notification error:', err));

    await createAuditLog({
      organizationId: req.user.organization_id,
      userId: req.user.id,
      action: 'create',
      resourceType: 'incident',
      resourceId: incident.id
    });

    // Emit real-time update
    const io = req.app.get('io');
    io.to(`org:${req.user.organization_id}`).emit('incident:created', incident);

    res.status(201).json(incident);
  } catch (err) {
    logger.error('Create incident error:', err);
    res.status(500).json({ error: 'Failed to create incident' });
  }
});

// PATCH /api/incidents/:id - Update incident
router.patch('/:id', requireMinRole('analyst'), async (req, res) => {
  try {
    const allowed = ['title', 'description', 'severity', 'status', 'assigned_to',
                     'resolution_notes', 'tags', 'risk_score'];
    const updates = {};
    for (const key of allowed) {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    }

    if (req.body.status === 'resolved') updates.resolved_at = new Date().toISOString();

    const setClauses = Object.keys(updates).map((k, i) => `${k} = $${i + 2}`).join(', ');
    if (!setClauses) return res.status(400).json({ error: 'No valid fields to update' });

    const result = await query(
      `UPDATE incidents SET ${setClauses} WHERE id = $1 AND organization_id = $${Object.keys(updates).length + 2} RETURNING *`,
      [req.params.id, ...Object.values(updates), req.user.organization_id]
    );

    if (!result.rows[0]) return res.status(404).json({ error: 'Incident not found' });

    const io = req.app.get('io');
    io.to(`org:${req.user.organization_id}`).emit('incident:updated', result.rows[0]);

    await createAuditLog({
      organizationId: req.user.organization_id,
      userId: req.user.id,
      action: 'update',
      resourceType: 'incident',
      resourceId: req.params.id,
      newValues: updates
    });

    res.json(result.rows[0]);
  } catch (err) {
    logger.error('Update incident error:', err);
    res.status(500).json({ error: 'Failed to update incident' });
  }
});

// POST /api/incidents/:id/comments
router.post('/:id/comments', async (req, res) => {
  try {
    const { content } = req.body;
    if (!content?.trim()) return res.status(400).json({ error: 'Comment content required' });

    const result = await query(
      `INSERT INTO incident_comments (incident_id, user_id, content) VALUES ($1, $2, $3) RETURNING *`,
      [req.params.id, req.user.id, content]
    );

    const io = req.app.get('io');
    io.to(`incident:${req.params.id}`).emit('comment:added', result.rows[0]);
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to add comment' });
  }
});

// POST /api/incidents/:id/analyze - Trigger AI re-analysis
router.post('/:id/analyze', async (req, res) => {
  try {
    const analysis = await analyzeIncident(req.params.id);
    res.json(analysis);
  } catch (err) {
    res.status(500).json({ error: 'AI analysis failed' });
  }
});

module.exports = router;
