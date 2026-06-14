'use strict';
const express = require('express');
const router  = express.Router();
const { requireMinRole }        = require('../middleware/rbac');
const { getKPIs, getPostureScore, getSOC2Evidence, getTopRisks, getAutonomyScore } = require('../services/executiveDashboard');
const { generateWeeklyPDF }     = require('../services/reportGenerator');
const logger = require('../utils/logger');

// ── GET /api/executive/kpis?days=30 ──────────────────────────────────────────
router.get('/kpis', async (req, res) => {
  try {
    const days = Math.min(90, Math.max(1, parseInt(req.query.days) || 30));
    const kpis = await getKPIs(req.user.organization_id, days);
    res.json(kpis);
  } catch (err) {
    logger.error('Executive KPIs error:', err.message);
    res.status(500).json({ error: 'Failed to calculate KPIs' });
  }
});

// ── GET /api/executive/posture ────────────────────────────────────────────────
router.get('/posture', async (req, res) => {
  try {
    const posture = await getPostureScore(req.user.organization_id);
    res.json(posture);
  } catch (err) {
    logger.error('Posture score error:', err.message);
    res.status(500).json({ error: 'Failed to calculate posture score' });
  }
});

// ── GET /api/executive/risks ──────────────────────────────────────────────────
router.get('/risks', async (req, res) => {
  try {
    const risks = await getTopRisks(req.user.organization_id);
    res.json(risks);
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch top risks' });
  }
});

// ── GET /api/executive/soc2?days=90 — JSON evidence bundle ───────────────────
router.get('/soc2', async (req, res) => {
  try {
    const days = Math.min(365, Math.max(7, parseInt(req.query.days) || 90));
    const evidence = await getSOC2Evidence(req.user.organization_id, days);
    res.json(evidence);
  } catch (err) {
    logger.error('SOC2 evidence error:', err.message);
    res.status(500).json({ error: 'Failed to generate SOC2 evidence' });
  }
});

// ── GET /api/executive/soc2/export — download as JSON file ───────────────────
router.get('/soc2/export', async (req, res) => {
  try {
    const days     = Math.min(365, Math.max(7, parseInt(req.query.days) || 90));
    const evidence = await getSOC2Evidence(req.user.organization_id, days);
    const filename = `soc2_evidence_${new Date().toISOString().slice(0, 10)}.json`;
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Type', 'application/json');
    res.send(JSON.stringify(evidence, null, 2));
  } catch (err) {
    logger.error('SOC2 export error:', err.message);
    res.status(500).json({ error: 'Failed to export SOC2 evidence' });
  }
});

// ── GET /api/executive/report/pdf?days=7 — download PDF ──────────────────────
router.get('/report/pdf', requireMinRole('admin'), async (req, res) => {
  try {
    const days = Math.min(90, Math.max(1, parseInt(req.query.days) || 7));
    const { query } = require('../config/database');
    const orgRow = await query(
      `SELECT name FROM organizations WHERE id = $1`,
      [req.user.organization_id]
    );
    const orgName = orgRow.rows[0]?.name || 'Organization';

    const pdfBuffer = await generateWeeklyPDF(req.user.organization_id, orgName, days);
    const filename  = `security_report_${new Date().toISOString().slice(0, 10)}.pdf`;
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Length', pdfBuffer.length);
    res.send(pdfBuffer);
  } catch (err) {
    logger.error('PDF report generation error:', err.message);
    res.status(500).json({ error: 'Failed to generate PDF report' });
  }
});

// ── GET /api/executive/autonomy — AI autonomy score ──────────────────────────
router.get('/autonomy', async (req, res) => {
  try {
    const score = await getAutonomyScore(req.user.organization_id);
    res.json(score);
  } catch (err) {
    logger.error('Autonomy score error:', err.message);
    res.status(500).json({ error: 'Failed to calculate autonomy score' });
  }
});

module.exports = router;
