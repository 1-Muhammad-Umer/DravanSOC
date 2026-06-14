'use strict';
const PDFDocument = require('pdfkit');
const { getKPIs, getPostureScore, getTopRisks } = require('./executiveDashboard');
const { query } = require('../config/database');
const logger    = require('../utils/logger');

const COLORS = {
  primary:   '#0ea5e9',
  dark:      '#0f172a',
  surface:   '#1e293b',
  border:    '#334155',
  text:      '#e2e8f0',
  muted:     '#94a3b8',
  critical:  '#ef4444',
  high:      '#f97316',
  medium:    '#eab308',
  low:       '#3b82f6',
  success:   '#10b981',
  warning:   '#f59e0b',
};

function gradeColor(grade) {
  return { A: COLORS.success, B: '#22d3ee', C: COLORS.warning, D: COLORS.high, F: COLORS.critical }[grade] || COLORS.muted;
}

function sevColor(sev) {
  return COLORS[sev] || COLORS.muted;
}

function formatMinutes(mins) {
  if (mins == null) return 'N/A';
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return m > 0 ? `${h}h ${m}m` : `${h}h`;
}

// ─── Draw helpers ─────────────────────────────────────────────────────────────

function drawPageBg(doc) {
  doc.rect(0, 0, doc.page.width, doc.page.height).fill(COLORS.dark);
}

function sectionHeader(doc, title, y) {
  doc.rect(40, y, doc.page.width - 80, 24).fill(COLORS.surface);
  doc.fontSize(10).fillColor(COLORS.primary).font('Helvetica-Bold')
    .text(title.toUpperCase(), 52, y + 7, { characterSpacing: 1.5 });
  return y + 34;
}

function kpiBox(doc, label, value, sub, x, y, w = 120, color = COLORS.primary) {
  doc.rect(x, y, w, 68).fill(COLORS.surface);
  doc.rect(x, y, w, 3).fill(color);
  doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica')
    .text(label.toUpperCase(), x + 10, y + 12, { width: w - 20, characterSpacing: 0.8 });
  doc.fontSize(20).fillColor(COLORS.text).font('Helvetica-Bold')
    .text(value, x + 10, y + 24, { width: w - 20 });
  if (sub) {
    doc.fontSize(7).fillColor(COLORS.muted).font('Helvetica')
      .text(sub, x + 10, y + 50, { width: w - 20 });
  }
}

function tableRow(doc, cols, y, isHeader = false, rowColor = null) {
  if (rowColor) doc.rect(40, y, doc.page.width - 80, 18).fill(rowColor);
  const font   = isHeader ? 'Helvetica-Bold' : 'Helvetica';
  const color  = isHeader ? COLORS.muted : COLORS.text;
  const size   = isHeader ? 7 : 8;

  let x = 48;
  doc.font(font).fontSize(size).fillColor(color);
  for (const { text, width, align, color: cellColor } of cols) {
    if (cellColor) doc.fillColor(cellColor); else doc.fillColor(color);
    doc.text(String(text || '—').slice(0, 40), x, y + (isHeader ? 4 : 3), { width: width - 8, align: align || 'left', ellipsis: true });
    x += width;
  }
  return y + 18;
}

// ─── Main PDF generator ───────────────────────────────────────────────────────

async function generateWeeklyPDF(orgId, orgName, periodDays = 7) {
  const [kpis, posture, risks, orgRow] = await Promise.all([
    getKPIs(orgId, periodDays),
    getPostureScore(orgId),
    getTopRisks(orgId),
    query(`SELECT name, created_at FROM organizations WHERE id = $1`, [orgId]).then(r => r.rows[0]),
  ]);

  return new Promise((resolve, reject) => {
    const doc    = new PDFDocument({ size: 'A4', margin: 0, compress: true });
    const chunks = [];
    doc.on('data', c => chunks.push(c));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const pageW = doc.page.width;
    const now   = new Date();

    // ── Cover page ────────────────────────────────────────────────────────────
    drawPageBg(doc);

    // Header bar
    doc.rect(0, 0, pageW, 80).fill(COLORS.surface);
    doc.rect(0, 0, pageW, 4).fill(COLORS.primary);
    doc.fontSize(22).fillColor(COLORS.text).font('Helvetica-Bold')
      .text('Weekly Security Report', 40, 22);
    doc.fontSize(10).fillColor(COLORS.muted).font('Helvetica')
      .text(`${orgName}  ·  Generated ${now.toUTCString()}`, 40, 52);

    // Posture score circle (large)
    const cx = pageW - 100, cy = 160;
    const gc = gradeColor(posture.grade);
    doc.circle(cx, cy, 60).fill(COLORS.surface);
    doc.circle(cx, cy, 60).stroke(gc).lineWidth(3);
    doc.fontSize(36).fillColor(gc).font('Helvetica-Bold')
      .text(posture.grade, cx - 18, cy - 22);
    doc.fontSize(10).fillColor(COLORS.muted).font('Helvetica')
      .text(posture.label, cx - 30, cy + 22, { width: 60, align: 'center' });
    doc.fontSize(9).fillColor(COLORS.text)
      .text(`Score: ${posture.score}/100`, cx - 30, cy + 38, { width: 60, align: 'center' });

    // Period summary
    doc.fontSize(13).fillColor(COLORS.text).font('Helvetica-Bold')
      .text('Executive Summary', 40, 100);
    doc.fontSize(9).fillColor(COLORS.muted).font('Helvetica')
      .text(`Reporting period: last ${periodDays} days  ·  Report date: ${now.toISOString().slice(0, 10)}`, 40, 118);

    // KPI boxes
    let y = 200;
    const boxW = 110;
    const kpiData = [
      { label: 'MTTD',         value: formatMinutes(kpis.mttd_minutes),    sub: 'Mean Time to Detect',  color: COLORS.primary },
      { label: 'MTTR',         value: formatMinutes(kpis.mttr_minutes),    sub: 'Mean Time to Resolve', color: COLORS.success },
      { label: 'SLA Compliant',value: `${kpis.sla_compliance_pct}%`,       sub: `${kpis.sla_on_time}/${kpis.sla_total} incidents`, color: kpis.sla_compliance_pct >= 90 ? COLORS.success : kpis.sla_compliance_pct >= 70 ? COLORS.warning : COLORS.critical },
      { label: 'Total Alerts', value: String(kpis.volume.total || 0),      sub: `${kpis.volume.critical || 0} critical`,  color: COLORS.critical },
    ];
    kpiData.forEach(({ label, value, sub, color }, i) => {
      kpiBox(doc, label, value, sub, 40 + i * (boxW + 8), y, boxW, color);
    });

    // Alert severity breakdown
    y += 90;
    let sectionY = sectionHeader(doc, 'Alert Volume Breakdown', y);
    const sevItems = [
      { sev: 'Critical', count: kpis.volume.critical || 0 },
      { sev: 'High',     count: kpis.volume.high     || 0 },
      { sev: 'Medium',   count: kpis.volume.medium   || 0 },
      { sev: 'Low',      count: kpis.volume.low      || 0 },
    ];
    const total = Math.max(1, parseInt(kpis.volume.total) || 1);
    const barMaxW = pageW - 220;
    sevItems.forEach(({ sev, count }) => {
      const pct = count / total;
      doc.fontSize(8).fillColor(COLORS.text).font('Helvetica')
        .text(sev, 48, sectionY + 3, { width: 60 });
      doc.rect(120, sectionY, Math.max(2, barMaxW * pct), 12)
        .fill(sevColor(sev.toLowerCase()));
      doc.fontSize(8).fillColor(COLORS.muted)
        .text(String(count), 120 + barMaxW + 6, sectionY + 2);
      sectionY += 18;
    });
    sectionY += 6;

    // FP rate note
    doc.fontSize(8).fillColor(COLORS.muted).font('Helvetica')
      .text(`False-positive rate: ${kpis.volume.fp_rate_pct || 0}%  ·  SLA breaches: ${kpis.sla_breached}`, 40, sectionY);
    sectionY += 20;

    // ── Top open incidents ────────────────────────────────────────────────────
    sectionY = sectionHeader(doc, 'Top Open Incidents by Risk Score', sectionY);
    const iCols = [
      { text: 'Title',       width: 220 },
      { text: 'Severity',    width: 70  },
      { text: 'Risk',        width: 50  },
      { text: 'Status',      width: 80  },
      { text: 'Opened',      width: 90  },
    ];
    sectionY = tableRow(doc, iCols, sectionY, true);
    doc.rect(40, sectionY, pageW - 80, 1).fill(COLORS.border);
    sectionY += 2;

    for (const [idx, inc] of risks.incidents.slice(0, 8).entries()) {
      const bg = idx % 2 === 0 ? null : COLORS.surface;
      sectionY = tableRow(doc, [
        { text: inc.title,                                    width: 220 },
        { text: inc.severity?.toUpperCase(),                  width: 70, color: sevColor(inc.severity) },
        { text: inc.risk_score ?? '—',                        width: 50, color: COLORS.primary },
        { text: inc.status,                                    width: 80 },
        { text: inc.created_at ? new Date(inc.created_at).toISOString().slice(0, 10) : '—', width: 90 },
      ], sectionY, false, bg);

      if (sectionY > doc.page.height - 60) {
        doc.addPage();
        drawPageBg(doc);
        sectionY = 40;
      }
    }
    sectionY += 12;

    // ── Posture deductions breakdown ─────────────────────────────────────────
    if (sectionY > doc.page.height - 120) {
      doc.addPage();
      drawPageBg(doc);
      sectionY = 40;
    }
    sectionY = sectionHeader(doc, 'Security Posture Deductions', sectionY);
    const deductLabels = {
      critical_incidents: 'Critical open incidents',
      high_incidents:     'High severity open incidents',
      sla_breaches:       'SLA breached incidents',
      stale_alerts:       'Stale critical alerts (>1h)',
      agent_errors:       'AI agents in error state',
      ueba_risk:          'High-risk UEBA users',
      ioc_hits:           'IOC matches (24h)',
      high_fp_rate:       'High false-positive rate',
    };
    for (const [idx, [key, deduction]] of Object.entries(posture.deductions).entries()) {
      if (deduction === 0) continue;
      const bg = idx % 2 === 0 ? null : COLORS.surface;
      sectionY = tableRow(doc, [
        { text: deductLabels[key] || key, width: 280 },
        { text: `-${deduction} pts`,      width: 80, color: COLORS.critical },
        { text: `Factor: ${posture.factors[Object.keys(posture.factors)[idx]] ?? '—'}`, width: 160 },
      ], sectionY, false, bg);
    }
    sectionY += 8;
    doc.fontSize(9).fillColor(COLORS.text).font('Helvetica-Bold')
      .text(`Final Posture Score: ${posture.score}/100 — Grade ${posture.grade} (${posture.label})`, 48, sectionY);
    sectionY += 24;

    // ── Recommendations ───────────────────────────────────────────────────────
    if (sectionY > doc.page.height - 100) {
      doc.addPage();
      drawPageBg(doc);
      sectionY = 40;
    }
    sectionY = sectionHeader(doc, 'Recommendations', sectionY);

    const recommendations = [];
    if (posture.factors.critical_open > 0)
      recommendations.push(`Resolve ${posture.factors.critical_open} critical open incident(s) immediately.`);
    if (posture.factors.sla_breached > 0)
      recommendations.push(`${posture.factors.sla_breached} incident(s) have breached SLA — assign and escalate now.`);
    if (posture.factors.error_agents > 0)
      recommendations.push(`${posture.factors.error_agents} AI agent(s) in error state — review and restart.`);
    if (posture.factors.high_risk_users > 0)
      recommendations.push(`${posture.factors.high_risk_users} user(s) flagged as high-risk by UEBA — review activity.`);
    if (kpis.sla_compliance_pct < 80)
      recommendations.push(`SLA compliance at ${kpis.sla_compliance_pct}% — review assignment workflows and staffing.`);
    if (posture.factors.fp_rate_pct > 25)
      recommendations.push(`False-positive rate at ${posture.factors.fp_rate_pct}% — tune detection rules to reduce alert fatigue.`);
    if (recommendations.length === 0)
      recommendations.push('No critical recommendations. Maintain current security posture.');

    recommendations.forEach((rec, i) => {
      doc.fontSize(9).fillColor(COLORS.text).font('Helvetica')
        .text(`${i + 1}. ${rec}`, 48, sectionY, { width: pageW - 100 });
      sectionY += 18;
    });

    // Footer
    doc.rect(0, doc.page.height - 30, pageW, 30).fill(COLORS.surface);
    doc.fontSize(7).fillColor(COLORS.muted).font('Helvetica')
      .text(
        `Generated by DravonSOC  ·  ${now.toUTCString()}  ·  Confidential — Internal Use Only`,
        40, doc.page.height - 18, { width: pageW - 80, align: 'center' }
      );

    doc.end();
  });
}

module.exports = { generateWeeklyPDF };
