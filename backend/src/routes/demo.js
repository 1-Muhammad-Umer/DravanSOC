'use strict';
const express = require('express');
const router  = express.Router();
const { query } = require('../config/database');
const { seedDemo } = require('../scripts/seedDemo');
const logger = require('../utils/logger');

// Real-time attack simulation — injects events through detection pipeline
const ATTACK_SEQUENCES = {
  brute_force: [
    { type: 'auth_failure', src: '185.220.101.55', user: 'admin', msg: 'Failed SSH login attempt' },
    { type: 'auth_failure', src: '185.220.101.55', user: 'root',  msg: 'Failed SSH login attempt' },
    { type: 'auth_failure', src: '185.220.101.55', user: 'admin', msg: 'Failed SSH login attempt' },
    { type: 'auth_failure', src: '185.220.101.55', user: 'admin', msg: 'Failed SSH login attempt' },
    { type: 'auth_failure', src: '185.220.101.55', user: 'admin', msg: 'Failed SSH login attempt' },
    { type: 'auth_success', src: '185.220.101.55', user: 'admin', msg: 'Successful SSH login after multiple failures' },
  ],
  ransomware: [
    { type: 'process_create',  src: '10.0.1.45', user: 'finance_user', msg: 'powershell.exe -enc JAB... (encoded payload)' },
    { type: 'file_write',      src: '10.0.1.45', user: 'finance_user', msg: 'Mass file encryption started: *.docx *.xlsx *.pdf' },
    { type: 'network_connect', src: '10.0.1.45', user: 'finance_user', msg: 'C2 beacon to 91.108.4.33:443' },
    { type: 'file_write',      src: '10.0.1.45', user: 'finance_user', msg: 'README_DECRYPT.txt dropped in 47 directories' },
    { type: 'registry_write',  src: '10.0.1.45', user: 'finance_user', msg: 'Persistence via HKCU\\Run: C2_loader.exe' },
  ],
  lateral_movement: [
    { type: 'network_scan',   src: '10.0.2.100', user: 'svc_account', msg: 'Port scan detected: 10.0.0.0/24 ports 22,445,3389' },
    { type: 'auth_attempt',   src: '10.0.2.100', user: 'svc_account', msg: 'SMB authentication to 10.0.2.15 with NTLM' },
    { type: 'process_create', src: '10.0.2.100', user: 'svc_account', msg: 'PsExec remote execution on 10.0.2.15' },
    { type: 'privilege_esc',  src: '10.0.2.15',  user: 'svc_account', msg: 'Token impersonation detected: SeImpersonatePrivilege' },
    { type: 'data_access',    src: '10.0.2.15',  user: 'svc_account', msg: 'Unusual access to \\\\fileserver\\HR\\salaries.xlsx' },
  ],
  c2_beacon: [
    { type: 'dns_query',       src: '10.0.3.77', user: 'dev_user',   msg: 'DNS query: d4t4ex.xyz (DGA-like domain)' },
    { type: 'network_connect', src: '10.0.3.77', user: 'dev_user',   msg: 'HTTPS beacon to 45.142.212.48:443 (interval: 60s)' },
    { type: 'network_connect', src: '10.0.3.77', user: 'dev_user',   msg: 'HTTPS beacon to 45.142.212.48:443 (interval: 60s)' },
    { type: 'data_exfil',      src: '10.0.3.77', user: 'dev_user',   msg: 'Outbound transfer 47MB to 45.142.212.48 (encrypted)' },
    { type: 'network_connect', src: '10.0.3.77', user: 'dev_user',   msg: 'HTTPS beacon to 45.142.212.48:443 (interval: 60s)' },
  ],
  insider_threat: [
    { type: 'data_access',  src: '10.0.1.22', user: 'terminated_employee', msg: 'Access to customer PII database outside business hours' },
    { type: 'data_access',  src: '10.0.1.22', user: 'terminated_employee', msg: 'Bulk export: 50,000 customer records to CSV' },
    { type: 'usb_event',    src: '10.0.1.22', user: 'terminated_employee', msg: 'USB mass storage device inserted: SanDisk 128GB' },
    { type: 'file_write',   src: '10.0.1.22', user: 'terminated_employee', msg: 'File copy to USB: customers_export_2024.csv (2.1GB)' },
    { type: 'auth_success', src: '10.0.1.22', user: 'terminated_employee', msg: 'VPN login from residential IP after account termination' },
  ],
};

const ALERT_TEMPLATES = {
  brute_force: {
    title: 'SSH Brute Force Attack Detected',
    severity: 'high',
    category: 'authentication',
    mitre_tactics: ['TA0006'],
    mitre_techniques: ['T1110', 'T1110.001'],
  },
  ransomware: {
    title: 'Ransomware Activity Detected',
    severity: 'critical',
    category: 'malware',
    mitre_tactics: ['TA0040', 'TA0011'],
    mitre_techniques: ['T1486', 'T1059.001', 'T1547'],
  },
  lateral_movement: {
    title: 'Lateral Movement via SMB Detected',
    severity: 'high',
    category: 'lateral_movement',
    mitre_tactics: ['TA0008', 'TA0004'],
    mitre_techniques: ['T1021.002', 'T1078', 'T1569.002'],
  },
  c2_beacon: {
    title: 'Command & Control Beacon Detected',
    severity: 'critical',
    category: 'command_and_control',
    mitre_tactics: ['TA0011', 'TA0010'],
    mitre_techniques: ['T1071.001', 'T1048', 'T1568'],
  },
  insider_threat: {
    title: 'Insider Threat — Data Exfiltration',
    severity: 'critical',
    category: 'exfiltration',
    mitre_tactics: ['TA0009', 'TA0010'],
    mitre_techniques: ['T1005', 'T1052.001', 'T1078'],
  },
};

// ── POST /api/demo/simulate — run real-time attack sequence ─────────────────
router.post('/simulate', async (req, res) => {
  try {
    const { attack_type = 'brute_force' } = req.body;
    const orgId = req.user.organization_id;
    const io    = req.app.get('io');

    if (!ATTACK_SEQUENCES[attack_type]) {
      return res.status(400).json({ error: `Unknown attack type. Valid: ${Object.keys(ATTACK_SEQUENCES).join(', ')}` });
    }

    const sequence = ATTACK_SEQUENCES[attack_type];
    const template = ALERT_TEMPLATES[attack_type];
    const insertedAlertIds = [];

    // Insert each event with short delay to simulate real-time
    const now = Date.now();
    for (let i = 0; i < sequence.length; i++) {
      const event     = sequence[i];
      const timestamp = new Date(now - (sequence.length - i - 1) * 30000); // 30s apart

      const rawLog = JSON.stringify({
        timestamp: timestamp.toISOString(),
        event_type: event.type,
        source_ip: event.src,
        user: event.user,
        message: event.msg,
        DEMO_SIM: true,
      });

      const isFinal = i === sequence.length - 1;
      const sev = isFinal ? template.severity : (i < 2 ? 'low' : 'medium');

      const alertRes = await query(
        `INSERT INTO alerts
           (organization_id, title, severity, alert_type, source_ip, description,
            raw_log, status, mitre_tactics, mitre_techniques, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'new',$8,$9,$10)
         RETURNING id`,
        [
          orgId,
          i === sequence.length - 1 ? template.title : `[SIM] ${event.type.replace(/_/g,' ')} from ${event.src}`,
          sev,
          template.category,
          event.src,
          event.msg,
          rawLog,
          template.mitre_tactics,
          template.mitre_techniques,
          timestamp.toISOString(),
        ]
      );
      insertedAlertIds.push(alertRes.rows[0].id);
    }

    // Create a correlated incident for the final alert
    const incRes = await query(
      `INSERT INTO incidents
         (organization_id, title, severity, status, description, created_at)
       VALUES ($1,$2,$3,'open',$4,NOW())
       RETURNING id`,
      [
        orgId,
        `[SIMULATED] ${template.title}`,
        template.severity,
        `Real-time attack simulation: ${attack_type}. ${sequence.length} events detected across ${new Set(sequence.map(e => e.src)).size} source IPs.`,
      ]
    );
    const incidentId = incRes.rows[0].id;

    // Link last 3 alerts to the incident
    for (const alertId of insertedAlertIds.slice(-3)) {
      await query(
        `UPDATE alerts SET incident_id = $1 WHERE id = $2`,
        [incidentId, alertId]
      ).catch(() => {});
    }

    // Broadcast via WebSocket
    if (io) {
      io.emit('new_alert', {
        organization_id: orgId,
        alert: { title: template.title, severity: template.severity, category: template.category },
      });
      io.emit('new_incident', {
        organization_id: orgId,
        incident: { title: `[SIMULATED] ${template.title}`, severity: template.severity },
      });
    }

    logger.info(`Demo simulation: ${attack_type} — ${insertedAlertIds.length} alerts, 1 incident for org ${orgId}`);

    res.json({
      success:     true,
      attack_type,
      alerts_created:   insertedAlertIds.length,
      incidents_created: 1,
      incident_id:  incidentId,
      alert_ids:    insertedAlertIds,
      message: `Simulated ${attack_type.replace(/_/g, ' ')} attack: ${insertedAlertIds.length} events detected, 1 incident created.`,
    });
  } catch (err) {
    logger.error('Demo simulate error:', err.message);
    res.status(500).json({ error: 'Simulation failed' });
  }
});

// ── POST /api/demo/seed — populate 30-day historical demo data ──────────────
router.post('/seed', async (req, res) => {
  try {
    const orgId = req.user.organization_id;
    const result = await seedDemo(orgId);
    res.json({ success: true, ...result });
  } catch (err) {
    logger.error('Demo seed error:', err.message);
    res.status(500).json({ error: 'Seed failed: ' + err.message });
  }
});

// ── DELETE /api/demo/reset — wipe all simulated/demo data ──────────────────
router.delete('/reset', async (req, res) => {
  try {
    const orgId = req.user.organization_id;

    const alertRes = await query(
      `DELETE FROM alerts WHERE organization_id = $1 AND raw_log::text LIKE '%DEMO_%' RETURNING id`,
      [orgId]
    );
    const deletedAlertIds = alertRes.rows.map(r => r.id);

    if (deletedAlertIds.length > 0) {
      await query(
        `DELETE FROM incidents WHERE organization_id = $1 AND title LIKE '%[SIM%' OR title LIKE '%SIMULATED%'`,
        [orgId]
      ).catch(() => {});
    }

    await query(
      `DELETE FROM threat_intel_iocs WHERE organization_id = $1 AND source = 'demo'`,
      [orgId]
    ).catch(() => {});

    res.json({ success: true, alerts_deleted: deletedAlertIds.length });
  } catch (err) {
    logger.error('Demo reset error:', err.message);
    res.status(500).json({ error: 'Reset failed' });
  }
});

// ── GET /api/demo/status ────────────────────────────────────────────────────
router.get('/status', async (req, res) => {
  try {
    const orgId = req.user.organization_id;

    const [alertRes, incRes] = await Promise.all([
      query(`SELECT COUNT(*) AS cnt FROM alerts WHERE organization_id = $1 AND raw_log::text LIKE '%DEMO_%'`, [orgId]),
      query(`SELECT COUNT(*) AS cnt FROM incidents WHERE organization_id = $1 AND title LIKE '[SIM%'`, [orgId]),
    ]);

    res.json({
      demo_alerts:    parseInt(alertRes.rows[0]?.cnt) || 0,
      demo_incidents: parseInt(incRes.rows[0]?.cnt)   || 0,
      available_attacks: Object.keys(ATTACK_SEQUENCES),
    });
  } catch (err) {
    res.status(500).json({ error: 'Status check failed' });
  }
});

module.exports = router;
