'use strict';
const { query } = require('../config/database');
const logger    = require('../utils/logger');

// ── MITRE ATT&CK reference data (v14) ─────────────────────────────────────────
// 14 tactics + 100 key techniques drawn from what our detection rules actually use,
// plus common coverage. technique_id → technique_name + tactic_id(s).

const TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance',        color: '#64748b' },
  { id: 'TA0042', name: 'Resource Development',  color: '#475569' },
  { id: 'TA0001', name: 'Initial Access',         color: '#7c3aed' },
  { id: 'TA0002', name: 'Execution',              color: '#db2777' },
  { id: 'TA0003', name: 'Persistence',            color: '#d97706' },
  { id: 'TA0004', name: 'Privilege Escalation',   color: '#b45309' },
  { id: 'TA0005', name: 'Defense Evasion',        color: '#059669' },
  { id: 'TA0006', name: 'Credential Access',      color: '#dc2626' },
  { id: 'TA0007', name: 'Discovery',              color: '#2563eb' },
  { id: 'TA0008', name: 'Lateral Movement',       color: '#7c3aed' },
  { id: 'TA0009', name: 'Collection',             color: '#0891b2' },
  { id: 'TA0011', name: 'Command & Control',      color: '#16a34a' },
  { id: 'TA0010', name: 'Exfiltration',           color: '#ea580c' },
  { id: 'TA0040', name: 'Impact',                 color: '#991b1b' },
];

// Each technique belongs to 1-N tactics
const TECHNIQUES = [
  // Reconnaissance
  { id: 'T1595',     name: 'Active Scanning',                     tactics: ['TA0043'] },
  { id: 'T1595.001', name: 'Active Scanning: Port Scan',          tactics: ['TA0043'] },
  { id: 'T1592',     name: 'Gather Victim Host Info',             tactics: ['TA0043'] },
  { id: 'T1589',     name: 'Gather Victim Identity Info',         tactics: ['TA0043'] },
  { id: 'T1590',     name: 'Gather Victim Network Info',          tactics: ['TA0043'] },
  // Resource Development
  { id: 'T1588',     name: 'Obtain Capabilities',                 tactics: ['TA0042'] },
  { id: 'T1583',     name: 'Acquire Infrastructure',              tactics: ['TA0042'] },
  // Initial Access
  { id: 'T1190',     name: 'Exploit Public-Facing App',           tactics: ['TA0001'] },
  { id: 'T1133',     name: 'External Remote Services',            tactics: ['TA0001', 'TA0003'] },
  { id: 'T1566',     name: 'Phishing',                            tactics: ['TA0001'] },
  { id: 'T1566.001', name: 'Phishing: Spearphishing Attachment',  tactics: ['TA0001'] },
  { id: 'T1566.002', name: 'Phishing: Spearphishing Link',        tactics: ['TA0001'] },
  { id: 'T1078',     name: 'Valid Accounts',                      tactics: ['TA0001', 'TA0003', 'TA0004', 'TA0005'] },
  { id: 'T1078.001', name: 'Valid Accounts: Default Accounts',    tactics: ['TA0001', 'TA0003', 'TA0004', 'TA0005'] },
  { id: 'T1078.002', name: 'Valid Accounts: Domain Accounts',     tactics: ['TA0001', 'TA0003', 'TA0004', 'TA0005'] },
  { id: 'T1078.003', name: 'Valid Accounts: Local Accounts',      tactics: ['TA0001', 'TA0003', 'TA0004', 'TA0005'] },
  // Execution
  { id: 'T1059',     name: 'Command and Scripting Interpreter',   tactics: ['TA0002'] },
  { id: 'T1059.001', name: 'PowerShell',                          tactics: ['TA0002'] },
  { id: 'T1059.003', name: 'Windows Command Shell',               tactics: ['TA0002'] },
  { id: 'T1059.005', name: 'Visual Basic',                        tactics: ['TA0002'] },
  { id: 'T1059.006', name: 'Python',                              tactics: ['TA0002'] },
  { id: 'T1047',     name: 'Windows Management Instrumentation',  tactics: ['TA0002'] },
  { id: 'T1053',     name: 'Scheduled Task/Job',                  tactics: ['TA0002', 'TA0003', 'TA0004'] },
  { id: 'T1053.005', name: 'Scheduled Task',                      tactics: ['TA0002', 'TA0003', 'TA0004'] },
  { id: 'T1202',     name: 'Indirect Command Execution',          tactics: ['TA0005'] },
  // Persistence
  { id: 'T1136',     name: 'Create Account',                      tactics: ['TA0003'] },
  { id: 'T1136.001', name: 'Create Account: Local Account',       tactics: ['TA0003'] },
  { id: 'T1547',     name: 'Boot or Logon Autostart Execution',   tactics: ['TA0003', 'TA0004'] },
  { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder',  tactics: ['TA0003', 'TA0004'] },
  { id: 'T1543',     name: 'Create or Modify System Process',     tactics: ['TA0003', 'TA0004'] },
  { id: 'T1543.003', name: 'Windows Service',                     tactics: ['TA0003', 'TA0004'] },
  { id: 'T1098',     name: 'Account Manipulation',                tactics: ['TA0003', 'TA0004'] },
  // Privilege Escalation
  { id: 'T1055',     name: 'Process Injection',                   tactics: ['TA0004', 'TA0005'] },
  { id: 'T1548',     name: 'Abuse Elevation Control Mechanism',   tactics: ['TA0004', 'TA0005'] },
  // Defense Evasion
  { id: 'T1027',     name: 'Obfuscated Files or Information',     tactics: ['TA0005'] },
  { id: 'T1070',     name: 'Indicator Removal',                   tactics: ['TA0005'] },
  { id: 'T1070.001', name: 'Clear Windows Event Logs',            tactics: ['TA0005'] },
  { id: 'T1112',     name: 'Modify Registry',                     tactics: ['TA0005'] },
  { id: 'T1140',     name: 'Deobfuscate/Decode Files',            tactics: ['TA0005'] },
  { id: 'T1218',     name: 'System Binary Proxy Execution',        tactics: ['TA0005'] },
  { id: 'T1218.010', name: 'Regsvr32',                            tactics: ['TA0005'] },
  { id: 'T1562',     name: 'Impair Defenses',                     tactics: ['TA0005'] },
  { id: 'T1562.001', name: 'Disable or Modify Tools',             tactics: ['TA0005'] },
  // Credential Access
  { id: 'T1003',     name: 'OS Credential Dumping',               tactics: ['TA0006'] },
  { id: 'T1003.001', name: 'LSASS Memory',                        tactics: ['TA0006'] },
  { id: 'T1003.002', name: 'Security Account Manager',            tactics: ['TA0006'] },
  { id: 'T1110',     name: 'Brute Force',                         tactics: ['TA0006'] },
  { id: 'T1110.001', name: 'Password Guessing',                   tactics: ['TA0006'] },
  { id: 'T1110.003', name: 'Password Spraying',                   tactics: ['TA0006'] },
  { id: 'T1110.004', name: 'Credential Stuffing',                 tactics: ['TA0006'] },
  { id: 'T1111',     name: 'MFA Interception',                    tactics: ['TA0006'] },
  { id: 'T1531',     name: 'Account Access Removal',              tactics: ['TA0040'] },
  { id: 'T1539',     name: 'Steal Web Session Cookie',            tactics: ['TA0006'] },
  { id: 'T1552',     name: 'Unsecured Credentials',               tactics: ['TA0006'] },
  // Discovery
  { id: 'T1016',     name: 'System Network Config Discovery',      tactics: ['TA0007'] },
  { id: 'T1018',     name: 'Remote System Discovery',             tactics: ['TA0007'] },
  { id: 'T1046',     name: 'Network Service Discovery',           tactics: ['TA0007'] },
  { id: 'T1049',     name: 'System Network Connections',          tactics: ['TA0007'] },
  { id: 'T1057',     name: 'Process Discovery',                   tactics: ['TA0007'] },
  { id: 'T1082',     name: 'System Information Discovery',        tactics: ['TA0007'] },
  { id: 'T1083',     name: 'File and Directory Discovery',        tactics: ['TA0007'] },
  { id: 'T1087',     name: 'Account Discovery',                   tactics: ['TA0007'] },
  // Lateral Movement
  { id: 'T1021',     name: 'Remote Services',                     tactics: ['TA0008'] },
  { id: 'T1021.001', name: 'Remote Desktop Protocol',             tactics: ['TA0008'] },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares',            tactics: ['TA0008'] },
  { id: 'T1021.004', name: 'SSH',                                 tactics: ['TA0008'] },
  { id: 'T1550',     name: 'Use Alternate Auth Material',         tactics: ['TA0008'] },
  // Collection
  { id: 'T1005',     name: 'Data from Local System',              tactics: ['TA0009'] },
  { id: 'T1074',     name: 'Data Staged',                         tactics: ['TA0009'] },
  { id: 'T1114',     name: 'Email Collection',                    tactics: ['TA0009'] },
  { id: 'T1123',     name: 'Audio Capture',                       tactics: ['TA0009'] },
  { id: 'T1125',     name: 'Video Capture',                       tactics: ['TA0009'] },
  { id: 'T1560',     name: 'Archive Collected Data',              tactics: ['TA0009'] },
  // Command and Control
  { id: 'T1071',     name: 'Application Layer Protocol',          tactics: ['TA0011'] },
  { id: 'T1071.004', name: 'DNS',                                 tactics: ['TA0011'] },
  { id: 'T1090',     name: 'Proxy',                               tactics: ['TA0011'] },
  { id: 'T1090.003', name: 'Multi-hop Proxy',                     tactics: ['TA0011'] },
  { id: 'T1095',     name: 'Non-Application Layer Protocol',      tactics: ['TA0011'] },
  { id: 'T1102',     name: 'Web Service',                         tactics: ['TA0011'] },
  { id: 'T1571',     name: 'Non-Standard Port',                   tactics: ['TA0011'] },
  { id: 'T1572',     name: 'Protocol Tunneling',                  tactics: ['TA0011'] },
  // Exfiltration
  { id: 'T1020',     name: 'Automated Exfiltration',              tactics: ['TA0010'] },
  { id: 'T1041',     name: 'Exfiltration Over C2 Channel',        tactics: ['TA0010'] },
  { id: 'T1048',     name: 'Exfil Over Alternative Protocol',     tactics: ['TA0010'] },
  { id: 'T1048.001', name: 'Exfil Over Symmetric Encrypted Non-C2', tactics: ['TA0010'] },
  { id: 'T1567',     name: 'Exfil Over Web Service',              tactics: ['TA0010'] },
  // Impact
  { id: 'T1486',     name: 'Data Encrypted for Impact',           tactics: ['TA0040'] },
  { id: 'T1489',     name: 'Service Stop',                        tactics: ['TA0040'] },
  { id: 'T1490',     name: 'Inhibit System Recovery',             tactics: ['TA0040'] },
  { id: 'T1498',     name: 'Network Denial of Service',           tactics: ['TA0040'] },
  { id: 'T1499',     name: 'Endpoint Denial of Service',          tactics: ['TA0040'] },
  // Extra (ingress / cloud)
  { id: 'T1105',     name: 'Ingress Tool Transfer',               tactics: ['TA0011'] },
  { id: 'T1552.005', name: 'Cloud Instance Metadata API',         tactics: ['TA0006'] },
];

// ── DB init ───────────────────────────────────────────────────────────────────

async function initMITRE() {
  // Reference table — one row per unique technique
  await query(`
    CREATE TABLE IF NOT EXISTS mitre_attack_reference (
      technique_id   VARCHAR(20) PRIMARY KEY,
      technique_name VARCHAR(255) NOT NULL,
      tactic_ids     TEXT[] NOT NULL DEFAULT '{}',
      is_subtechnique BOOLEAN GENERATED ALWAYS AS (technique_id LIKE '%.%') STORED
    )
  `);

  // Add MITRE columns to alerts (idempotent)
  await query(`ALTER TABLE alerts ADD COLUMN IF NOT EXISTS mitre_tactics    TEXT[] DEFAULT '{}'`);
  await query(`ALTER TABLE alerts ADD COLUMN IF NOT EXISTS mitre_techniques TEXT[] DEFAULT '{}'`);
  // bytes_out: needed by threat hunting agent exfil hunt and UEBA volume checks
  await query(`ALTER TABLE alerts ADD COLUMN IF NOT EXISTS bytes_out BIGINT`);

  // Seed / upsert reference data
  for (const t of TECHNIQUES) {
    await query(
      `INSERT INTO mitre_attack_reference (technique_id, technique_name, tactic_ids)
       VALUES ($1,$2,$3)
       ON CONFLICT (technique_id) DO UPDATE
         SET technique_name=$2, tactic_ids=$3`,
      [t.id, t.name, t.tactics]
    );
  }

  await query(`CREATE INDEX IF NOT EXISTS idx_alerts_mitre_tech ON alerts USING GIN(mitre_techniques)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_alerts_mitre_tact ON alerts USING GIN(mitre_tactics)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_incidents_mitre   ON incidents USING GIN(mitre_techniques)`);

  logger.info(`MITRE ATT&CK reference seeded (${TACTICS.length} tactics, ${TECHNIQUES.length} techniques)`);
}

// ── Coverage matrix ───────────────────────────────────────────────────────────
// Returns per-technique counts from the alerts table for a given org + window.

async function getCoverageMatrix(orgId, windowDays = 30) {
  const result = await query(
    `SELECT
       unnest(mitre_techniques) AS technique_id,
       COUNT(*)::int            AS alert_count,
       COUNT(*) FILTER (WHERE severity IN ('critical','high'))::int AS high_count,
       MAX(created_at)          AS last_seen
     FROM alerts
     WHERE organization_id = $1
       AND created_at > NOW() - ($2 || ' days')::interval
       AND array_length(mitre_techniques, 1) > 0
     GROUP BY unnest(mitre_techniques)`,
    [orgId, windowDays]
  );

  // Build lookup: technique_id → stats
  const coverage = {};
  for (const row of result.rows) {
    coverage[row.technique_id] = {
      alert_count: row.alert_count,
      high_count:  row.high_count,
      last_seen:   row.last_seen,
    };
  }

  // Merge with full reference list so uncovered techniques show as zero
  const matrix = TACTICS.map(tactic => ({
    ...tactic,
    techniques: TECHNIQUES
      .filter(t => t.tactics.includes(tactic.id))
      .map(t => ({
        ...t,
        ...(coverage[t.id] || { alert_count: 0, high_count: 0, last_seen: null }),
        covered: !!coverage[t.id],
      })),
  }));

  return matrix;
}

// ── Timeline ──────────────────────────────────────────────────────────────────
// Chronological sequence of MITRE-tagged alerts for a time window / incident.

async function getTimeline(orgId, { start, end, incidentId, limit = 200 } = {}) {
  const params  = [orgId];
  const conds   = ['organization_id = $1', 'array_length(mitre_techniques, 1) > 0'];

  if (incidentId) { params.push(incidentId); conds.push(`incident_id = $${params.length}`); }
  if (start)      { params.push(start);       conds.push(`created_at >= $${params.length}`); }
  if (end)        { params.push(end);         conds.push(`created_at <= $${params.length}`); }
  params.push(limit);

  const result = await query(
    `SELECT id, title, severity, alert_type, source_ip, username, hostname,
            mitre_tactics, mitre_techniques, created_at, incident_id, risk_score
     FROM alerts
     WHERE ${conds.join(' AND ')}
     ORDER BY created_at ASC
     LIMIT $${params.length}`,
    params
  );

  return result.rows;
}

// ── Summary stats ─────────────────────────────────────────────────────────────

async function getMITREStats(orgId) {
  const [tacticHits, techHits, trend] = await Promise.all([
    query(
      `SELECT unnest(mitre_tactics) AS tactic_id, COUNT(*)::int AS alert_count
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '30 days'
       GROUP BY unnest(mitre_tactics)
       ORDER BY alert_count DESC`,
      [orgId]
    ),
    query(
      `SELECT unnest(mitre_techniques) AS technique_id, COUNT(*)::int AS alert_count,
              MAX(severity) AS worst_severity
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '30 days'
       GROUP BY unnest(mitre_techniques)
       ORDER BY alert_count DESC LIMIT 10`,
      [orgId]
    ),
    query(
      `SELECT DATE_TRUNC('day', created_at)::date::text AS day,
              COUNT(*)::int AS alert_count
       FROM alerts
       WHERE organization_id=$1 AND created_at > NOW() - INTERVAL '14 days'
         AND array_length(mitre_techniques, 1) > 0
       GROUP BY DATE_TRUNC('day', created_at)
       ORDER BY day`,
      [orgId]
    ),
  ]);

  const coveredTechniques = [...new Set(techHits.rows.map(r => r.technique_id))].length;
  const coveredTactics    = [...new Set(tacticHits.rows.map(r => r.tactic_id))].length;

  const techMap   = Object.fromEntries(TECHNIQUES.map(t => [t.id, t.name]));
  const tacticMap = Object.fromEntries(TACTICS.map(t => [t.id, t.name]));

  return {
    covered_techniques: coveredTechniques,
    covered_tactics:    coveredTactics,
    total_techniques:   TECHNIQUES.length,
    total_tactics:      TACTICS.length,
    top_techniques: techHits.rows.map(r => ({ ...r, name: techMap[r.technique_id] || r.technique_id })),
    top_tactics:    tacticHits.rows.map(r => ({ ...r, name: tacticMap[r.tactic_id] || r.tactic_id })),
    trend:          trend.rows,
  };
}

module.exports = { initMITRE, getCoverageMatrix, getTimeline, getMITREStats, TACTICS, TECHNIQUES };
