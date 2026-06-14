#!/usr/bin/env node
/**
 * Demo seed script — generates 30 days of realistic synthetic attack data.
 * Run: node src/scripts/seedDemo.js [orgId]
 * Or via API: POST /api/demo/seed
 */
'use strict';
require('dotenv').config();
const { connectDatabase, query } = require('../config/database');
const logger = require('../utils/logger');

const SEV  = ['critical','high','medium','low'];
const IPS  = ['203.0.113.45','198.51.100.22','185.220.101.34','192.0.2.100','198.18.0.1'];
const INTERNAL = ['10.0.0.5','10.0.0.12','172.16.0.8','192.168.1.50'];
const USERS = ['alice@corp.local','bob@corp.local','svc_account','administrator','root'];
const HOSTS = ['DC01','WEBSERVER01','DB-PROD','DEVBOX-1','FILESERVER'];

function daysAgo(n, offset = 0) {
  const d = new Date();
  d.setDate(d.getDate() - n);
  d.setHours(offset, 0, 0, 0);
  return d;
}

function randInt(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randItem(arr)     { return arr[Math.floor(Math.random() * arr.length)]; }

// ── Attack scenario definitions ────────────────────────────────────────────────

function mkBruteForce(daysBack, ip) {
  return {
    alert_type: 'BRUTE_FORCE_SSH',
    title:      `SSH Brute Force from ${ip}`,
    description:`${randInt(50,500)} failed SSH auth attempts from ${ip} over 10 minutes`,
    severity:   'high',
    source_ip:  ip,
    destination_port: 22,
    protocol:   'ssh',
    hostname:   'GATEWAY01',
    risk_score: randInt(70, 90),
    mitre_tactics:    ['TA0006'],
    mitre_techniques: ['T1110.001'],
  };
}

function mkPortScan(daysBack, ip) {
  return {
    alert_type: 'PORT_SCAN',
    title:      `Port Scan from ${ip}`,
    description:`${randInt(1000,5000)} ports scanned in under 60 seconds`,
    severity:   'medium',
    source_ip:  ip,
    hostname:   randItem(HOSTS),
    risk_score: randInt(45, 65),
    mitre_tactics:    ['TA0043'],
    mitre_techniques: ['T1046'],
  };
}

function mkRansomware() {
  return {
    alert_type: 'RANSOMWARE_INDICATOR',
    title:      'Ransomware Behavior: Mass File Encryption',
    description:'Over 5,000 files modified with .locked extension in under 2 minutes. Ransom note detected.',
    severity:   'critical',
    source_ip:  randItem(INTERNAL),
    hostname:   randItem(HOSTS),
    username:   randItem(USERS),
    risk_score: randInt(95, 100),
    mitre_tactics:    ['TA0040'],
    mitre_techniques: ['T1486'],
  };
}

function mkPowerShell(hostname, user) {
  return {
    alert_type: 'SUSPICIOUS_POWERSHELL',
    title:      `Obfuscated PowerShell on ${hostname}`,
    description:`PowerShell launched with -EncodedCommand flag and -WindowStyle Hidden. Base64 payload detected.`,
    severity:   'high',
    source_ip:  randItem(INTERNAL),
    hostname,
    username:   user,
    process_name: 'powershell.exe',
    risk_score: randInt(75, 92),
    mitre_tactics:    ['TA0002'],
    mitre_techniques: ['T1059.001'],
  };
}

function mkLateralMovement(srcIp) {
  return {
    alert_type: 'LATERAL_MOVEMENT',
    title:      'Lateral Movement via SMB',
    description:`${randInt(10,30)} internal SMB connections to ${randInt(5,12)} unique hosts over 5 minutes`,
    severity:   'high',
    source_ip:  srcIp,
    destination_port: 445,
    protocol:   'tcp',
    hostname:   randItem(HOSTS),
    risk_score: randInt(80, 95),
    mitre_tactics:    ['TA0008'],
    mitre_techniques: ['T1021.002'],
  };
}

function mkExfil(ip) {
  return {
    alert_type: 'LARGE_DATA_EXFILTRATION',
    title:      `Potential Data Exfiltration to ${ip}`,
    description:`${randInt(500,2000)} MB outbound transfer to external IP over 20 minutes`,
    severity:   'critical',
    source_ip:  randItem(INTERNAL),
    destination_ip: ip,
    direction:  'outbound',
    bytes_out:  randInt(500_000_000, 2_000_000_000),
    risk_score: randInt(90, 100),
    mitre_tactics:    ['TA0010'],
    mitre_techniques: ['T1048'],
  };
}

function mkCredDump() {
  return {
    alert_type: 'CREDENTIAL_DUMPING',
    title:      'LSASS Memory Access — Credential Dumping',
    description:'Process attempted to access LSASS memory with 0x1FFFFF access mask. Mimikatz signature detected.',
    severity:   'critical',
    source_ip:  randItem(INTERNAL),
    hostname:   'DC01',
    username:   'administrator',
    process_name: 'lsass.exe',
    risk_score: 98,
    mitre_tactics:    ['TA0006'],
    mitre_techniques: ['T1003'],
  };
}

function mkSQLi(ip) {
  return {
    alert_type: 'SQL_INJECTION',
    title:      `SQL Injection Attempt from ${ip}`,
    description:`UNION SELECT injection pattern in HTTP request to /api/users. Payload: ' UNION SELECT username,password FROM users--`,
    severity:   'high',
    source_ip:  ip,
    destination_port: 443,
    protocol:   'https',
    hostname:   'WEBSERVER01',
    risk_score: randInt(65, 85),
    mitre_tactics:    ['TA0001'],
    mitre_techniques: ['T1190'],
  };
}

function mkInsiderThreat(user) {
  return {
    alert_type: 'MASS_DATA_ACCESS',
    title:      `Suspicious Mass Data Access by ${user}`,
    description:`User accessed ${randInt(12000,50000)} records from customer database in under 30 minutes outside business hours`,
    severity:   'high',
    source_ip:  randItem(INTERNAL),
    hostname:   'DB-PROD',
    username:   user,
    risk_score: randInt(75, 88),
    mitre_tactics:    ['TA0009'],
    mitre_techniques: ['T1213'],
  };
}

function mkC2Beacon(ip) {
  return {
    alert_type: 'C2_BEACON',
    title:      `C2 Beacon Pattern to ${ip}`,
    description:`Regular HTTP connections with variance < 0.05 to external IP. Beacon interval: 30s. 847 connections in 7 hours.`,
    severity:   'critical',
    source_ip:  randItem(INTERNAL),
    destination_ip: ip,
    hostname:   randItem(HOSTS),
    risk_score: randInt(88, 99),
    mitre_tactics:    ['TA0011'],
    mitre_techniques: ['T1071'],
  };
}

// ── Build 30 days of attack scenarios ─────────────────────────────────────────

function buildAlertData() {
  const events = [];

  // Day -28 to -25: External recon + brute force campaign
  for (let d = 28; d >= 24; d--) {
    events.push({ ...mkPortScan(d, IPS[0]),  created_at: daysAgo(d, randInt(2, 10)) });
    events.push({ ...mkPortScan(d, IPS[1]),  created_at: daysAgo(d, randInt(8, 14)) });
    events.push({ ...mkBruteForce(d, IPS[0]), created_at: daysAgo(d, randInt(10, 18)) });
    if (d < 26) events.push({ ...mkBruteForce(d, IPS[2]), created_at: daysAgo(d, randInt(14, 22)) });
  }

  // Day -22 to -18: APT kill chain (recon → access → persistence → lateral)
  events.push({ ...mkBruteForce(22, IPS[0]),    created_at: daysAgo(22, 3)  });
  events.push({ ...mkBruteForce(21, IPS[0]),    created_at: daysAgo(21, 2)  });  // success implied
  events.push({ ...mkPowerShell('GATEWAY01', 'root'), created_at: daysAgo(20, 4) });
  events.push({ ...mkCredDump(), created_at: daysAgo(19, 1) });
  events.push({ ...mkLateralMovement('10.0.0.5'), created_at: daysAgo(18, 6) });
  events.push({ ...mkLateralMovement('10.0.0.5'), created_at: daysAgo(18, 7) });
  events.push({ ...mkC2Beacon(IPS[1]),           created_at: daysAgo(17, 0) });
  events.push({ ...mkExfil(IPS[1]),              created_at: daysAgo(16, 3) });

  // Day -14: Web app attacks
  for (let i = 0; i < 6; i++) {
    events.push({ ...mkSQLi(IPS[randInt(0, 4)]), created_at: daysAgo(14, randInt(0, 23)) });
  }

  // Day -10: Insider threat
  events.push({ ...mkInsiderThreat('bob@corp.local'), created_at: daysAgo(10, 22) });
  events.push({ ...mkInsiderThreat('bob@corp.local'), created_at: daysAgo(9,  1)  });

  // Day -5: Ransomware campaign
  events.push({ ...mkPowerShell('FILESERVER', 'svc_account'), created_at: daysAgo(5, 14) });
  events.push({ ...mkRansomware(), created_at: daysAgo(5, 14) });
  events.push({ ...mkRansomware(), created_at: daysAgo(5, 15) });

  // Day -2 to now: Active threats (open incidents)
  events.push({ ...mkC2Beacon(IPS[3]),    created_at: daysAgo(2, 6) });
  events.push({ ...mkBruteForce(1, IPS[4]), created_at: daysAgo(1, 8) });
  events.push({ ...mkSQLi(IPS[0]),         created_at: daysAgo(0, 3) });

  return events;
}

// ── Incident groupings ─────────────────────────────────────────────────────────

const INCIDENT_SCENARIOS = [
  {
    title:       'APT Campaign: External Brute Force → Credential Dump → Lateral Movement',
    description: 'Multi-stage attack beginning with SSH brute force, leading to credential dump on DC01 and lateral movement across internal hosts. Suspected nation-state actor.',
    severity:    'critical',
    status:      'resolved',
    risk_score:  98,
    source_ip:   IPS[0],
    daysBack:    22,
    resolvedDaysBack: 15,
    mitre_tactics:    ['TA0006','TA0002','TA0003','TA0008'],
    mitre_techniques: ['T1110.001','T1003','T1059.001','T1021.002'],
  },
  {
    title:       'C2 Infrastructure: Beacon Pattern + Data Exfiltration',
    description: 'Command-and-control beaconing detected over 7 hours with subsequent bulk data exfiltration (1.2 GB) to external IP 198.51.100.22.',
    severity:    'critical',
    status:      'resolved',
    risk_score:  96,
    source_ip:   INTERNAL[0],
    daysBack:    17,
    resolvedDaysBack: 14,
    mitre_tactics:    ['TA0011','TA0010'],
    mitre_techniques: ['T1071','T1048'],
  },
  {
    title:       'Ransomware Deployment on FILESERVER',
    description: 'Ransomware payload executed via obfuscated PowerShell dropped by compromised service account. 5,247 files encrypted before containment.',
    severity:    'critical',
    status:      'investigating',
    risk_score:  100,
    source_ip:   INTERNAL[2],
    daysBack:    5,
    resolvedDaysBack: null,
    mitre_tactics:    ['TA0002','TA0040'],
    mitre_techniques: ['T1059.001','T1486'],
  },
  {
    title:       'Insider Threat: Bulk Customer Data Exfiltration',
    description: 'Employee bob@corp.local accessed 38,400 customer records from DB-PROD at 22:00 outside business hours. Possible data sale or exfiltration.',
    severity:    'high',
    status:      'investigating',
    risk_score:  85,
    source_ip:   INTERNAL[1],
    daysBack:    10,
    resolvedDaysBack: null,
    mitre_tactics:    ['TA0009'],
    mitre_techniques: ['T1213'],
  },
  {
    title:       'Web Application Attack: SQL Injection Campaign',
    description: '6 SQL injection attempts against /api/users over 14 hours from multiple source IPs. WAF signatures bypassed in 2 requests.',
    severity:    'high',
    status:      'resolved',
    risk_score:  78,
    source_ip:   IPS[0],
    daysBack:    14,
    resolvedDaysBack: 12,
    mitre_tactics:    ['TA0001'],
    mitre_techniques: ['T1190'],
  },
  {
    title:       'Active C2 Beacon — Ongoing (Open)',
    description: 'Suspected C2 beacon detected 2 days ago. Regular outbound connections with low variance to 192.0.2.100. Containment pending.',
    severity:    'critical',
    status:      'open',
    risk_score:  93,
    source_ip:   INTERNAL[0],
    daysBack:    2,
    resolvedDaysBack: null,
    mitre_tactics:    ['TA0011'],
    mitre_techniques: ['T1071'],
  },
];

// ── Main seed function ─────────────────────────────────────────────────────────

async function seedDemo(orgId) {
  logger.info(`Seeding demo data for org: ${orgId}`);

  // Clear existing demo data
  await query(
    `DELETE FROM alerts WHERE organization_id = $1 AND raw_log LIKE '%DEMO_SEED%'`,
    [orgId]
  );
  await query(
    `DELETE FROM incidents WHERE organization_id = $1 AND description LIKE '%DEMO_SEED%'`,
    [orgId]
  );

  // Insert alerts
  const alertData  = buildAlertData();
  const alertIds   = [];

  for (const a of alertData) {
    const res = await query(
      `INSERT INTO alerts (
         organization_id, alert_type, title, description, severity,
         source_ip, destination_ip, destination_port, protocol, hostname, username, process_name,
         risk_score, mitre_tactics, mitre_techniques, raw_log, parsed_fields,
         enrichment_data, agent_id, rule_id, rule_name, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
       RETURNING id`,
      [
        orgId, a.alert_type, a.title, a.description, a.severity,
        a.source_ip || null, a.destination_ip || null,
        a.destination_port || null, a.protocol || null,
        a.hostname || null, a.username || null, a.process_name || null,
        a.risk_score || 50,
        a.mitre_tactics    || [],
        a.mitre_techniques || [],
        'DEMO_SEED',
        JSON.stringify(a),
        JSON.stringify({ demo: true }),
        'demo-seed', a.alert_type, a.title,
        a.created_at || new Date(),
      ]
    );
    alertIds.push({ id: res.rows[0].id, scenario: a.alert_type, created_at: a.created_at });
  }

  logger.info(`Inserted ${alertIds.length} demo alerts`);

  // Insert incidents
  for (const sc of INCIDENT_SCENARIOS) {
    const createdAt = daysAgo(sc.daysBack);
    const resolvedAt = sc.resolvedDaysBack != null ? daysAgo(sc.resolvedDaysBack) : null;
    const slaHours  = sc.severity === 'critical' ? 4 : 24;
    const slaAt     = new Date(createdAt.getTime() + slaHours * 3600_000);

    const iRes = await query(
      `INSERT INTO incidents (
         organization_id, title, description, severity, status, source_ip,
         risk_score, mitre_tactics, mitre_techniques,
         confidence_score, sla_due_at, resolved_at, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       RETURNING id`,
      [
        orgId,
        sc.title,
        sc.description + ' [DEMO_SEED]',
        sc.severity,
        sc.status,
        sc.source_ip,
        sc.risk_score,
        sc.mitre_tactics,
        sc.mitre_techniques,
        90,
        slaAt,
        resolvedAt,
        createdAt,
      ]
    );

    const incidentId = iRes.rows[0].id;

    // Link relevant alerts to this incident
    const matching = alertIds.filter(a =>
      Math.abs(a.created_at - createdAt) < 5 * 24 * 3600_000
    ).slice(0, 5);

    for (const { id } of matching) {
      await query(
        `UPDATE alerts SET incident_id = $1 WHERE id = $2`,
        [incidentId, id]
      );
    }
  }

  logger.info(`Inserted ${INCIDENT_SCENARIOS.length} demo incidents`);

  // Seed demo IOCs
  const iocs = [
    { type: 'ip',     value: IPS[0], threat_type: 'c2_server',    severity: 'critical', source: 'demo', confidence: 95 },
    { type: 'ip',     value: IPS[1], threat_type: 'exfil_target', severity: 'critical', source: 'demo', confidence: 90 },
    { type: 'ip',     value: IPS[2], threat_type: 'tor_exit',     severity: 'high',     source: 'demo', confidence: 80 },
    { type: 'domain', value: 'malware-c2.evil.test', threat_type: 'c2', severity: 'critical', source: 'demo', confidence: 99 },
    { type: 'hash',   value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', threat_type: 'malware', severity: 'critical', source: 'demo', confidence: 100 },
  ];
  for (const ioc of iocs) {
    await query(
      `INSERT INTO threat_intel_iocs (organization_id, ioc_type, value, threat_type, severity, source, confidence, active)
       VALUES ($1,$2,$3,$4,$5,$6,$7,TRUE)
       ON CONFLICT (value, ioc_type) DO NOTHING`,
      [orgId, ioc.type, ioc.value, ioc.threat_type, ioc.severity, ioc.source, ioc.confidence]
    );
  }

  logger.info('Demo seed complete');
  return { alerts: alertIds.length, incidents: INCIDENT_SCENARIOS.length, iocs: iocs.length };
}

if (require.main === module) {
  const orgId = process.argv[2];
  if (!orgId) { console.error('Usage: node seedDemo.js <orgId>'); process.exit(1); }
  connectDatabase()
    .then(() => seedDemo(orgId))
    .then(r => { console.log('Done:', r); process.exit(0); })
    .catch(e => { console.error(e); process.exit(1); });
}

module.exports = { seedDemo };
