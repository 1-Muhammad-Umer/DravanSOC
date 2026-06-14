'use strict';
const { query } = require('../config/database');
const logger = require('../utils/logger');

async function initXDR() {
  await query(`
    CREATE TABLE IF NOT EXISTS xdr_agents (
      id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id UUID NOT NULL,
      hostname      VARCHAR(255) NOT NULL,
      ip_address    VARCHAR(45),
      os            VARCHAR(100),
      os_version    VARCHAR(200),
      agent_version VARCHAR(20) DEFAULT '1.0.0',
      api_key       VARCHAR(64) UNIQUE NOT NULL,
      last_seen     TIMESTAMPTZ,
      status        VARCHAR(20) DEFAULT 'offline',
      created_at    TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(organization_id, hostname)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS xdr_process_events (
      id               BIGSERIAL PRIMARY KEY,
      organization_id  UUID NOT NULL,
      agent_id         UUID NOT NULL,
      hostname         VARCHAR(255),
      pid              INTEGER NOT NULL,
      ppid             INTEGER,
      name             VARCHAR(255),
      cmdline          TEXT,
      username         VARCHAR(100),
      exe_path         TEXT,
      start_time       TIMESTAMPTZ,
      network_connections JSONB DEFAULT '[]',
      suspicious       BOOLEAN DEFAULT FALSE,
      mitre_techniques TEXT[] DEFAULT '{}',
      created_at       TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await query(`CREATE INDEX IF NOT EXISTS idx_xdr_proc_agent  ON xdr_process_events(agent_id, created_at DESC)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_xdr_proc_org    ON xdr_process_events(organization_id, created_at DESC)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_xdr_proc_susp   ON xdr_process_events(organization_id, suspicious) WHERE suspicious = TRUE`);

  await query(`
    CREATE TABLE IF NOT EXISTS xdr_attack_chains (
      id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      organization_id UUID NOT NULL,
      agent_id        UUID NOT NULL,
      hostname        VARCHAR(255),
      root_pid        INTEGER,
      root_name       VARCHAR(255),
      chain           JSONB DEFAULT '[]',
      techniques      TEXT[] DEFAULT '{}',
      severity        VARCHAR(20) DEFAULT 'medium',
      alert_id        UUID,
      detected_at     TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await query(`CREATE INDEX IF NOT EXISTS idx_xdr_chains_org ON xdr_attack_chains(organization_id, detected_at DESC)`);
  logger.info('XDR tables initialized');
}

// Suspicious process patterns mapped to MITRE ATT&CK techniques
const SUSPICIOUS_PATTERNS = [
  { re: /powershell.*(-enc|-encoded|-w\s+hidden|-windowstyle\s+hidden|-nop\b|-noprofile)/i, technique: 'T1059.001', severity: 'high' },
  { re: /cmd\.exe.*\/c.*(wget|curl|certutil|bitsadmin|mshta)/i,                            technique: 'T1105',      severity: 'high' },
  { re: /certutil.*(urlcache|decode|-f\s)/i,                                               technique: 'T1105',      severity: 'high' },
  { re: /(wscript|cscript).*\.(js|vbs|wsf)/i,                                             technique: 'T1059.005',  severity: 'medium' },
  { re: /regsvr32.*(\/(s|u|i:http))/i,                                                    technique: 'T1218.010',  severity: 'high' },
  { re: /(mimikatz|meterpreter|cobalt.?strike|empire|metasploit)/i,                       technique: 'T1003',      severity: 'critical' },
  { re: /net\s+(user|localgroup|group).*(\/add|\/domain)/i,                               technique: 'T1136',      severity: 'high' },
  { re: /schtasks.*(\/create|\/run)/i,                                                    technique: 'T1053.005',  severity: 'medium' },
  { re: /reg\s+(add|export|save).*(sam|security|system)/i,                               technique: 'T1003.002',  severity: 'critical' },
  { re: /(procdump|lsass)/i,                                                              technique: 'T1003.001',  severity: 'critical' },
  { re: /vssadmin\s+delete/i,                                                             technique: 'T1490',      severity: 'critical' },
  { re: /wmic\s+(process|shadowcopy|os)/i,                                                technique: 'T1047',      severity: 'medium' },
  { re: /python[23]?\s.*(-c\s|exec\(|eval\(|import\s+os)/i,                              technique: 'T1059.006',  severity: 'medium' },
  { re: /nc\.exe|ncat|netcat/i,                                                           technique: 'T1049',      severity: 'medium' },
  { re: /whoami\s*\/all|systeminfo|ipconfig\s*\/all/i,                                    technique: 'T1082',      severity: 'low' },
];

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

// Office/browser apps that should never spawn command shells
const SPAWNER_PARENTS = ['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe', 'chrome.exe', 'firefox.exe', 'iexplore.exe'];
const SHELL_PROCS     = ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'bash', 'sh'];
// System processes that shouldn't make outbound connections on arbitrary ports
const SYSTEM_PROCS    = ['lsass.exe', 'csrss.exe', 'winlogon.exe', 'smss.exe'];
const TRUSTED_PORTS   = new Set([80, 443, 53, 135, 445, 389, 636, 88, 3389, 5985]);

function analyzeProcess(proc, parentName) {
  const techniques = new Set();
  let worst = 'low';

  const haystack = `${proc.name || ''} ${proc.cmdline || ''}`;

  for (const { re, technique, severity } of SUSPICIOUS_PATTERNS) {
    if (re.test(haystack)) {
      techniques.add(technique);
      if (SEV_RANK[severity] < SEV_RANK[worst]) worst = severity;
    }
  }

  // Office-spawns-shell (T1566.001 Phishing: Spearphishing Attachment)
  if (parentName && SPAWNER_PARENTS.includes(parentName.toLowerCase()) &&
      SHELL_PROCS.includes((proc.name || '').toLowerCase())) {
    techniques.add('T1566.001');
    if (SEV_RANK.critical < SEV_RANK[worst]) worst = 'critical';
  }

  // System process with unusual outbound connection
  if (SYSTEM_PROCS.includes((proc.name || '').toLowerCase())) {
    for (const conn of (proc.connections || [])) {
      const rport = conn.rport || conn.remote_port;
      if (rport && !TRUSTED_PORTS.has(rport)) {
        techniques.add('T1571');
        if (SEV_RANK.medium < SEV_RANK[worst]) worst = 'medium';
      }
    }
  }

  return { suspicious: techniques.size > 0, techniques: [...techniques], severity: worst };
}

function buildChain(proc, pidMap, depth = 0) {
  if (depth > 12) return [proc];
  const parent = pidMap[proc.ppid];
  if (!parent || parent.pid === proc.pid) return [proc];
  return [...buildChain(parent, pidMap, depth + 1), proc];
}

async function createXDRAlert(orgId, hostname, chainId, rootName, techniques, severity) {
  const sevMap = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' };
  const techStr = techniques.slice(0, 3).join(', ');
  try {
    const res = await query(
      `INSERT INTO alerts
         (organization_id, alert_type, title, description, severity, source,
          hostname, process_name, rule_name, parsed_fields)
       VALUES ($1,'xdr_attack_chain',$2,$3,$4,'xdr',$5,$6,'XDR Attack Chain Detection',$7)
       RETURNING id`,
      [
        orgId,
        `XDR: Attack chain detected on ${hostname}`,
        `Suspicious process chain rooted at "${rootName}" was detected. MITRE techniques: ${techStr}.`,
        sevMap[severity] || 'medium',
        hostname,
        rootName,
        JSON.stringify({ chain_id: chainId, techniques }),
      ]
    );
    // Link chain → alert
    await query(
      `UPDATE xdr_attack_chains SET alert_id = $1 WHERE id = $2`,
      [res.rows[0].id, chainId]
    );
    return res.rows[0].id;
  } catch (err) {
    logger.warn('XDR alert creation failed:', err.message);
    return null;
  }
}

async function processTelemetry(agentId, orgId, hostname, processes, io) {
  if (!processes || !processes.length) return { stored: 0, suspicious: 0, chains: [] };

  // Build pid → proc lookup for parent resolution
  const pidMap = {};
  for (const p of processes) pidMap[p.pid] = p;

  const toInsert   = [];
  const suspProcs  = [];

  for (const proc of processes) {
    const parent = pidMap[proc.ppid];
    const { suspicious, techniques, severity } = analyzeProcess(proc, parent?.name);
    toInsert.push({ proc, suspicious, techniques, severity });
    if (suspicious) suspProcs.push({ proc, techniques, severity });
  }

  // Bulk insert (fire and mostly forget — skip dup pid errors)
  let stored = 0;
  for (const { proc, suspicious, techniques } of toInsert) {
    try {
      await query(
        `INSERT INTO xdr_process_events
           (organization_id, agent_id, hostname, pid, ppid, name, cmdline, username,
            exe_path, start_time, network_connections, suspicious, mitre_techniques)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [
          orgId, agentId, hostname,
          proc.pid, proc.ppid || null, proc.name, proc.cmdline,
          proc.username, proc.exe,
          proc.start_time ? new Date(proc.start_time * 1000) : null,
          JSON.stringify(proc.connections || []),
          suspicious, techniques,
        ]
      );
      stored++;
    } catch (_) { /* ignore on-conflict / permission issues */ }
  }

  // Reconstruct attack chains, persist, and surface as alerts
  const chains = [];
  for (const { proc, techniques, severity } of suspProcs) {
    const chain = buildChain(proc, pidMap);
    const rootName = chain[0]?.name || proc.name;

    const res = await query(
      `INSERT INTO xdr_attack_chains
         (organization_id, agent_id, hostname, root_pid, root_name, chain, techniques, severity)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
      [
        orgId, agentId, hostname,
        chain[0]?.pid, rootName,
        JSON.stringify(chain.map(p => ({ pid: p.pid, name: p.name, cmdline: p.cmdline }))),
        techniques, severity,
      ]
    );

    const chainId = res.rows[0].id;

    // High/critical chains become proper alerts so SOAR auto-trigger can fire
    let alertId = null;
    if (severity === 'critical' || severity === 'high') {
      alertId = await createXDRAlert(orgId, hostname, chainId, rootName, techniques, severity);
    }

    const chainSummary = { id: chainId, rootName, techniques, severity, alertId };
    chains.push(chainSummary);

    // Real-time notification
    if (io) {
      io.to(`org:${orgId}`).emit('xdr:suspicious', {
        agentId, hostname, severity, rootName, techniques, chainId, alertId,
      });
    }
  }

  return { stored, suspicious: suspProcs.length, chains };
}

module.exports = { initXDR, processTelemetry, analyzeProcess };
