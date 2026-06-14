'use strict';
/**
 * DravonSOC Log Simulator
 * Generates realistic security events and ships them to the backend ingest API.
 * Runs continuously — simulates a live enterprise environment.
 */
const axios = require('axios');

const BACKEND = process.env.BACKEND_URL || 'http://backend:5000';
const API     = `${BACKEND}/api/ingest`;

const rand    = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;
const pick    = (arr) => arr[Math.floor(Math.random() * arr.length)];
const randIP  = () => `${rand(1,254)}.${rand(1,254)}.${rand(1,254)}.${rand(1,254)}`;
const internalIP = () => pick(['192.168.','10.0.','172.16.']) + `${rand(1,10)}.${rand(2,250)}`;
const sleep   = (ms) => new Promise(r => setTimeout(r, ms));

// ── Known threat actor IPs (will trigger IOC matches) ─────────────────────────
const THREAT_IPS = [
  '185.220.101.45', '198.51.100.7', '45.142.212.100',
  '91.108.4.190',   '203.0.113.42', '104.21.55.12',
];

// ── Internal assets ───────────────────────────────────────────────────────────
const INTERNAL_HOSTS = [
  { ip: '192.168.1.10',  hostname: 'DC01',         role: 'domain_controller' },
  { ip: '192.168.1.20',  hostname: 'FILE-SRV-01',  role: 'file_server' },
  { ip: '192.168.1.50',  hostname: 'WEB-SRV-01',   role: 'web_server' },
  { ip: '192.168.1.104', hostname: 'WORKSTATION-04',role: 'workstation' },
  { ip: '192.168.1.52',  hostname: 'WORKSTATION-52',role: 'workstation' },
  { ip: '10.0.0.44',     hostname: 'LAPTOP-044',   role: 'workstation' },
  { ip: '10.0.1.15',     hostname: 'ADMIN-WS-15',  role: 'admin_workstation' },
  { ip: '10.0.2.88',     hostname: 'DB-SERVER-02',  role: 'database' },
];

const USERS = [
  'jsmith', 'aadmin', 'mwilson', 'rliu', 'tjones',
  'dchen', 'sgarcia', 'bpatel', 'klee', 'administrator',
];

// ── Event generators ──────────────────────────────────────────────────────────

function genSSHBruteForce() {
  const srcIP = Math.random() < 0.3 ? pick(THREAT_IPS) : randIP();
  const target = pick(INTERNAL_HOSTS);
  const attempts = rand(5, 40);
  return {
    source_ip:        srcIP,
    destination_ip:   target.ip,
    destination_port: 22,
    protocol:         'ssh',
    action:           'failed_auth',
    count:            attempts,
    hostname:         target.hostname,
    message:          `Failed password for ${pick(USERS)} from ${srcIP} port ${rand(10000,65000)} ssh2`,
    event_type:       'auth_failure',
    vendor:           'linux',
  };
}

function genPortScan() {
  const srcIP = Math.random() < 0.4 ? pick(THREAT_IPS) : randIP();
  const target = pick(INTERNAL_HOSTS);
  const ports  = Array.from({length: rand(50, 500)}, () => rand(1, 65535));
  return {
    source_ip:      srcIP,
    destination_ip: target.ip,
    protocol:       'tcp',
    action:         'connect',
    ports_scanned:  ports.length,
    port_list:      ports.slice(0, 10).join(','),
    hostname:       target.hostname,
    message:        `Port scan detected: ${ports.length} ports from ${srcIP} to ${target.ip}`,
    event_type:     'network_scan',
    vendor:         'paloalto',
  };
}

function genMalwareExecution() {
  const host = pick(INTERNAL_HOSTS);
  const malwareNames = [
    'mimikatz.exe', 'meterpreter.exe', 'cobalt_strike.exe',
    'powershell.exe -enc JAB', 'wscript.exe suspicious.js',
    'regsvr32.exe scrobj.dll', 'certutil.exe -urlcache',
  ];
  return {
    source_ip:    host.ip,
    hostname:     host.hostname,
    username:     pick(USERS),
    process_name: pick(malwareNames),
    process_id:   rand(1000, 65535),
    parent_process: 'explorer.exe',
    action:       'process_create',
    protocol:     'endpoint',
    severity:     'critical',
    message:      `Suspicious process execution: ${pick(malwareNames)} on ${host.hostname}`,
    event_type:   'process_creation',
    vendor:       'crowdstrike',
    mitre_technique: pick(['T1059', 'T1086', 'T1055', 'T1003']),
  };
}

function genC2Beacon() {
  const srcHost = pick(INTERNAL_HOSTS);
  const c2IP    = pick(THREAT_IPS);
  const interval = rand(60, 300);
  return {
    source_ip:        srcHost.ip,
    destination_ip:   c2IP,
    destination_port: pick([80, 443, 8080, 4444, 1337]),
    protocol:         pick(['https', 'http', 'dns']),
    hostname:         srcHost.hostname,
    bytes_sent:       rand(100, 2000),
    bytes_received:   rand(500, 50000),
    beacon_interval:  interval,
    action:           'allow',
    message:          `Potential C2 beacon: ${srcHost.ip} → ${c2IP} every ~${interval}s`,
    event_type:       'c2_communication',
    vendor:           'paloalto',
  };
}

function genDataExfil() {
  const srcHost = pick(INTERNAL_HOSTS.filter(h => h.role === 'workstation'));
  const dstIP   = pick(THREAT_IPS);
  const bytes   = rand(50_000_000, 5_000_000_000);
  return {
    source_ip:        srcHost.ip,
    destination_ip:   dstIP,
    destination_port: pick([443, 21, 22, 25]),
    protocol:         pick(['https', 'ftp', 'smtp']),
    hostname:         srcHost.hostname,
    username:         pick(USERS),
    bytes_sent:       bytes,
    bytes_received:   rand(100, 1000),
    action:           'allow',
    message:          `Large outbound transfer: ${(bytes/1e6).toFixed(1)} MB from ${srcHost.hostname} to ${dstIP}`,
    event_type:       'data_exfiltration',
    vendor:           'paloalto',
  };
}

function genLateralMovement() {
  const src = pick(INTERNAL_HOSTS.filter(h => h.role === 'workstation'));
  const dst = pick(INTERNAL_HOSTS.filter(h => h.role !== 'workstation'));
  return {
    source_ip:        src.ip,
    destination_ip:   dst.ip,
    destination_port: pick([445, 139, 5985, 3389]),
    protocol:         pick(['smb', 'winrm', 'rdp']),
    username:         pick(USERS),
    hostname:         src.hostname,
    action:           pick(['success', 'failed']),
    message:          `Lateral movement attempt: ${src.hostname} → ${dst.hostname} via ${pick(['SMB', 'WinRM', 'RDP'])}`,
    event_type:       'lateral_movement',
    vendor:           'windows',
    mitre_technique:  pick(['T1021', 'T1076', 'T1105']),
  };
}

function genPrivEsc() {
  const host = pick(INTERNAL_HOSTS);
  const user = pick(USERS);
  return {
    source_ip:    host.ip,
    hostname:     host.hostname,
    username:     user,
    process_name: pick(['cmd.exe', 'powershell.exe', 'sudo', 'su']),
    action:       'privilege_escalation',
    protocol:     'endpoint',
    severity:     'high',
    from_privilege: 'user',
    to_privilege:   'administrator',
    message:      `Privilege escalation: ${user} on ${host.hostname} gained elevated privileges`,
    event_type:   'privilege_escalation',
    vendor:       pick(['windows', 'linux']),
    mitre_technique: pick(['T1068', 'T1078', 'T1134']),
  };
}

function genWebAttack() {
  const attackTypes = [
    { type: 'sql_injection',  payload: "' OR '1'='1", path: '/api/users?id=' },
    { type: 'xss',            payload: '<script>alert(1)</script>', path: '/search?q=' },
    { type: 'path_traversal', payload: '../../../../etc/passwd', path: '/files?name=' },
    { type: 'command_inject', payload: '; cat /etc/passwd', path: '/ping?host=' },
    { type: 'lfi',            payload: '../../../etc/shadow', path: '/include?page=' },
  ];
  const attack = pick(attackTypes);
  const srcIP  = Math.random() < 0.3 ? pick(THREAT_IPS) : randIP();
  const webSrv = INTERNAL_HOSTS.find(h => h.role === 'web_server');
  return {
    source_ip:        srcIP,
    destination_ip:   webSrv.ip,
    destination_port: pick([80, 443]),
    protocol:         'http',
    hostname:         webSrv.hostname,
    http_method:      pick(['GET', 'POST']),
    http_path:        attack.path + attack.payload,
    http_status:      pick([200, 400, 403, 500]),
    attack_type:      attack.type,
    action:           'detected',
    message:          `Web attack detected: ${attack.type} from ${srcIP}`,
    event_type:       'web_attack',
    vendor:           'nginx',
  };
}

function genInsiderThreat() {
  const host = pick(INTERNAL_HOSTS.filter(h => h.role === 'admin_workstation' || h.role === 'workstation'));
  const user = pick(USERS);
  const hour = new Date().getHours();
  const afterHours = hour < 7 || hour > 20;
  return {
    source_ip:    host.ip,
    hostname:     host.hostname,
    username:     user,
    action:       pick(['bulk_download', 'usb_copy', 'email_attachment', 'cloud_upload']),
    protocol:     'endpoint',
    severity:     afterHours ? 'high' : 'medium',
    bytes_sent:   rand(1_000_000, 500_000_000),
    after_hours:  afterHours,
    destination:  pick(['USB-Device', 'personal-email@gmail.com', 'dropbox.com', 'wetransfer.com']),
    message:      `Insider threat indicator: ${user} ${afterHours ? '(after-hours) ' : ''}bulk data access on ${host.hostname}`,
    event_type:   'insider_threat',
    vendor:       'endpoint',
  };
}

function genNormalTraffic() {
  const host = pick(INTERNAL_HOSTS);
  return {
    source_ip:        host.ip,
    destination_ip:   randIP(),
    destination_port: pick([80, 443, 53, 25, 587]),
    protocol:         pick(['http', 'https', 'dns', 'smtp']),
    hostname:         host.hostname,
    bytes_sent:       rand(100, 50000),
    bytes_received:   rand(500, 200000),
    action:           'allow',
    message:          `Normal outbound traffic from ${host.hostname}`,
    event_type:       'network_flow',
    vendor:           pick(['paloalto', 'cisco']),
  };
}

// ── Attack scenario sequences ─────────────────────────────────────────────────
async function runAttackScenario(name, events) {
  console.log(`[SCENARIO] Starting: ${name}`);
  for (const evt of events) {
    await sendEvent(evt);
    await sleep(rand(1500, 4000));
  }
  console.log(`[SCENARIO] Completed: ${name}`);
}

// ── Send event to backend ─────────────────────────────────────────────────────
async function sendEvent(event) {
  try {
    await axios.post(API, event, {
      timeout: 5000,
      headers: { 'Content-Type': 'application/json' },
    });
    const ts = new Date().toISOString().slice(11, 19);
    console.log(`[${ts}] ${event.event_type || 'event'} | ${event.source_ip || ''} → ${event.destination_ip || event.hostname || ''}`);
  } catch (err) {
    if (err.code !== 'ECONNREFUSED') {
      console.warn(`[WARN] ${err.message?.slice(0, 80)}`);
    }
  }
}

// ── Main simulation loop ──────────────────────────────────────────────────────
async function main() {
  console.log('DravonSOC Log Simulator starting...');
  console.log(`Target: ${API}`);

  // Wait for backend to be ready
  let ready = false;
  for (let i = 0; i < 30; i++) {
    try {
      await axios.get(`${BACKEND}/health`, { timeout: 3000 });
      ready = true;
      console.log('Backend is ready — starting simulation');
      break;
    } catch {
      console.log(`Waiting for backend... (${i + 1}/30)`);
      await sleep(5000);
    }
  }
  if (!ready) { console.error('Backend never became ready'); process.exit(1); }

  // Scenario scheduler — runs a realistic attack sequence every 5-15 minutes
  const scheduleScenario = async () => {
    const scenario = pick([
      {
        name: 'SSH Brute Force → Success → Lateral Movement',
        events: [
          ...Array.from({ length: rand(15, 30) }, () => genSSHBruteForce()),
          genLateralMovement(),
          genPrivEsc(),
        ],
      },
      {
        name: 'Malware Execution → C2 Beacon → Data Exfiltration',
        events: [
          genMalwareExecution(),
          genC2Beacon(),
          genC2Beacon(),
          genDataExfil(),
        ],
      },
      {
        name: 'Port Scan → Web Attack → Privilege Escalation',
        events: [
          genPortScan(),
          genWebAttack(),
          genWebAttack(),
          genPrivEsc(),
        ],
      },
      {
        name: 'Insider Threat — After-Hours Data Access',
        events: [
          genInsiderThreat(),
          genInsiderThreat(),
          genDataExfil(),
        ],
      },
    ]);

    await runAttackScenario(scenario.name, scenario.events);
    const nextMs = rand(5 * 60_000, 12 * 60_000);
    console.log(`Next scenario in ${Math.round(nextMs / 60000)} min`);
    setTimeout(scheduleScenario, nextMs);
  };

  // Start first scenario after 30 seconds
  setTimeout(scheduleScenario, 30_000);

  // Continuous background traffic — normal + low-level threat events
  while (true) {
    const r = Math.random();
    let evt;
    if      (r < 0.35) evt = genNormalTraffic();       // 35% normal
    else if (r < 0.55) evt = genSSHBruteForce();       // 20% SSH attempts
    else if (r < 0.67) evt = genWebAttack();            // 12% web attacks
    else if (r < 0.75) evt = genPortScan();             // 8%  port scans
    else if (r < 0.82) evt = genC2Beacon();             // 7%  C2
    else if (r < 0.88) evt = genLateralMovement();      // 6%  lateral move
    else if (r < 0.93) evt = genMalwareExecution();     // 5%  malware
    else if (r < 0.96) evt = genPrivEsc();              // 3%  privesc
    else               evt = genInsiderThreat();         // 4%  insider

    await sendEvent(evt);
    await sleep(rand(3000, 8000));  // 1 event every 3-8 seconds
  }
}

main().catch(err => { console.error('Fatal:', err.message); process.exit(1); });
