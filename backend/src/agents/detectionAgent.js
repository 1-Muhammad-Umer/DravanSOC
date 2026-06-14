'use strict';
const { query } = require('../config/database');
const { analyzeLogEntry } = require('../services/aiAnalysisService');
const { enrichIP, checkIOCMatch, enrichAlertAsync } = require('../services/threatIntelService');
const { publishEvent } = require('../config/kafka');
const { emitToOrg } = require('../services/socketService');
const logger = require('../utils/logger');
const uebaService = require('../services/uebaService');
const { autoTrigger: playbookAutoTrigger } = require('../services/playbookEngine');
const { notifyIncident } = require('../services/notificationService');

// ─── Helpers ──────────────────────────────────────────────────────────────────

const msgIncludes = (log, ...terms) => {
  const hay = `${log.message || ''} ${log.raw || ''} ${log.url || ''}`.toLowerCase();
  return terms.some(t => hay.includes(t.toLowerCase()));
};

const urlIncludes = (log, ...terms) => {
  const hay = `${log.url || ''} ${log.request || ''}`.toLowerCase();
  return terms.some(t => hay.includes(t.toLowerCase()));
};

const agentIncludes = (log, ...terms) => {
  const hay = (log.user_agent || '').toLowerCase();
  return terms.some(t => hay.includes(t.toLowerCase()));
};

// ─── Detection Rules (50+) ────────────────────────────────────────────────────
// Evaluated in order; ALL matching rules are collected (not first-match-wins)

const DETECTION_RULES = [

  // ── Authentication Attacks ─────────────────────────────────────────────────

  {
    id: 'BRUTE_FORCE_SSH',
    name: 'SSH Brute Force Detected',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1110.001'],
    test: (log) => log.protocol === 'ssh' && log.action === 'failed_auth' && log.count > 10,
  },
  {
    id: 'BRUTE_FORCE_RDP',
    name: 'RDP Brute Force Detected',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1110.001'],
    test: (log) =>
      (log.destination_port === 3389 || log.protocol === 'rdp') &&
      (log.action === 'failed_auth' || log.result === 'failure') &&
      (log.count > 5 || msgIncludes(log, 'failed logon', 'logon failure', 'authentication failed')),
  },
  {
    id: 'BRUTE_FORCE_WEB',
    name: 'Web Login Brute Force',
    severity: 'medium',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1110.001'],
    test: (log) =>
      log.http_status === 401 && log.count > 20 &&
      (urlIncludes(log, 'login', 'signin', 'auth', 'wp-login') || log.destination_port === 443),
  },
  {
    id: 'PASSWORD_SPRAY',
    name: 'Password Spray Attack',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1110.003'],
    test: (log) =>
      log.unique_usernames > 10 && log.failed_auth_count > 10 && log.source_ip &&
      (log.unique_usernames / (log.failed_auth_count || 1)) > 0.5,
  },
  {
    id: 'CREDENTIAL_STUFFING',
    name: 'Credential Stuffing Detected',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1110.004'],
    test: (log) =>
      log.http_status === 401 && log.unique_usernames > 50 && log.duration_seconds < 300,
  },
  {
    id: 'DEFAULT_CREDENTIALS',
    name: 'Default Credential Use Detected',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1078'],
    test: (log) => {
      const defaultUsers = ['admin', 'administrator', 'root', 'guest', 'test', 'user', 'default', 'pi', 'ubnt', 'cisco'];
      const defaultPasses = ['admin', 'password', '123456', 'test', 'default', 'root', ''];
      const user = (log.username || '').toLowerCase();
      const pass = (log.password || '').toLowerCase();
      return defaultUsers.includes(user) && (defaultPasses.includes(pass) || log.result === 'success');
    },
  },
  {
    id: 'ACCOUNT_LOCKOUT_SPIKE',
    name: 'Mass Account Lockout',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1531'],
    test: (log) =>
      log.locked_accounts > 5 ||
      (log.count > 10 && msgIncludes(log, 'account locked', 'account disabled', 'too many attempts')),
  },
  {
    id: 'MFA_BYPASS_ATTEMPT',
    name: 'MFA Bypass Attempt',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1111'],
    test: (log) =>
      log.count > 5 && msgIncludes(log, 'mfa failed', 'otp invalid', 'totp failure', '2fa failed', 'authenticator failed'),
  },
  {
    id: 'IMPOSSIBLE_TRAVEL',
    name: 'Impossible Travel Detected',
    severity: 'critical',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1078'],
    test: (log) =>
      log.travel_distance_km > 500 && log.time_diff_minutes < 60 &&
      log.action === 'login' && log.result === 'success',
  },
  {
    id: 'ADMIN_LOGIN_AFTER_HOURS',
    name: 'Admin Login Outside Business Hours',
    severity: 'medium',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1078.002'],
    test: (log) => {
      const hour = new Date(log.timestamp || Date.now()).getUTCHours();
      return (log.role === 'admin' || log.username?.toLowerCase().includes('admin')) &&
        log.action === 'login' && log.result === 'success' &&
        (hour < 6 || hour > 22);
    },
  },
  {
    id: 'NEW_PRIVILEGED_ACCOUNT',
    name: 'New Privileged Account Created',
    severity: 'high',
    mitreTactics: ['TA0003'], mitreTechniques: ['T1136'],
    test: (log) =>
      log.event_type === 'account_created' && log.new_role &&
      ['admin', 'sudo', 'root', 'wheel', 'domain admin'].some(r => log.new_role.toLowerCase().includes(r)),
  },

  // ── Network Reconnaissance & Lateral Movement ──────────────────────────────

  {
    id: 'PORT_SCAN',
    name: 'Port Scan Activity',
    severity: 'medium',
    mitreTactics: ['TA0043'], mitreTechniques: ['T1046'],
    test: (log) => log.unique_ports > 20 && log.duration_seconds < 60,
  },
  {
    id: 'NETWORK_SWEEP',
    name: 'Network Host Sweep',
    severity: 'medium',
    mitreTactics: ['TA0043'], mitreTechniques: ['T1018'],
    test: (log) =>
      log.unique_hosts > 20 && log.duration_seconds < 120 &&
      (log.protocol === 'icmp' || log.unique_ports <= 3),
  },
  {
    id: 'LATERAL_MOVEMENT',
    name: 'Lateral Movement Detected',
    severity: 'high',
    mitreTactics: ['TA0008'], mitreTechniques: ['T1021'],
    test: (log) => log.internal_connections > 10 && log.unique_hosts > 5 && log.duration_seconds < 300,
  },
  {
    id: 'SMB_EXPLOITATION',
    name: 'SMB Exploitation Attempt',
    severity: 'critical',
    mitreTactics: ['TA0008'], mitreTechniques: ['T1021.002'],
    test: (log) =>
      (log.destination_port === 445 || log.destination_port === 139) &&
      (log.action === 'blocked' || msgIncludes(log, 'eternalblue', 'ms17-010', 'smb exploit', 'wannacry')),
  },
  {
    id: 'DNS_TUNNELING',
    name: 'DNS Tunneling Detected',
    severity: 'high',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1071.004'],
    test: (log) =>
      log.protocol === 'dns' &&
      ((log.dns_query_length > 50 && log.count > 30) ||
       (log.bytes_out > 50000 && log.destination_port === 53) ||
       msgIncludes(log, 'dns tunnel', 'iodine', 'dnscat')),
  },
  {
    id: 'ICMP_TUNNELING',
    name: 'ICMP Tunneling Detected',
    severity: 'high',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1095'],
    test: (log) =>
      log.protocol === 'icmp' && log.bytes_out > 10000 && log.count > 100,
  },
  {
    id: 'TOR_EXIT_NODE',
    name: 'Traffic via Tor Exit Node',
    severity: 'high',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1090.003'],
    test: (log) => log.is_tor === true || msgIncludes(log, 'tor exit', 'tor node', 'onion routing'),
  },
  {
    id: 'COVERT_CHANNEL',
    name: 'Covert Channel Detected',
    severity: 'high',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1571'],
    test: (log) => {
      const commonPorts = [80, 443, 22, 53, 25, 21, 3306, 5432, 27017];
      const suspiciousProtos = ['http', 'https', 'ssh', 'dns', 'smtp'];
      return log.destination_port &&
        !commonPorts.includes(log.destination_port) &&
        suspiciousProtos.includes(log.protocol?.toLowerCase()) &&
        log.bytes_out > 100000;
    },
  },

  // ── Data Exfiltration & C2 ─────────────────────────────────────────────────

  {
    id: 'LARGE_DATA_EXFILTRATION',
    name: 'Potential Data Exfiltration',
    severity: 'critical',
    mitreTactics: ['TA0010'], mitreTechniques: ['T1048'],
    test: (log) => log.bytes_out > 100_000_000 && log.direction === 'outbound',
  },
  {
    id: 'C2_BEACON',
    name: 'C2 Beacon Pattern Detected',
    severity: 'critical',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1071'],
    test: (log) => log.connection_interval_variance < 0.1 && log.total_connections > 20,
  },
  {
    id: 'C2_LONG_CONNECTION',
    name: 'Suspicious Long-Lived Connection',
    severity: 'high',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1571'],
    test: (log) =>
      log.duration_seconds > 3600 && log.direction === 'outbound' &&
      !['80', '443'].includes(String(log.destination_port)),
  },
  {
    id: 'EMAIL_MASS_FORWARD',
    name: 'Mass Email Forwarding to External',
    severity: 'high',
    mitreTactics: ['TA0010'], mitreTechniques: ['T1048.003'],
    test: (log) =>
      (log.emails_forwarded > 100 || log.recipients_external > 50) &&
      log.direction === 'outbound' &&
      (log.protocol === 'smtp' || log.destination_port === 25 || log.destination_port === 587),
  },

  // ── Privilege Escalation & Persistence ────────────────────────────────────

  {
    id: 'PRIVILEGE_ESCALATION',
    name: 'Privilege Escalation Attempt',
    severity: 'high',
    mitreTactics: ['TA0004'], mitreTechniques: ['T1548'],
    test: (log) => log.user_id && log.action?.includes('sudo') && log.result === 'success',
  },
  {
    id: 'REGISTRY_PERSISTENCE',
    name: 'Registry Persistence Mechanism',
    severity: 'high',
    mitreTactics: ['TA0003'], mitreTechniques: ['T1547.001'],
    test: (log) =>
      log.event_type === 'registry_write' &&
      msgIncludes(log, 'run\\', 'runonce\\', 'currentversion\\run', 'winlogon', 'userinit'),
  },
  {
    id: 'SCHEDULED_TASK_ABUSE',
    name: 'Suspicious Scheduled Task Created',
    severity: 'high',
    mitreTactics: ['TA0003'], mitreTechniques: ['T1053.005'],
    test: (log) =>
      (log.process_name === 'schtasks.exe' || log.process_name === 'at.exe' || log.process_name === 'cron') &&
      (msgIncludes(log, '/create', '-a ') || log.event_type === 'task_created') &&
      log.username !== 'SYSTEM',
  },

  // ── Ransomware & Malware ───────────────────────────────────────────────────

  {
    id: 'RANSOMWARE_INDICATOR',
    name: 'Ransomware Behavior Detected',
    severity: 'critical',
    mitreTactics: ['TA0040'], mitreTechniques: ['T1486'],
    test: (log) =>
      log.file_extensions_modified > 50 ||
      log.process_name?.match(/\.crypt|ransom|encrypt/i) ||
      msgIncludes(log, 'ransom', 'your files have been encrypted', 'bitcoin', '.locked', '.crypted'),
  },
  {
    id: 'SUSPICIOUS_POWERSHELL',
    name: 'Obfuscated PowerShell Execution',
    severity: 'high',
    mitreTactics: ['TA0002'], mitreTechniques: ['T1059.001'],
    test: (log) =>
      (log.process_name === 'powershell.exe' || log.process_name === 'pwsh.exe') &&
      msgIncludes(log, '-enc ', '-encodedcommand', 'iex(', 'invoke-expression', 'downloadstring', 'bypass', '-nop ', '-w hidden', 'frombase64string'),
  },
  {
    id: 'WMIC_ABUSE',
    name: 'WMI Abuse for Remote Execution',
    severity: 'high',
    mitreTactics: ['TA0002'], mitreTechniques: ['T1047'],
    test: (log) =>
      (log.process_name === 'wmic.exe' || log.process_name === 'wmiprvse.exe') &&
      msgIncludes(log, 'process call create', 'shadowcopy', '/node:', 'xsl:stylesheet'),
  },
  {
    id: 'LIVING_OFF_THE_LAND',
    name: 'LOLBins / Living-off-the-Land',
    severity: 'high',
    mitreTactics: ['TA0005'], mitreTechniques: ['T1218'],
    test: (log) => {
      const lolbins = ['certutil.exe', 'bitsadmin.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'msiexec.exe', 'installutil.exe', 'cmstp.exe', 'wscript.exe', 'cscript.exe'];
      return lolbins.some(b => (log.process_name || '').toLowerCase().includes(b)) &&
        (log.network_connection || log.bytes_out > 0 || msgIncludes(log, 'urlcache', 'transfer', 'download', 'http'));
    },
  },
  {
    id: 'CREDENTIAL_DUMPING',
    name: 'Credential Dumping Detected',
    severity: 'critical',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1003'],
    test: (log) =>
      msgIncludes(log, 'lsass', 'mimikatz', 'procdump', 'sekurlsa', 'wce.exe', 'pwdump', 'hashdump', 'ntds.dit', 'vssadmin') ||
      (log.process_name === 'lsass.exe' && log.event_type === 'process_access' && log.access_mask === '0x1fffff'),
  },
  {
    id: 'PROCESS_HOLLOWING',
    name: 'Process Hollowing / Injection',
    severity: 'critical',
    mitreTactics: ['TA0005'], mitreTechniques: ['T1055'],
    test: (log) =>
      log.event_type === 'process_create' &&
      msgIncludes(log, 'createremotethread', 'writeprocessmemory', 'virtualallocex', 'zwunmapsectionoffile', 'setthreadcontext'),
  },
  {
    id: 'REVERSE_SHELL',
    name: 'Reverse Shell Connection',
    severity: 'critical',
    mitreTactics: ['TA0011'], mitreTechniques: ['T1059'],
    test: (log) => {
      const shells = ['bash', 'sh', 'cmd.exe', 'powershell.exe', 'nc ', 'ncat', '/bin/bash', '/bin/sh'];
      const isShell = shells.some(s => msgIncludes(log, s));
      return isShell && log.direction === 'outbound' &&
        log.destination_ip && !log.destination_ip.startsWith('10.') &&
        !log.destination_ip.startsWith('192.168.') && !log.destination_ip.startsWith('172.');
    },
  },
  {
    id: 'WEBSHELL_UPLOAD',
    name: 'Webshell Upload / Execution',
    severity: 'critical',
    mitreTactics: ['TA0003'], mitreTechniques: ['T1505.003'],
    test: (log) =>
      (urlIncludes(log, '.php', '.asp', '.aspx', '.jsp') && log.http_method === 'POST' && log.http_status === 200 &&
       msgIncludes(log, 'cmd=', 'exec=', 'shell', 'eval(', 'system(', 'passthru(')) ||
      msgIncludes(log, 'webshell', 'c99.php', 'r57.php', 'b374k', 'wso.php'),
  },

  // ── Web Application Attacks (OWASP Top 10) ────────────────────────────────

  {
    id: 'SQL_INJECTION',
    name: 'SQL Injection Attempt',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) => {
      const sqliPatterns = ["' or '1'='1", "union select", "drop table", "insert into", "' --", "xp_cmdshell", "information_schema", "sleep(", "benchmark(", "0x41424344", "cast(0x"];
      return sqliPatterns.some(p => urlIncludes(log, p) || msgIncludes(log, p));
    },
  },
  {
    id: 'XSS_ATTEMPT',
    name: 'Cross-Site Scripting (XSS) Attempt',
    severity: 'medium',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1059.007'],
    test: (log) =>
      urlIncludes(log, '<script', 'javascript:', 'onerror=', 'onload=', 'alert(', 'document.cookie', 'eval(', 'src=data:', 'svg/onload') ||
      msgIncludes(log, '<script', 'xss', 'cross-site scripting'),
  },
  {
    id: 'PATH_TRAVERSAL',
    name: 'Directory Traversal Attack',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1083'],
    test: (log) =>
      urlIncludes(log, '../', '..\\', '%2e%2e%2f', '%2e%2e/', '..%2f', '..%5c', '/etc/passwd', '/etc/shadow', 'boot.ini', 'win.ini', '\\windows\\system32'),
  },
  {
    id: 'LFI_RFI',
    name: 'Local/Remote File Inclusion',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      urlIncludes(log, '?file=', '?page=', '?include=', '?path=', '?doc=') &&
      urlIncludes(log, '../', 'http://', 'https://', 'php://filter', 'php://input', 'data://text', 'zip://', 'expect://'),
  },
  {
    id: 'COMMAND_INJECTION',
    name: 'Command Injection Attempt',
    severity: 'critical',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1059'],
    test: (log) =>
      urlIncludes(log, ';ls', '|id', '&&cat', '`id`', '$(id)', ';cat /etc/passwd', '|whoami', '&whoami', ';whoami', '|net user', 'cmd.exe /c', '/bin/bash -c') ||
      msgIncludes(log, 'command injection', 'os.system(', 'subprocess.', 'shell=True'),
  },
  {
    id: 'SSRF_ATTEMPT',
    name: 'Server-Side Request Forgery (SSRF)',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      urlIncludes(log, '169.254.169.254', 'metadata.google.internal', 'localhost', '127.0.0.1', '0.0.0.0', '::1', 'file:///', 'gopher://') &&
      log.http_method && ['GET', 'POST'].includes(log.http_method),
  },
  {
    id: 'XXE_INJECTION',
    name: 'XML External Entity (XXE) Injection',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      msgIncludes(log, '<!entity', '<!doctype', 'system "file://', 'system "http://', 'xxe', 'xml external entity'),
  },
  {
    id: 'INSECURE_DESERIALIZATION',
    name: 'Insecure Deserialization Attempt',
    severity: 'critical',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      msgIncludes(log, 'java.lang.runtime', 'aced0005', 'rO0AB', 'objectinputstream', 'readobject', 'java.io.serializable', 'php unserialize'),
  },
  {
    id: 'SSTI_ATTEMPT',
    name: 'Server-Side Template Injection',
    severity: 'high',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      urlIncludes(log, '{{7*7}}', '${7*7}', '#{7*7}', '<%= 7*7 %>', '{{config}}', '{{request.application.__globals__}}', '*{7*7}'),
  },
  {
    id: 'HTTP_VERB_TAMPERING',
    name: 'HTTP Method Tampering',
    severity: 'medium',
    mitreTactics: ['TA0001'], mitreTechniques: ['T1190'],
    test: (log) =>
      log.http_method && ['TRACE', 'TRACK', 'DEBUG', 'CONNECT', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK'].includes(log.http_method),
  },
  {
    id: 'SECURITY_SCANNER',
    name: 'Security Scanner / Automated Attack Tool',
    severity: 'medium',
    mitreTactics: ['TA0043'], mitreTechniques: ['T1595'],
    test: (log) =>
      agentIncludes(log, 'sqlmap', 'nikto', 'nmap', 'masscan', 'metasploit', 'burpsuite', 'zap', 'openvas', 'nessus', 'acunetix', 'dirbuster', 'gobuster', 'wfuzz', 'hydra', 'medusa'),
  },
  {
    id: 'SENSITIVE_PATH_ACCESS',
    name: 'Sensitive File/Path Access Attempt',
    severity: 'high',
    mitreTactics: ['TA0007'], mitreTechniques: ['T1083'],
    test: (log) =>
      urlIncludes(log, '.env', '.git/config', 'wp-config.php', 'web.config', '.htpasswd', '.ssh/id_rsa', 'authorized_keys', '/proc/self', 'phpinfo()', 'server-status', 'elmah.axd', '.DS_Store', 'config.json', 'credentials'),
  },

  // ── Cloud & Container ──────────────────────────────────────────────────────

  {
    id: 'CLOUD_METADATA_ACCESS',
    name: 'Cloud Metadata Service Access',
    severity: 'critical',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1552.005'],
    test: (log) =>
      urlIncludes(log, '169.254.169.254', 'metadata.google.internal', 'metadata.internal', 'instance-data') ||
      msgIncludes(log, 'imds', 'instance metadata service', 'ec2 metadata'),
  },
  {
    id: 'IAM_PRIVILEGE_ESCALATION',
    name: 'IAM Privilege Escalation',
    severity: 'critical',
    mitreTactics: ['TA0004'], mitreTechniques: ['T1484'],
    test: (log) =>
      log.event_type === 'iam_change' &&
      msgIncludes(log, 'putuserpolicy', 'attachrolepolicy', 'createpolicy', 'passrole', 'assumerolewithwebidentity', 'addusertogroup'),
  },
  {
    id: 'S3_BUCKET_ENUMERATION',
    name: 'S3 Bucket Enumeration',
    severity: 'high',
    mitreTactics: ['TA0007'], mitreTechniques: ['T1530'],
    test: (log) =>
      log.count > 100 &&
      msgIncludes(log, 'listbuckets', 'listobjectsv2', 's3:list', 's3.amazonaws.com', 'nosuchbucket'),
  },
  {
    id: 'CONTAINER_ESCAPE',
    name: 'Container Escape Attempt',
    severity: 'critical',
    mitreTactics: ['TA0004'], mitreTechniques: ['T1611'],
    test: (log) =>
      msgIncludes(log, 'privileged container', '--privileged', 'hostpath', '/proc/1/root', 'nsenter', 'docker.sock', '/var/run/docker.sock', 'cgroup escape'),
  },

  // ── Insider Threat & Data Loss ─────────────────────────────────────────────

  {
    id: 'MASS_DATA_ACCESS',
    name: 'Mass Data Access (Insider Threat)',
    severity: 'high',
    mitreTactics: ['TA0009'], mitreTechniques: ['T1213'],
    test: (log) =>
      log.records_accessed > 10000 ||
      (log.db_rows_returned > 5000 && log.query_count > 50),
  },
  {
    id: 'AFTER_HOURS_BULK_ACCESS',
    name: 'Bulk Data Access After Hours',
    severity: 'high',
    mitreTactics: ['TA0009'], mitreTechniques: ['T1530'],
    test: (log) => {
      const hour = new Date(log.timestamp || Date.now()).getUTCHours();
      return (hour < 6 || hour > 21) && log.bytes_out > 50_000_000 && log.direction === 'outbound';
    },
  },
  {
    id: 'USB_DATA_EXFIL',
    name: 'USB Device Data Exfiltration',
    severity: 'high',
    mitreTactics: ['TA0010'], mitreTechniques: ['T1052.001'],
    test: (log) =>
      log.event_type === 'usb_write' && log.bytes_out > 10_000_000 ||
      msgIncludes(log, 'removable media', 'usb drive', 'external drive', 'mtp device'),
  },
  {
    id: 'LOG_TAMPERING',
    name: 'Log Tampering / Audit Trail Modification',
    severity: 'critical',
    mitreTactics: ['TA0005'], mitreTechniques: ['T1070'],
    test: (log) =>
      msgIncludes(log, 'auditd stopped', 'log cleared', 'event log cleared', 'security log cleared', 'syslog stopped', 'wevtutil cl', 'clear-eventlog', 'del /f *.log'),
  },

  // ── Network Infrastructure Attacks ────────────────────────────────────────

  {
    id: 'ARP_SPOOFING',
    name: 'ARP Spoofing / Poisoning',
    severity: 'high',
    mitreTactics: ['TA0006'], mitreTechniques: ['T1557.002'],
    test: (log) =>
      log.protocol === 'arp' &&
      (log.arp_conflicts > 5 || msgIncludes(log, 'arp conflict', 'gratuitous arp', 'arp poison', 'duplicate ip')),
  },
  {
    id: 'DDOS_INDICATOR',
    name: 'DDoS Attack Indicator',
    severity: 'critical',
    mitreTactics: ['TA0040'], mitreTechniques: ['T1498'],
    test: (log) =>
      log.packets_per_second > 100000 ||
      log.connections_per_second > 10000 ||
      (log.syn_count > 50000 && log.duration_seconds < 60),
  },
  {
    id: 'WIFI_DEAUTH',
    name: 'WiFi Deauthentication Attack',
    severity: 'high',
    mitreTactics: ['TA0040'], mitreTechniques: ['T1498.001'],
    test: (log) =>
      log.deauth_frames > 100 ||
      msgIncludes(log, 'deauthentication flood', 'disassociation flood', 'wifi jammer', 'ieee 802.11 deauth'),
  },
];

// ─── Risk Score Calculator ─────────────────────────────────────────────────────

const calculateRiskScore = ({ severity, confidence, isMaliciousIP, matchCount }) => {
  const severityScore = { critical: 40, high: 30, medium: 20, low: 10, informational: 5 }[severity] || 10;
  const confidenceBonus = (confidence / 100) * 30;
  const ipBonus     = isMaliciousIP ? 20 : 0;
  const matchBonus  = Math.min(10, matchCount * 2);
  return Math.min(100, Math.round(severityScore + confidenceBonus + ipBonus + matchBonus));
};

// ─── Core Processing ───────────────────────────────────────────────────────────

const processLogEvent = async (logEvent, organizationId, io) => {
  try {
    const username = logEvent.username || logEvent.user_id;

    // Always update UEBA baseline — even for benign events
    if (username) {
      uebaService.updateBaseline(username, organizationId, logEvent).catch(() => {});
    }

    // ── Task 5.3: IOC pre-check — fires before rule matching ──────────────────
    const indicators = [...new Set([logEvent.source_ip, logEvent.destination_ip].filter(Boolean))];
    for (const indicator of indicators) {
      const iocMatch = await checkIOCMatch(indicator, organizationId);
      if (!iocMatch) continue;

      const sev = iocMatch.severity || 'high';
      const riskScoreIOC = Math.min(100, (iocMatch.confidence || 70) + 15);
      const iocAlertResult = await query(
        `INSERT INTO alerts
           (organization_id, alert_type, title, description, severity,
            source_ip, destination_ip, source_port, destination_port, protocol,
            hostname, username, risk_score, raw_log, parsed_fields, enrichment_data,
            agent_id, rule_id, rule_name)
         VALUES ($1,'IOC_MATCH',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,
                 'detection-agent-v2','IOC_MATCH','IOC Match')
         RETURNING *`,
        [
          organizationId,
          `IOC Match: ${indicator} — ${iocMatch.threat_type || 'Known Threat'}`,
          `Known malicious ${iocMatch.ioc_type} detected: ${indicator}. Source: ${iocMatch.source}. ${iocMatch.description || ''}`,
          sev,
          logEvent.source_ip      || null,
          logEvent.destination_ip || null,
          logEvent.source_port    || null,
          logEvent.destination_port || null,
          logEvent.protocol       || null,
          logEvent.hostname       || null,
          logEvent.username || logEvent.user_id || null,
          riskScoreIOC,
          typeof logEvent.raw === 'string' ? logEvent.raw : JSON.stringify(logEvent),
          JSON.stringify(logEvent),
          JSON.stringify({ ioc_match: iocMatch, matchedIndicator: indicator }),
        ]
      );
      const iocAlert = iocAlertResult.rows[0];
      if (io) emitToOrg(io, organizationId, 'alert:new', iocAlert);
      publishEvent('soc.alerts', { alertId: iocAlert.id, organizationId, severity: sev, riskScore: riskScoreIOC }).catch(() => {});
      playbookAutoTrigger(iocAlert, organizationId, io).catch(() => {});
      if (sev === 'critical' || riskScoreIOC >= 85) {
        const iocIncident = await autoCreateIncident(iocAlert, organizationId, [], null);
        if (iocIncident) notifyIncident(iocIncident, 'created').catch(() => {});
      }
      return iocAlert; // IOC match is definitive — skip rule matching
    }
    // ── End IOC pre-check ──────────────────────────────────────────────────────

    const matchedRules = DETECTION_RULES.filter(r => {
      try { return r.test(logEvent); } catch { return false; }
    });

    // AI analysis on unmatched events — controlled by AI_ANALYZE_LOGS env flag
    let aiResult = null;
    const aiLogsEnabled = process.env.AI_ANALYZE_LOGS !== 'false';
    if (aiLogsEnabled && matchedRules.length === 0 && Math.random() < 0.1) {
      aiResult = await analyzeLogEntry(logEvent, { organizationId }).catch(() => null);
    }

    const isThreat = matchedRules.length > 0 || aiResult?.isThreat;
    if (!isThreat) {
      // Still run UEBA anomaly checks even for non-threat events (e.g. off-hours login)
      if (username) {
        uebaService.analyzeEvent(username, organizationId, logEvent, io).catch(() => {});
      }
      return null;
    }

    // Highest severity wins
    const severityOrder = ['informational', 'low', 'medium', 'high', 'critical'];
    const severity = matchedRules.length > 0
      ? matchedRules.reduce((max, r) =>
          severityOrder.indexOf(r.severity) > severityOrder.indexOf(max) ? r.severity : max, 'low')
      : aiResult?.severity || 'medium';

    const confidence = matchedRules.length > 0 ? 90 : (aiResult?.confidence || 50);
    const riskScore  = calculateRiskScore({
      severity,
      confidence,
      isMaliciousIP: false, // enrichment runs async below
      matchCount: matchedRules.length,
    });

    const primaryRule   = matchedRules[0];
    const allTactics    = [...new Set(matchedRules.flatMap(r => r.mitreTactics    || []))];
    const allTechniques = [...new Set(matchedRules.flatMap(r => r.mitreTechniques || []))];

    const alertResult = await query(
      `INSERT INTO alerts (
         organization_id, alert_type, title, description, severity, source_ip,
         destination_ip, source_port, destination_port, protocol, hostname,
         username, process_name, risk_score, raw_log, parsed_fields, enrichment_data,
         agent_id, rule_id, rule_name, mitre_tactics, mitre_techniques
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
       RETURNING *`,
      [
        organizationId,
        primaryRule?.id   || aiResult?.threatType || 'AI_DETECTED',
        primaryRule?.name || aiResult?.description || 'Suspicious Activity Detected',
        matchedRules.length > 1
          ? matchedRules.map(r => r.name).join('; ')
          : (aiResult?.description || primaryRule?.name || 'AI-detected threat'),
        severity,
        logEvent.source_ip        || null,
        logEvent.destination_ip   || null,
        logEvent.source_port      || null,
        logEvent.destination_port || null,
        logEvent.protocol         || null,
        logEvent.hostname         || null,
        logEvent.username || logEvent.user_id || null,
        logEvent.process_name     || null,
        riskScore,
        typeof logEvent.raw === 'string' ? logEvent.raw : JSON.stringify(logEvent),
        JSON.stringify(logEvent),
        JSON.stringify({ aiAnalysis: aiResult, matchedRules: matchedRules.map(r => r.id) }),
        'detection-agent-v2',
        primaryRule?.id   || 'AI',
        primaryRule?.name || 'AI Analysis',
        allTactics,
        allTechniques,
      ]
    );

    const alert = alertResult.rows[0];

    // Task 5.1: Async IP enrichment — runs after alert is created (non-blocking)
    if (logEvent.source_ip) {
      enrichAlertAsync(alert.id, logEvent.source_ip, organizationId).catch(() => {});
    }

    if ((severity === 'critical' || riskScore >= 85) && alert) {
      const incident = await autoCreateIncident(alert, organizationId, matchedRules, null);
      if (incident && (severity === 'critical' || severity === 'high')) {
        notifyIncident(incident, 'created').catch(() => {});
      }
    }

    if (io) emitToOrg(io, organizationId, 'alert:new', alert);

    publishEvent('soc.alerts', { alertId: alert.id, organizationId, severity, riskScore }).catch(() => {});

    // UEBA anomaly analysis for confirmed threat events with a username
    if (username) {
      uebaService.analyzeEvent(username, organizationId, logEvent, io).catch(() => {});
    }

    // Task 3.3: Auto-trigger matching playbooks (non-blocking)
    playbookAutoTrigger(alert, organizationId, io).catch(() => {});

    return alert;
  } catch (err) {
    logger.error('Log processing error:', err.message);
    return null;
  }
};

const autoCreateIncident = async (alert, organizationId, matchedRules, ipEnrichment) => {
  try {
    const existing = await query(
      `SELECT id FROM incidents
       WHERE organization_id = $1 AND status IN ('open','investigating')
         AND source_ip = $2 AND created_at > NOW() - INTERVAL '1 hour'
       LIMIT 1`,
      [organizationId, alert.source_ip]
    );

    if (existing.rows[0]) {
      await query('UPDATE alerts SET incident_id = $1 WHERE id = $2', [existing.rows[0].id, alert.id]);
      return existing.rows[0];
    }

    const slaHours = alert.severity === 'critical' ? 4 : 16;
    const slaDueAt = new Date(Date.now() + slaHours * 3600000).toISOString();
    const incResult = await query(
      `INSERT INTO incidents (
         organization_id, title, description, severity, source_ip, destination_ip,
         mitre_tactics, mitre_techniques, risk_score, status, confidence_score, sla_due_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'open',$10,$11)
       RETURNING *`,
      [
        organizationId,
        `AUTO: ${alert.rule_name || alert.title}`,
        `Auto-created from rule ${alert.rule_id}. Source: ${alert.source_ip}`,
        alert.severity,
        alert.source_ip,
        alert.destination_ip,
        matchedRules.flatMap(r => r.mitreTactics  || []),
        matchedRules.flatMap(r => r.mitreTechniques || []),
        alert.risk_score,
        85,
        slaDueAt,
      ]
    );

    const incidentId = incResult.rows[0]?.id;
    if (incidentId) {
      await query('UPDATE alerts SET incident_id = $1 WHERE id = $2', [incidentId, alert.id]);
    }
    return incResult.rows[0];
  } catch (err) {
    logger.error('Auto-incident creation error:', err.message);
  }
};

const processBatch = async (events, organizationId, io) => {
  const results = await Promise.allSettled(
    events.map(e => processLogEvent(e, organizationId, io))
  );
  const alerts = results.filter(r => r.status === 'fulfilled' && r.value).map(r => r.value);
  logger.debug(`Detection batch: ${events.length} events → ${alerts.length} alerts`);
  return alerts;
};

module.exports = { processLogEvent, processBatch, DETECTION_RULES };
