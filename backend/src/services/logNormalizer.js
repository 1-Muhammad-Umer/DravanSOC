'use strict';

/**
 * Universal Log Normalization Engine
 * Supports: CEF, LEEF, Fortinet, Cisco ASA, Suricata EVE, Beats/Winlogbeat,
 *           CrowdStrike, Wazuh, AWS GuardDuty, Darktrace, Zeek, generic JSON
 * All formats normalize to a single common schema before entering the detection pipeline.
 */

// ── Common output schema ──────────────────────────────────────────────────────
const EMPTY_EVENT = () => ({
  timestamp:       new Date().toISOString(),
  vendor:          'unknown',
  format:          'unknown',
  event_type:      'network',
  source_ip:       null,
  destination_ip:  null,
  source_port:     null,
  destination_port:null,
  protocol:        null,
  hostname:        null,
  username:        null,
  process_name:    null,
  action:          null,
  severity:        'low',
  message:         '',
  bytes_in:        null,
  bytes_out:       null,
  rule_name:       null,
  category:        null,
  threat_name:     null,
  url:             null,
  file_path:       null,
  cmdline:         null,
  mitre_tactic:    null,
  mitre_technique: null,
  raw:             '',
  parsed_fields:   {},
});

// ── Severity maps ─────────────────────────────────────────────────────────────
const CEF_SEVERITY = (n) => {
  const v = parseInt(n);
  if (v >= 9) return 'critical';
  if (v >= 7) return 'high';
  if (v >= 4) return 'medium';
  return 'low';
};

const SYSLOG_SEVERITY = (n) => {
  const v = parseInt(n);
  if (v <= 2) return 'critical';
  if (v === 3) return 'high';
  if (v <= 5) return 'medium';
  return 'low';
};

const WORD_SEVERITY = (s = '') => {
  switch (s.toLowerCase()) {
    case 'critical': case 'crit': case 'emergency': case 'emerg': return 'critical';
    case 'high':  case 'error': case 'err': case 'alert':  return 'high';
    case 'medium':case 'warn':  case 'warning': case 'notice': return 'medium';
    default: return 'low';
  }
};

// ── CEF Parser ────────────────────────────────────────────────────────────────
// Format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
function parseCEF(str) {
  const evt = EMPTY_EVENT();
  evt.raw = str;
  evt.format = 'cef';

  const headerMatch = str.match(/CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)/s);
  if (!headerMatch) return null;

  const [, vendor, product, , sigId, name, sev, ext] = headerMatch;
  evt.vendor     = `${vendor} ${product}`.trim().toLowerCase().replace(/\s+/g, '_');
  evt.rule_name  = sigId;
  evt.message    = name;
  evt.severity   = CEF_SEVERITY(sev);

  // Parse CEF extension key=value pairs (values can contain spaces, quoted with next key)
  const fields = {};
  const extParts = ext.match(/(\w+)=((?:[^\\=\s]+|\\.)*(?:\s(?![\w]+=)(?:[^\\=\s]+|\\.)*)*)*/g) || [];
  let kvStr = ext;
  const kvRe = /(\w+)=(.*?)(?=\s+\w+=|$)/gs;
  let m;
  while ((m = kvRe.exec(kvStr)) !== null) {
    fields[m[1]] = m[2].trim();
  }

  evt.parsed_fields = fields;

  // Standard CEF field mappings
  evt.source_ip        = fields.src       || fields.sourceAddress || null;
  evt.destination_ip   = fields.dst       || fields.destinationAddress || null;
  evt.source_port      = fields.spt       ? parseInt(fields.spt) : null;
  evt.destination_port = fields.dpt       ? parseInt(fields.dpt) : null;
  evt.protocol         = fields.proto     || fields.transportProtocol || null;
  evt.hostname         = fields.dhost     || fields.shost || null;
  evt.username         = fields.suser     || fields.duser || null;
  evt.bytes_in         = fields.in        ? parseInt(fields.in) : null;
  evt.bytes_out        = fields.out       ? parseInt(fields.out) : null;
  evt.action           = fields.act       || fields.deviceAction || null;
  evt.url              = fields.request   || fields.requestURL || null;
  evt.file_path        = fields.filePath  || null;
  evt.process_name     = fields.app       || fields.applicationProtocol || null;
  evt.category         = fields.cat       || null;

  // Vendor-specific mappings
  if (vendor.includes('Palo Alto')) {
    evt.event_type = 'firewall';
    evt.rule_name  = fields.PanOSRuleName || evt.rule_name;
    evt.action     = fields.PanOSSessionEndReason || evt.action;
  } else if (vendor.includes('Check Point')) {
    evt.event_type = 'firewall';
    evt.action     = fields.act || null;
  } else if (vendor.includes('Fortinet')) {
    evt.event_type = 'firewall';
    evt.rule_name  = fields.policyname || evt.rule_name;
  } else if (vendor.includes('CrowdStrike')) {
    evt.event_type = 'edr';
    evt.threat_name = name;
  } else if (vendor.includes('Symantec') || vendor.includes('Carbon Black')) {
    evt.event_type = 'edr';
  }

  if (!evt.event_type || evt.event_type === 'network') {
    if (sigId.startsWith('IDS') || sigId.startsWith('IPS') || name.toLowerCase().includes('intrusion')) {
      evt.event_type = 'ids';
    }
  }

  return evt;
}

// ── LEEF Parser ───────────────────────────────────────────────────────────────
// Format: LEEF:Version|Vendor|Product|Version|EventID|key\tvalue\t...
function parseLEEF(str) {
  const evt = EMPTY_EVENT();
  evt.raw = str;
  evt.format = 'leef';
  evt.vendor = 'ibm_qradar';

  const headerMatch = str.match(/LEEF:[^|]*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|\t]*)/);
  if (!headerMatch) return null;

  const [, vendor, product, , eventId] = headerMatch;
  evt.vendor    = `${vendor} ${product}`.trim().toLowerCase().replace(/\s+/g, '_');
  evt.rule_name = eventId;

  // Split at the 5th | for extension
  const extStart = str.indexOf('|', str.indexOf('|', str.indexOf('|', str.indexOf('|', str.indexOf('|') + 1) + 1) + 1) + 1);
  const ext = str.slice(extStart + 1);

  // LEEF:2.0 may specify a custom delimiter as a single char between the 5th and 6th pipes
  // Pattern: LEEF:2.0|Vendor|Prod|Ver|EventID|X|key=val where X is delimiter
  // If no explicit delimiter char pipe, default to \t
  const delimMatch = str.match(/^LEEF:2\.0\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|([\s\S])\|/);
  const delim = (delimMatch && delimMatch[1] !== ' ' && !/\w/.test(delimMatch[1]))
    ? delimMatch[1]
    : '\t';

  const fields = {};
  for (const pair of ext.split(delim)) {
    const eq = pair.indexOf('=');
    if (eq > 0) fields[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
  }
  evt.parsed_fields = fields;

  evt.source_ip        = fields.src        || fields.srcIP    || null;
  evt.destination_ip   = fields.dst        || fields.dstIP    || null;
  evt.source_port      = fields.srcPort    ? parseInt(fields.srcPort)  : null;
  evt.destination_port = fields.dstPort    ? parseInt(fields.dstPort)  : null;
  evt.username         = fields.usrName    || fields.userName || null;
  evt.hostname         = fields.devName    || null;
  evt.action           = fields.cat        || null;
  const sevRaw = fields.sev || fields.severity || '';
  evt.severity = /^\d+$/.test(sevRaw) ? CEF_SEVERITY(sevRaw) : WORD_SEVERITY(sevRaw);
  evt.message          = fields.msg        || eventId;
  evt.bytes_in         = fields.bytesIn    ? parseInt(fields.bytesIn)  : null;
  evt.bytes_out        = fields.bytesOut   ? parseInt(fields.bytesOut) : null;
  evt.event_type       = 'network';

  return evt;
}

// ── Fortinet proprietary syslog parser ───────────────────────────────────────
// Format: date=... time=... devname=... devid=... type=... subtype=... level=... srcip=... dstip=...
function parseFortinet(str) {
  const evt = EMPTY_EVENT();
  evt.raw    = str;
  evt.format = 'fortinet';
  evt.vendor = 'fortinet_fortigate';

  const fields = {};
  const re = /(\w+)="([^"]*?)"|(\w+)=(\S*)/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    if (m[1]) fields[m[1]] = m[2];
    else fields[m[3]] = m[4];
  }
  evt.parsed_fields = fields;

  evt.timestamp        = fields.date && fields.time ? new Date(`${fields.date}T${fields.time}Z`).toISOString() : evt.timestamp;
  evt.hostname         = fields.devname  || null;
  evt.source_ip        = fields.srcip    || null;
  evt.destination_ip   = fields.dstip    || null;
  evt.source_port      = fields.srcport  ? parseInt(fields.srcport) : null;
  evt.destination_port = fields.dstport  ? parseInt(fields.dstport) : null;
  evt.protocol         = fields.proto    || null;
  evt.username         = fields.user     || fields.srcuser || null;
  evt.action           = fields.action   || null;
  evt.rule_name        = fields.policyname || fields.policyid || null;
  evt.bytes_in         = fields.rcvdbyte ? parseInt(fields.rcvdbyte) : null;
  evt.bytes_out        = fields.sentbyte ? parseInt(fields.sentbyte) : null;
  evt.url              = fields.url      || null;
  evt.message          = fields.msg      || `${fields.type || ''} ${fields.subtype || ''}`.trim();
  evt.severity         = WORD_SEVERITY(fields.level || '');
  evt.category         = fields.service  || fields.appcat || null;
  evt.threat_name      = fields.attack   || fields.virus || null;
  evt.event_type       = fields.type === 'utm' ? 'ids' : 'firewall';

  return evt;
}

// ── Cisco ASA / FTD syslog parser ────────────────────────────────────────────
// Format: %ASA-severity-MSGID: message
const CISCO_RULES = [
  // Deny/permit connection — 106023
  {
    re: /%(?:ASA|FTD)-\d+-106023: (Deny|Permit) (\S+) src [^:]+:(\S+?)\/(\d+) dst [^:]+:(\S+?)\/(\d+)/,
    map: (m) => ({ action: m[0].toLowerCase(), protocol: m[1], source_ip: m[2], source_port: parseInt(m[3]), destination_ip: m[4], destination_port: parseInt(m[5]), event_type: 'firewall' }),
  },
  // Inbound/outbound deny — 106001
  {
    re: /%(?:ASA|FTD)-\d+-106001: (?:Inbound|Outbound) (\S+) connection denied from (\S+?)\/(\d+) to (\S+?)\/(\d+)/,
    map: (m) => ({ action: 'deny', protocol: m[0], source_ip: m[1], source_port: parseInt(m[2]), destination_ip: m[3], destination_port: parseInt(m[4]), event_type: 'firewall' }),
  },
  // Built connection — 302013/302015
  {
    re: /%(?:ASA|FTD)-\d+-30201[35]: Built (\S+) .*?for [^:]+:(\S+?)\/(\d+).*?to [^:]+:(\S+?)\/(\d+)/,
    map: (m) => ({ action: 'allow', protocol: m[0], source_ip: m[1], source_port: parseInt(m[2]), destination_ip: m[3], destination_port: parseInt(m[4]), event_type: 'firewall' }),
  },
  // Auth failure — 713198 / 722051
  {
    re: /%(?:ASA|FTD)-\d+-\d+: .*?Username = (\S+)/,
    map: (m) => ({ username: m[0], action: 'auth_failure', event_type: 'authentication' }),
  },
  // Generic fallback — extract msgid as rule_name
  {
    re: /%(?:ASA|FTD)-(\d+)-(\d+): (.*)/,
    map: (m) => ({ severity: SYSLOG_SEVERITY(m[0]), rule_name: `ASA-${m[1]}`, message: m[2], event_type: 'firewall' }),
  },
];

function parseCiscoASA(str) {
  const evt = EMPTY_EVENT();
  evt.raw    = str;
  evt.format = 'cisco_asa';
  evt.vendor = 'cisco';
  evt.event_type = 'firewall';
  evt.message = str;

  const sevMatch = str.match(/%(?:ASA|FTD)-(\d)-(\d+)/);
  if (sevMatch) {
    evt.severity  = SYSLOG_SEVERITY(sevMatch[1]);
    evt.rule_name = `ASA-${sevMatch[2]}`;
  }

  for (const rule of CISCO_RULES) {
    const m = str.match(rule.re);
    if (m) {
      Object.assign(evt, rule.map(m.slice(1), str));
      break;
    }
  }
  return evt;
}

// ── Suricata / Snort EVE JSON ─────────────────────────────────────────────────
function parseSuricata(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'suricata_eve';
  evt.vendor = 'suricata';

  evt.timestamp        = obj.timestamp || evt.timestamp;
  evt.source_ip        = obj.src_ip    || null;
  evt.destination_ip   = obj.dest_ip   || null;
  evt.source_port      = obj.src_port  || null;
  evt.destination_port = obj.dest_port || null;
  evt.protocol         = obj.proto     || null;
  evt.hostname         = obj.host      || null;

  if (obj.event_type === 'alert' && obj.alert) {
    evt.event_type  = 'ids';
    evt.rule_name   = String(obj.alert.signature_id || '');
    evt.threat_name = obj.alert.signature || null;
    evt.category    = obj.alert.category  || null;
    evt.severity    = SYSLOG_SEVERITY(obj.alert.severity || 4);
    evt.message     = obj.alert.signature || 'IDS alert';
    evt.mitre_tactic    = obj.alert?.metadata?.mitre_tactic?.[0]    || null;
    evt.mitre_technique = obj.alert?.metadata?.mitre_technique?.[0] || null;
  } else if (obj.event_type === 'dns' && obj.dns) {
    evt.event_type  = 'dns';
    evt.message     = `DNS ${obj.dns.type || 'query'}: ${obj.dns.rrname || ''}`;
  } else if (obj.event_type === 'http' && obj.http) {
    evt.event_type  = 'http';
    evt.url         = obj.http.url      || null;
    evt.hostname    = obj.http.hostname || null;
    evt.message     = `${obj.http.http_method} ${obj.http.hostname}${obj.http.url}`;
    evt.bytes_in    = obj.http.response_body_len || null;
    evt.bytes_out   = obj.http.request_body_len  || null;
  } else if (obj.event_type === 'flow') {
    evt.event_type = 'network';
    evt.bytes_in   = obj.flow?.bytes_toclient  || null;
    evt.bytes_out  = obj.flow?.bytes_toserver  || null;
    evt.action     = obj.flow?.state           || null;
    evt.message    = `Flow ${obj.proto} ${evt.source_ip}:${evt.source_port} → ${evt.destination_ip}:${evt.destination_port}`;
  } else {
    evt.event_type = obj.event_type || 'network';
    evt.message    = JSON.stringify(obj);
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── Beats / Winlogbeat / Filebeat JSON ───────────────────────────────────────
function parseBeats(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'beats';
  evt.vendor = obj.agent?.type || 'elastic_beats';

  evt.timestamp = obj['@timestamp'] || obj.timestamp || evt.timestamp;
  evt.hostname  = obj.host?.name    || obj.beat?.hostname || null;

  if (obj.winlog) {
    const w = obj.winlog;
    evt.event_type   = 'windows_event';
    evt.rule_name    = String(w.event_id || '');
    evt.username     = w.event_data?.SubjectUserName || w.event_data?.TargetUserName || w.user?.name || null;
    evt.source_ip    = w.event_data?.IpAddress       || w.event_data?.WorkstationName || null;
    evt.process_name = w.event_data?.ProcessName     || w.event_data?.NewProcessName  || null;
    evt.cmdline      = w.event_data?.CommandLine      || null;
    evt.file_path    = w.event_data?.ObjectName       || null;
    evt.message      = w.message || w.task            || `Windows Event ${w.event_id}`;
    evt.category     = w.channel  || null;

    // Windows event severity approximation
    const id = parseInt(w.event_id);
    if ([4625, 4648, 4768, 4769, 4771, 4776].includes(id)) {
      evt.event_type = 'authentication';
      evt.action = id === 4624 ? 'logon' : 'logon_failure';
      evt.severity = 'medium';
    } else if ([4688, 4689].includes(id)) {
      evt.event_type = 'process';
      evt.action = id === 4688 ? 'process_create' : 'process_exit';
    } else if ([5140, 5145].includes(id)) {
      evt.event_type = 'file';
      evt.action = 'file_access';
    }
  } else if (obj.log?.file?.path || obj.message) {
    evt.event_type = 'syslog';
    evt.message    = obj.message || '';
    evt.source_ip  = obj.source?.ip  || null;
    evt.process_name = obj.process?.name || null;
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── CrowdStrike Falcon streaming API ─────────────────────────────────────────
function parseCrowdStrike(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'crowdstrike';
  evt.vendor = 'crowdstrike_falcon';

  const meta  = obj.metadata || {};
  const event = obj.event    || obj;

  evt.timestamp   = meta.eventCreationTime ? new Date(meta.eventCreationTime).toISOString() : evt.timestamp;
  evt.hostname    = event.ComputerName    || event.DeviceName || null;
  evt.username    = event.UserName        || event.UserId     || null;
  evt.source_ip   = event.RemoteAddress  || event.LocalAddress || null;
  evt.process_name= event.FileName       || event.CommandLine?.split(' ')[0] || null;
  evt.cmdline     = event.CommandLine    || null;
  evt.file_path   = event.TargetFileName || null;
  evt.threat_name = event.DetectName     || event.PatternDispositionDescription || null;
  evt.rule_name   = String(event.DetectId || meta.detectionId || '');
  evt.message     = event.DetectName     || meta.eventType || 'CrowdStrike event';

  const sevMap = { 1: 'low', 2: 'low', 3: 'medium', 4: 'high', 5: 'critical' };
  evt.severity = sevMap[event.Severity] || WORD_SEVERITY(event.SeverityName || '');

  const evtType = (meta.eventType || '').toLowerCase();
  if (evtType.includes('detect') || event.DetectId) {
    evt.event_type = 'edr';
  } else if (evtType.includes('auth') || evtType.includes('login')) {
    evt.event_type = 'authentication';
  } else if (evtType.includes('network') || evtType.includes('dns')) {
    evt.event_type = 'network';
  } else {
    evt.event_type = 'edr';
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── Wazuh JSON ───────────────────────────────────────────────────────────────
function parseWazuh(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'wazuh';
  evt.vendor = 'wazuh';

  evt.timestamp   = obj.timestamp    || evt.timestamp;
  evt.hostname    = obj.agent?.name  || null;
  evt.source_ip   = obj.data?.srcip  || obj.data?.src_ip || null;
  evt.username    = obj.data?.dstuser|| obj.data?.user   || null;
  evt.rule_name   = String(obj.rule?.id || '');
  evt.message     = obj.rule?.description || obj.full_log || 'Wazuh alert';
  evt.category    = obj.rule?.groups?.join(', ') || null;
  evt.threat_name = obj.rule?.description || null;

  const level = parseInt(obj.rule?.level || 0);
  if (level >= 13)     evt.severity = 'critical';
  else if (level >= 10) evt.severity = 'high';
  else if (level >= 7)  evt.severity = 'medium';
  else                  evt.severity = 'low';

  if (obj.rule?.mitre) {
    evt.mitre_tactic    = obj.rule.mitre.tactic?.[0]    || null;
    evt.mitre_technique = obj.rule.mitre.technique?.[0] || null;
  }

  const groups = obj.rule?.groups || [];
  if (groups.some(g => ['authentication_failed','auth_failure'].includes(g))) {
    evt.event_type = 'authentication';
    evt.action = 'logon_failure';
  } else if (groups.includes('syscheck')) {
    evt.event_type = 'file';
    evt.file_path = obj.syscheck?.path || null;
    evt.action = obj.syscheck?.event || 'modified';
  } else if (groups.includes('web')) {
    evt.event_type = 'http';
    evt.url = obj.data?.url || null;
  } else {
    evt.event_type = 'ids';
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── AWS GuardDuty JSON ────────────────────────────────────────────────────────
function parseGuardDuty(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'aws_guardduty';
  evt.vendor = 'aws_guardduty';
  evt.event_type = 'cloud';

  const detail = obj.detail || obj;

  evt.timestamp   = detail.updatedAt || detail.createdAt || obj.time || evt.timestamp;
  evt.threat_name = detail.type || null;
  evt.message     = detail.title || detail.type || 'GuardDuty finding';
  evt.rule_name   = detail.id   || detail.findingId || null;
  evt.severity    = CEF_SEVERITY(Math.ceil((detail.severity || 0)));

  const resource = detail.resource || {};
  evt.hostname   = resource.instanceDetails?.instanceId || resource.accessKeyDetails?.userName || null;
  evt.username   = detail.service?.additionalInfo?.sample ? null : resource.accessKeyDetails?.userName || null;

  const action = detail.service?.action || {};
  if (action.networkConnectionAction) {
    const nc = action.networkConnectionAction;
    evt.source_ip        = nc.remoteIpDetails?.ipAddressV4 || null;
    evt.destination_ip   = nc.localIpDetails?.ipAddressV4  || null;
    evt.destination_port = nc.localPortDetails?.port       || null;
    evt.source_port      = nc.remotePortDetails?.port      || null;
    evt.protocol         = nc.protocol  || null;
    evt.action           = nc.connectionDirection?.toLowerCase() || null;
  } else if (action.dnsRequestAction) {
    evt.event_type = 'dns';
    evt.message    = `DNS: ${action.dnsRequestAction.domain}`;
    evt.hostname   = action.dnsRequestAction.domain || null;
  } else if (action.awsApiCallAction) {
    evt.event_type = 'cloud';
    evt.message    = `API: ${action.awsApiCallAction.api}`;
    evt.action     = action.awsApiCallAction.api || null;
    evt.source_ip  = action.awsApiCallAction.remoteIpDetails?.ipAddressV4 || null;
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── Darktrace JSON ────────────────────────────────────────────────────────────
function parseDarktrace(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'darktrace';
  evt.vendor = 'darktrace';
  evt.event_type = 'ndr';

  evt.timestamp   = obj.time     ? new Date(obj.time * 1000).toISOString() : evt.timestamp;
  evt.source_ip   = obj.sourceip || obj.src || null;
  evt.destination_ip = obj.destinationip || obj.dst || null;
  evt.hostname    = obj.hostname || null;
  evt.message     = obj.message  || obj.title || 'Darktrace alert';
  evt.threat_name = obj.title    || null;
  evt.severity    = obj.score >= 0.8 ? 'critical' : obj.score >= 0.6 ? 'high' : obj.score >= 0.3 ? 'medium' : 'low';
  evt.category    = obj.tags?.join(', ') || null;

  evt.parsed_fields = obj;
  return evt;
}

// ── Zeek (Bro) JSON ───────────────────────────────────────────────────────────
function parseZeek(obj) {
  const evt = EMPTY_EVENT();
  evt.raw    = JSON.stringify(obj);
  evt.format = 'zeek';
  evt.vendor = 'zeek';

  evt.timestamp        = obj.ts ? new Date(parseFloat(obj.ts) * 1000).toISOString() : evt.timestamp;
  evt.source_ip        = obj['id.orig_h'] || obj.id?.orig_h || obj.src  || null;
  evt.destination_ip   = obj['id.resp_h'] || obj.id?.resp_h || obj.dst  || null;
  evt.source_port      = obj['id.orig_p'] || obj.id?.orig_p || null;
  evt.destination_port = obj['id.resp_p'] || obj.id?.resp_p || null;
  evt.protocol         = obj.proto        || null;
  evt.hostname         = obj.host || (obj['id.resp_h']) || null;
  evt.bytes_in         = obj.resp_bytes   || obj.total_bytes || null;
  evt.bytes_out        = obj.orig_bytes   || null;

  const logType = obj._path || obj.log_type || 'conn';
  if (logType === 'dns') {
    evt.event_type = 'dns';
    evt.url = obj.query || null;
    evt.message = `DNS ${obj.qtype_name}: ${obj.query}`;
  } else if (logType === 'http') {
    evt.event_type = 'http';
    evt.url = `${obj.host}${obj.uri || ''}`;
    evt.message = `${obj.method} ${evt.url}`;
  } else if (logType === 'ssl') {
    evt.event_type = 'network';
    evt.message = `SSL ${obj.server_name}`;
    evt.hostname = obj.server_name || evt.hostname;
  } else if (logType === 'notice') {
    evt.event_type = 'ids';
    evt.rule_name = obj.note || null;
    evt.message   = obj.msg  || 'Zeek notice';
    evt.severity  = WORD_SEVERITY(obj.priority || '');
  } else {
    evt.event_type = 'network';
    evt.message    = `Zeek ${logType}`;
  }

  evt.parsed_fields = obj;
  return evt;
}

// ── Vendor-hinted generic JSON profiles ──────────────────────────────────────
const VENDOR_PROFILES = {
  // Splunk internal format
  splunk: (obj) => {
    const evt = parseBeats(obj);
    evt.vendor = 'splunk';
    return evt;
  },
  // Microsoft Sentinel ASIM
  sentinel: (obj) => {
    const evt = EMPTY_EVENT();
    evt.raw = JSON.stringify(obj);
    evt.format = 'microsoft_sentinel';
    evt.vendor = 'microsoft_sentinel';
    evt.timestamp      = obj.TimeGenerated  || evt.timestamp;
    evt.source_ip      = obj.SourceIp       || obj.SrcIpAddr || null;
    evt.destination_ip = obj.DestinationIp  || obj.DstIpAddr || null;
    evt.source_port    = obj.SourcePort     ? parseInt(obj.SourcePort) : null;
    evt.destination_port= obj.DestinationPort ? parseInt(obj.DestinationPort) : null;
    evt.hostname       = obj.Computer       || obj.DvcHostname || null;
    evt.username       = obj.SubjectUserName || obj.ActorUsername || null;
    evt.action         = obj.EventResult    || obj.DvcAction || null;
    evt.message        = obj.Message        || obj.EventOriginalMessage || '';
    evt.severity       = WORD_SEVERITY(obj.AlertSeverity || obj.EventSeverity || '');
    evt.event_type     = (obj.EventType    || 'network').toLowerCase();
    evt.parsed_fields  = obj;
    return evt;
  },
  // Sophos Firewall JSON
  sophos: (obj) => {
    const evt = EMPTY_EVENT();
    evt.raw = JSON.stringify(obj);
    evt.format = 'sophos';
    evt.vendor = 'sophos';
    evt.event_type = 'firewall';
    evt.source_ip = obj.srcip || obj['src ip'] || null;
    evt.destination_ip = obj.dstip || obj['dst ip'] || null;
    evt.source_port = obj.srcport ? parseInt(obj.srcport) : null;
    evt.destination_port = obj.dstport ? parseInt(obj.dstport) : null;
    evt.action = obj.log_component || obj.status || null;
    evt.message = obj.message || obj.log_id || '';
    evt.rule_name = obj.rule_id || obj['fw rule id'] || null;
    evt.severity = WORD_SEVERITY(obj.log_type || '');
    evt.parsed_fields = obj;
    return evt;
  },
  // Juniper SRX / JSA
  juniper: (obj) => {
    const evt = EMPTY_EVENT();
    evt.raw = JSON.stringify(obj);
    evt.format = 'juniper';
    evt.vendor = 'juniper';
    evt.event_type = 'firewall';
    evt.source_ip = obj['source-address'] || null;
    evt.destination_ip = obj['destination-address'] || null;
    evt.source_port = obj['source-port'] ? parseInt(obj['source-port']) : null;
    evt.destination_port = obj['destination-port'] ? parseInt(obj['destination-port']) : null;
    evt.action = obj['action-accept'] ? 'accept' : obj['action-deny'] ? 'deny' : obj.action || null;
    evt.message = obj.message || '';
    evt.rule_name = obj['policy-name'] || null;
    evt.parsed_fields = obj;
    return evt;
  },
  // Carbon Black Cloud / Response
  carbonblack: (obj) => {
    const evt = parseCrowdStrike(obj); // similar schema
    evt.vendor = 'carbon_black';
    evt.threat_name = obj.name || obj.reason || evt.threat_name;
    evt.cmdline = obj.cmdline || null;
    evt.process_name = obj.process_name || null;
    return evt;
  },
  // SentinelOne
  sentinelone: (obj) => {
    const evt = EMPTY_EVENT();
    evt.raw = JSON.stringify(obj);
    evt.format = 'sentinelone';
    evt.vendor = 'sentinelone';
    evt.event_type = 'edr';
    evt.hostname = obj.agentComputerName || obj.computerName || null;
    evt.username = obj.username || null;
    evt.threat_name = obj.threatName || obj.classificationSource || null;
    evt.file_path = obj.filePath || null;
    evt.cmdline = obj.processCmd || null;
    evt.severity = WORD_SEVERITY(obj.confidenceLevel || '');
    evt.message = obj.threatName || obj.description || 'SentinelOne event';
    evt.parsed_fields = obj;
    return evt;
  },
  // Elastic Security / ECS format
  elastic: (obj) => {
    const evt = EMPTY_EVENT();
    evt.raw = JSON.stringify(obj);
    evt.format = 'elastic_ecs';
    evt.vendor = 'elastic';
    evt.timestamp = obj['@timestamp'] || evt.timestamp;
    evt.source_ip = obj.source?.ip || null;
    evt.destination_ip = obj.destination?.ip || null;
    evt.source_port = obj.source?.port || null;
    evt.destination_port = obj.destination?.port || null;
    evt.protocol = obj.network?.protocol || obj.network?.transport || null;
    evt.hostname = obj.host?.name || obj.host?.hostname || null;
    evt.username = obj.user?.name || null;
    evt.process_name = obj.process?.name || null;
    evt.cmdline = obj.process?.command_line || null;
    evt.file_path = obj.file?.path || null;
    evt.url = obj.url?.full || obj.url?.original || null;
    evt.action = obj.event?.action || null;
    evt.message = obj.message || '';
    evt.severity = WORD_SEVERITY(obj.event?.severity || obj.kibana?.alert?.severity || '');
    evt.event_type = obj.event?.category?.[0] || 'network';
    evt.rule_name = obj.rule?.name || String(obj.rule?.id || '');
    evt.threat_name = obj.threat?.indicator?.name || null;
    evt.mitre_tactic = obj.threat?.technique?.tactic?.name || null;
    evt.mitre_technique = obj.threat?.technique?.name || null;
    evt.bytes_in = obj.destination?.bytes || obj.network?.bytes || null;
    evt.bytes_out = obj.source?.bytes || null;
    evt.parsed_fields = obj;
    return evt;
  },
};

// ── Format auto-detector ──────────────────────────────────────────────────────
function detectFormat(raw, hint = null) {
  const str = typeof raw === 'string' ? raw.trim() : null;

  if (hint) return hint;

  if (str) {
    if (str.startsWith('CEF:')) return 'cef';
    if (str.startsWith('LEEF:')) return 'leef';
    if (str.includes('%ASA-') || str.includes('%FTD-')) return 'cisco_asa';
    if (/date=\d{4}-\d{2}-\d{2}.*devname=/.test(str)) return 'fortinet';
    if (/^<\d+>/.test(str) && /date=\d{4}-\d{2}-\d{2}/.test(str)) return 'fortinet';
    if (str.startsWith('{') || str.startsWith('[')) {
      try {
        const obj = JSON.parse(str);
        return detectJSONFormat(obj);
      } catch { /* not JSON */ }
    }
  }

  if (typeof raw === 'object' && raw !== null) {
    return detectJSONFormat(raw);
  }

  return 'generic';
}

function detectJSONFormat(obj) {
  if (obj.event_type && (obj.src_ip || obj.dest_ip)) return 'suricata';
  if (obj.winlog || obj.agent?.type === 'winlogbeat') return 'beats';
  if (obj.agent?.type && obj['@timestamp']) return 'beats';
  if ((obj.metadata?.eventType && obj.event) || obj.event?.ComputerName) return 'crowdstrike';
  if (obj.rule?.level !== undefined && obj.agent?.name) return 'wazuh';
  if (obj.detail?.type && obj.source === 'aws.guardduty') return 'guardduty';
  if (obj['detail-type'] === 'GuardDuty Finding') return 'guardduty';
  if (obj._path || obj.id?.orig_h) return 'zeek';
  if (obj.score !== undefined && obj.sourceip) return 'darktrace';
  if (obj.SrcIpAddr || obj.TimeGenerated) return 'sentinel';
  if (obj.agentComputerName) return 'sentinelone';
  if (obj.srcip && obj.log_component) return 'sophos';
  if (obj['source-address'] && obj['policy-name']) return 'juniper';
  if (obj.source?.ip !== undefined && obj['@timestamp']) return 'elastic';
  return 'json';
}

// ── Main normalize() export ───────────────────────────────────────────────────
/**
 * @param {string|object} raw   - raw log string or parsed JSON object
 * @param {object} opts
 * @param {string} [opts.vendor]         - vendor hint (overrides auto-detect)
 * @param {string} [opts.format]         - format hint ('cef','leef','fortinet',...)
 * @param {string} [opts.organizationId] - passed through to output
 * @param {string} [opts.sourceIp]       - sender IP from socket (fallback)
 * @returns {object} normalized log event
 */
function normalize(raw, opts = {}) {
  const { vendor: vendorHint, format: formatHint, organizationId, sourceIp } = opts;

  let obj = null;
  let str = null;

  if (typeof raw === 'string') {
    str = raw.trim();
    try { obj = JSON.parse(str); } catch { /* not JSON */ }
  } else if (typeof raw === 'object' && raw !== null) {
    obj = raw;
    str = null;
  }

  const format = detectFormat(str || obj, formatHint);

  let evt;
  try {
    // Vendor-profile overrides format detection for JSON
    if (vendorHint && VENDOR_PROFILES[vendorHint.toLowerCase()]) {
      evt = VENDOR_PROFILES[vendorHint.toLowerCase()](obj || {});
    } else {
      switch (format) {
        case 'cef':        evt = parseCEF(str);          break;
        case 'leef':       evt = parseLEEF(str);         break;
        case 'fortinet':   evt = parseFortinet(str);     break;
        case 'cisco_asa':  evt = parseCiscoASA(str);     break;
        case 'suricata':   evt = parseSuricata(obj);     break;
        case 'beats':      evt = parseBeats(obj);        break;
        case 'crowdstrike':evt = parseCrowdStrike(obj);  break;
        case 'wazuh':      evt = parseWazuh(obj);        break;
        case 'guardduty':  evt = parseGuardDuty(obj);    break;
        case 'darktrace':  evt = parseDarktrace(obj);    break;
        case 'zeek':       evt = parseZeek(obj);         break;
        case 'sentinel':   evt = VENDOR_PROFILES.sentinel(obj); break;
        case 'sentinelone':evt = VENDOR_PROFILES.sentinelone(obj); break;
        case 'sophos':     evt = VENDOR_PROFILES.sophos(obj); break;
        case 'juniper':    evt = VENDOR_PROFILES.juniper(obj); break;
        case 'elastic':    evt = VENDOR_PROFILES.elastic(obj); break;
        case 'json':
          if (vendorHint && VENDOR_PROFILES[vendorHint]) {
            evt = VENDOR_PROFILES[vendorHint](obj);
          } else {
            evt = EMPTY_EVENT();
            evt.raw = JSON.stringify(obj);
            evt.format = 'json';
            evt.message = obj.message || obj.msg || obj.description || JSON.stringify(obj);
            evt.source_ip = obj.source_ip || obj.srcip || obj.src_ip || obj.src || obj.sourceip || null;
            evt.destination_ip = obj.destination_ip || obj.dstip || obj.dst_ip || obj.dst || null;
            evt.hostname = obj.hostname || obj.host || obj.device || null;
            evt.username = obj.username || obj.user || null;
            evt.severity = WORD_SEVERITY(obj.severity || obj.level || obj.priority || '');
            evt.parsed_fields = obj;
          }
          break;
        default:
          evt = EMPTY_EVENT();
          evt.raw = str || JSON.stringify(obj);
          evt.format = 'unknown';
          evt.message = str || '';
          break;
      }
    }
  } catch (e) {
    evt = EMPTY_EVENT();
    evt.raw = str || JSON.stringify(raw);
    evt.format = 'parse_error';
    evt.message = `Parse error: ${e.message}`;
  }

  if (!evt) {
    evt = EMPTY_EVENT();
    evt.raw = str || '';
  }

  // Fallback: fill source_ip from socket if parser didn't set it
  if (!evt.source_ip && sourceIp) evt.source_ip = sourceIp;

  // Ensure timestamp is valid ISO
  if (!evt.timestamp || isNaN(Date.parse(evt.timestamp))) {
    evt.timestamp = new Date().toISOString();
  }

  return evt;
}

// ── Connector catalog (for GET /api/ingest/sources) ──────────────────────────
const CONNECTOR_CATALOG = [
  // Firewalls / NGFW
  { id: 'paloalto', name: 'Palo Alto Networks NGFW', category: 'Firewall/NGFW', format: 'CEF', transport: 'Syslog UDP/TCP', port: 5514, vendor: 'paloalto', setup: 'Enable CEF syslog in Device → Log Settings → forward to this platform IP:5514' },
  { id: 'fortigate', name: 'Fortinet FortiGate', category: 'Firewall/NGFW', format: 'Fortinet syslog / CEF', transport: 'Syslog UDP/TCP', port: 5514, vendor: 'fortinet', setup: 'config log syslogd setting; set server <IP>; set port 5514; set format cef' },
  { id: 'checkpoint', name: 'Check Point Firewall', category: 'Firewall/NGFW', format: 'CEF / LEA', transport: 'Syslog UDP', port: 5514, setup: 'SmartConsole → Logs & Monitor → Log Exporter → CEF format → forward to platform' },
  { id: 'cisco_asa', name: 'Cisco ASA / FTD', category: 'Firewall/NGFW', format: 'Cisco ASA syslog', transport: 'Syslog UDP/TCP', port: 5514, setup: 'logging enable; logging host inside <IP> 17/5514; logging trap informational' },
  { id: 'juniper_srx', name: 'Juniper SRX', category: 'Firewall/NGFW', format: 'Syslog JSON', transport: 'Syslog TCP', port: 5514, vendor: 'juniper', setup: 'set system syslog host <IP> any any; set system syslog host <IP> structured-data' },
  { id: 'sophos', name: 'Sophos XG/XGS Firewall', category: 'Firewall/NGFW', format: 'Sophos JSON/syslog', transport: 'Syslog UDP', port: 5514, vendor: 'sophos', setup: 'System → Log Settings → Syslog → Add server' },
  { id: 'watchguard', name: 'WatchGuard Firebox', category: 'Firewall/NGFW', format: 'Syslog', transport: 'Syslog UDP', port: 5514, setup: 'Policy Manager → Logging → Syslog → Add server' },
  { id: 'barracuda', name: 'Barracuda CloudGen Firewall', category: 'Firewall/NGFW', format: 'Syslog', transport: 'Syslog UDP', port: 5514, setup: 'Configuration → Firewall → Log Settings → Remote Syslog' },
  { id: 'stormshield', name: 'Stormshield Network Security', category: 'Firewall/NGFW', format: 'Syslog', transport: 'Syslog UDP', port: 5514, setup: 'Administration → Logs → Syslog' },
  { id: 'hillstone', name: 'Hillstone Networks', category: 'Firewall/NGFW', format: 'Syslog', transport: 'Syslog UDP', port: 5514, setup: 'System → Logging → Remote Syslog Server' },
  // IDS/IPS
  { id: 'suricata', name: 'Suricata IDS/IPS', category: 'IDS/IPS', format: 'EVE JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'suricata', setup: 'suricata.yaml: outputs: - eve-log: filetype: http, url: http://<platform>/api/ingest' },
  { id: 'snort', name: 'Snort 3', category: 'IDS/IPS', format: 'CEF / JSON', transport: 'Syslog UDP', port: 5514, setup: 'barnyard2 -c /etc/snort/barnyard2.conf; output syslog_full: <IP>:5514' },
  { id: 'zeek', name: 'Zeek (Bro)', category: 'IDS/IPS', format: 'Zeek JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'zeek', setup: 'output-formats: JSON; use Filebeat or Logstash to forward to /api/ingest' },
  { id: 'securityonion', name: 'Security Onion', category: 'IDS/IPS', format: 'EVE JSON / Zeek', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'Forward via Logstash → HTTP output to /api/ingest' },
  { id: 'tipping_point', name: 'TippingPoint IPS', category: 'IDS/IPS', format: 'Syslog CEF', transport: 'Syslog UDP', port: 5514, setup: 'Event Preferences → Syslog → CEF format' },
  // EDR/XDR
  { id: 'crowdstrike', name: 'CrowdStrike Falcon', category: 'EDR/XDR', format: 'CrowdStrike JSON (Streaming API)', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'crowdstrike', setup: 'SIEM Connector (falcon-data-replicator) → POST to /api/ingest with X-Vendor: crowdstrike' },
  { id: 'sentinelone', name: 'SentinelOne', category: 'EDR/XDR', format: 'SentinelOne JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'sentinelone', setup: 'Integrations → SIEM → HTTP → POST /api/ingest with X-Vendor: sentinelone' },
  { id: 'carbonblack', name: 'VMware Carbon Black', category: 'EDR/XDR', format: 'Carbon Black JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'carbonblack', setup: 'Notifications → Webhook → POST /api/ingest with X-Vendor: carbonblack' },
  { id: 'defender', name: 'Microsoft Defender for Endpoint', category: 'EDR/XDR', format: 'ECS / Sentinel ASIM', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'elastic', setup: 'Streaming API or Sentinel → Log Analytics → HTTP Data Collector API → /api/ingest' },
  { id: 'cylance', name: 'BlackBerry Cylance', category: 'EDR/XDR', format: 'CEF / Syslog', transport: 'Syslog UDP', port: 5514, setup: 'Settings → Integrations → Syslog/SIEM → CEF format, port 5514' },
  // Endpoint Telemetry
  { id: 'wazuh', name: 'Wazuh', category: 'Endpoint Telemetry', format: 'Wazuh JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'wazuh', setup: 'ossec.conf: <integration><name>custom-webhook</name><url>http://<platform>/api/ingest</url></integration>' },
  { id: 'osquery', name: 'osquery (Fleet)', category: 'Endpoint Telemetry', format: 'JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'Fleet Server Logger → HTTP plugin → /api/ingest' },
  { id: 'elastic_agent', name: 'Elastic Agent / Beats', category: 'Endpoint Telemetry', format: 'ECS JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest/hec', vendor: 'elastic', setup: 'Filebeat output.elasticsearch → or output.logstash → HTTP to /api/ingest/hec' },
  { id: 'winlogbeat', name: 'Winlogbeat', category: 'Endpoint Telemetry', format: 'Beats/Winlogbeat JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'beats', setup: 'output.http: hosts: ["http://<platform>/api/ingest"]' },
  { id: 'sysmon', name: 'Sysmon (via Winlogbeat)', category: 'Endpoint Telemetry', format: 'Windows Event Log', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'beats', setup: 'Winlogbeat config: event_logs: - name: Microsoft-Windows-Sysmon/Operational' },
  // Log Management & SIEM
  { id: 'splunk', name: 'Splunk (HEC)', category: 'SIEM/Log Management', format: 'Splunk JSON (HEC)', transport: 'HTTP (POST)', endpoint: '/api/ingest/hec', setup: 'Splunk HEC forwarder → https://<platform>/api/ingest/hec with Authorization: Splunk <token>' },
  { id: 'elastic_siem', name: 'Elastic SIEM / ELK', category: 'SIEM/Log Management', format: 'ECS JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'elastic', setup: 'Logstash http output plugin → /api/ingest' },
  { id: 'qradar', name: 'IBM QRadar', category: 'SIEM/Log Management', format: 'LEEF', transport: 'Syslog UDP', port: 5514, setup: 'Log Source → Add Universal DSM → LEEF via syslog port 5514' },
  { id: 'graylog', name: 'Graylog', category: 'SIEM/Log Management', format: 'GELF', transport: 'HTTP GELF', endpoint: '/api/ingest/gelf', setup: 'Graylog Output → GELF HTTP → http://<platform>/api/ingest/gelf' },
  { id: 'syslog_ng', name: 'syslog-ng', category: 'Log Management', format: 'Syslog / CEF', transport: 'Syslog TCP', port: 5514, setup: 'syslog-ng.conf: destination d_soc { tcp(<IP> port(5514)); };' },
  { id: 'rsyslog', name: 'rsyslog', category: 'Log Management', format: 'Syslog', transport: 'Syslog UDP/TCP', port: 5514, setup: '*.* @<IP>:5514  (UDP) or *.* @@<IP>:5514  (TCP)' },
  { id: 'logstash', name: 'Logstash', category: 'Log Management', format: 'JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'output { http { url => "http://<platform>/api/ingest" codec => json } }' },
  { id: 'fluentd', name: 'Fluentd / Fluent Bit', category: 'Log Management', format: 'JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: '<match **>\n  @type http\n  endpoint http://<platform>/api/ingest\n</match>' },
  { id: 'kafka', name: 'Apache Kafka', category: 'Log Management', format: 'JSON (topic: soc.logs.raw)', transport: 'Kafka', setup: 'Produce messages with { organizationId, ...logFields } to topic soc.logs.raw' },
  // Cloud Logging
  { id: 'guardduty', name: 'AWS GuardDuty', category: 'Cloud Logging', format: 'GuardDuty JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'guardduty', setup: 'EventBridge rule → invoke Lambda → POST /api/ingest with X-Vendor: guardduty' },
  { id: 'cloudtrail', name: 'AWS CloudTrail', category: 'Cloud Logging', format: 'CloudTrail JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'CloudTrail → S3 → Lambda/Kinesis → POST /api/ingest' },
  { id: 'azure_sentinel', name: 'Microsoft Sentinel (ASIM)', category: 'Cloud Logging', format: 'ASIM JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'sentinel', setup: 'Logic App → HTTP action → POST /api/ingest with X-Vendor: sentinel' },
  { id: 'gcp_scc', name: 'Google Cloud SCC', category: 'Cloud Logging', format: 'JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'Pub/Sub notification → Cloud Function → POST /api/ingest' },
  { id: 'cloudflare', name: 'Cloudflare Logpush', category: 'Cloud Logging', format: 'JSON (HTTP)', transport: 'HTTP (POST)', endpoint: '/api/ingest', setup: 'Logpush job → HTTPS endpoint → /api/ingest' },
  // NDR
  { id: 'darktrace', name: 'Darktrace NDR', category: 'NDR', format: 'Darktrace JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'darktrace', setup: 'Darktrace → Email/webhook integration → POST /api/ingest with X-Vendor: darktrace' },
  { id: 'vectra', name: 'Vectra AI', category: 'NDR', format: 'CEF / JSON', transport: 'Syslog UDP / HTTP', port: 5514, setup: 'CEF syslog to port 5514 or HTTP webhook to /api/ingest' },
  { id: 'extrahop', name: 'ExtraHop Reveal(x)', category: 'NDR', format: 'CEF syslog', transport: 'Syslog UDP', port: 5514, setup: 'Administration → Syslog → CEF format, port 5514' },
  { id: 'corelight', name: 'Corelight (Zeek)', category: 'NDR', format: 'Zeek JSON', transport: 'HTTP (POST)', endpoint: '/api/ingest', vendor: 'zeek', setup: 'Corelight → Logstash → /api/ingest' },
  { id: 'nozomi', name: 'Nozomi Networks', category: 'NDR/OT', format: 'CEF syslog', transport: 'Syslog UDP', port: 5514, setup: 'Administration → Syslog → CEF, port 5514' },
  // Threat Intel
  { id: 'opencti', name: 'OpenCTI', category: 'Threat Intel', format: 'STIX 2.1 JSON', transport: 'HTTP (POST)', endpoint: '/api/threat-intel/stix', setup: 'OpenCTI connector → STIX bundle → POST /api/threat-intel/stix' },
  { id: 'misp', name: 'MISP', category: 'Threat Intel', format: 'MISP JSON / STIX', transport: 'HTTP (POST)', endpoint: '/api/threat-intel/stix', setup: 'MISP ZeroMQ or REST export → POST /api/threat-intel/stix' },
];

module.exports = {
  normalize,
  detectFormat,
  parseCEF,
  parseLEEF,
  parseFortinet,
  parseCiscoASA,
  parseSuricata,
  parseBeats,
  parseCrowdStrike,
  parseWazuh,
  parseGuardDuty,
  parseDarktrace,
  parseZeek,
  VENDOR_PROFILES,
  CONNECTOR_CATALOG,
};
