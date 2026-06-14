'use strict';
const dgram = require('dgram');
const net   = require('net');
const { publishEvent } = require('../config/kafka');
const { processLogEvent } = require('../agents/detectionAgent');
const { indexLog } = require('./elasticsearchService');
const { normalize } = require('./logNormalizer');
const logger = require('../utils/logger');

// RFC 5424 / RFC 3164 severity → our severity levels
const SYSLOG_SEVERITY = {
  0: 'critical', // Emergency
  1: 'critical', // Alert
  2: 'critical', // Critical
  3: 'high',     // Error
  4: 'medium',   // Warning
  5: 'medium',   // Notice
  6: 'low',      // Informational
  7: 'low',      // Debug
};

const parseSyslog = (raw) => {
  const str = raw.toString().trim();
  const log = {
    raw: str,
    timestamp: new Date().toISOString(),
    severity: 'low',
    protocol: 'syslog',
    event_type: 'syslog',
    message: str,
  };

  const priMatch = str.match(/^<(\d+)>/);
  if (priMatch) {
    const pri = parseInt(priMatch[1]);
    log.severity = SYSLOG_SEVERITY[pri & 7] || 'low';
    log.facility  = Math.floor(pri / 8);
  }

  // RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
  const rfc5424 = str.match(/^<\d+>1 (\S+) (\S+) (\S+) (\S+) \S+ (?:\S+|-) (.*)/s);
  if (rfc5424) {
    const [, ts, host, app, pid, msg] = rfc5424;
    if (ts !== '-') log.timestamp   = ts;
    if (host !== '-') log.hostname  = host;
    if (app !== '-')  log.process_name = app;
    if (pid !== '-')  log.process_id   = pid;
    log.message = msg.trim();
    return log;
  }

  // RFC 3164: <PRI>MMM DD HH:MM:SS HOSTNAME TAG[PID]: MSG
  const rfc3164 = str.match(/^<\d+>(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s*(.*)/s);
  if (rfc3164) {
    const [, ts, host, app, msg] = rfc3164;
    const parsed = new Date(`${ts} ${new Date().getFullYear()}`);
    if (!isNaN(parsed)) log.timestamp = parsed.toISOString();
    log.hostname     = host;
    log.process_name = app;
    log.message      = msg.trim();
    return log;
  }

  // Bare message — strip priority prefix
  log.message = str.replace(/^<\d+>/, '').trim();
  return log;
};

const routeLog = async (logEvent, io) => {
  const orgId = process.env.SYSLOG_DEFAULT_ORG_ID;
  if (!orgId) {
    logger.debug('SYSLOG_DEFAULT_ORG_ID not set — syslog events dropped');
    return;
  }

  // Normalize: CEF/LEEF/Fortinet syslog messages get richer field extraction
  const msg = logEvent.message || logEvent.raw || '';
  let normalized = logEvent;
  if (msg.startsWith('CEF:') || msg.startsWith('LEEF:') ||
      /date=\d{4}-\d{2}-\d{2}.*devname=/.test(msg) ||
      /%(?:ASA|FTD)-\d-/.test(msg)) {
    normalized = normalize(msg, { sourceIp: logEvent.source_ip });
    // Preserve syslog-level fields that the specific parsers don't set
    if (!normalized.source_ip && logEvent.source_ip) normalized.source_ip = logEvent.source_ip;
    if (!normalized.hostname  && logEvent.hostname)  normalized.hostname  = logEvent.hostname;
  }

  // Fire-and-forget ES index
  indexLog(normalized, orgId).catch(() => {});

  // Kafka preferred; direct fallback
  try {
    await publishEvent('soc.logs.raw', { ...normalized, organizationId: orgId });
  } catch {
    processLogEvent(normalized, orgId, io).catch(() => {});
  }
};

const startSyslogListener = (io) => {
  const port = parseInt(process.env.SYSLOG_PORT || '5514');

  // ── UDP ──────────────────────────────────────────────────────────────────
  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg, rinfo) => {
    const parsed = parseSyslog(msg);
    parsed.source_ip = rinfo.address;
    routeLog(parsed, io).catch(() => {});
  });
  udp.on('error', err => logger.error('Syslog UDP error:', err.message));
  udp.bind(port, () => logger.info(`Syslog UDP listener on port ${port}`));

  // ── TCP ──────────────────────────────────────────────────────────────────
  const tcp = net.createServer(socket => {
    let buf = '';
    socket.setEncoding('utf8');
    socket.on('data', chunk => {
      buf += chunk;
      const lines = buf.split('\n');
      buf = lines.pop(); // keep incomplete line
      for (const line of lines) {
        if (!line.trim()) continue;
        const parsed = parseSyslog(line);
        parsed.source_ip = socket.remoteAddress?.replace('::ffff:', '');
        routeLog(parsed, io).catch(() => {});
      }
    });
    socket.on('error', () => {});
  });
  tcp.on('error', err => logger.error('Syslog TCP error:', err.message));
  tcp.listen(port, () => logger.info(`Syslog TCP listener on port ${port}`));

  return { udp, tcp };
};

module.exports = { startSyslogListener, parseSyslog };
