'use strict';
const axios  = require('axios');
const { query } = require('../config/database');
const logger = require('../utils/logger');

const VT_BASE  = 'https://www.virustotal.com/api/v3';
const OTX_BASE = 'https://otx.alienvault.com/api/v1';

// ── External API wrappers ─────────────────────────────────────────────────────

const checkVirusTotal = async (indicator, type = 'ip_addresses') => {
  if (!process.env.VIRUSTOTAL_API_KEY) return null;
  try {
    const resp = await axios.get(`${VT_BASE}/${type}/${encodeURIComponent(indicator)}`, {
      headers: { 'x-apikey': process.env.VIRUSTOTAL_API_KEY },
      timeout: 10000,
    });
    const stats = resp.data?.data?.attributes?.last_analysis_stats || {};
    const total = (stats.malicious || 0) + (stats.harmless || 0) + (stats.undetected || 0) + 1;
    const score = Math.round(Math.min(100, ((stats.malicious || 0) / total) * 100));
    return {
      source: 'VirusTotal',
      score,
      malicious:  stats.malicious  || 0,
      harmless:   stats.harmless   || 0,
      undetected: stats.undetected || 0,
      reputation: resp.data?.data?.attributes?.reputation,
      country:    resp.data?.data?.attributes?.country,
    };
  } catch (err) {
    logger.debug('VirusTotal lookup error:', err.message);
    return null;
  }
};

const checkOTX = async (indicator, type = 'IPv4') => {
  if (!process.env.OTX_API_KEY) return null;
  try {
    const resp = await axios.get(
      `${OTX_BASE}/indicators/${type}/${encodeURIComponent(indicator)}/general`,
      { headers: { 'X-OTX-API-KEY': process.env.OTX_API_KEY }, timeout: 10000 }
    );
    return {
      source:       'OTX',
      pulseCount:   resp.data?.pulse_info?.count || 0,
      reputation:   resp.data?.reputation || 0,
      country:      resp.data?.country_code,
      threatTypes:  resp.data?.pulse_info?.pulses?.slice(0, 5).map(p => p.name) || [],
    };
  } catch (err) {
    logger.debug('OTX lookup error:', err.message);
    return null;
  }
};

// ── Task 5.3: IOC Match — fast local DB lookup, called on every log event ────
const checkIOCMatch = async (value, orgId) => {
  if (!value) return null;
  try {
    const result = await query(
      `SELECT id, ioc_type, value, threat_type, severity, confidence, source, description, tags,
              vt_score, otx_pulse_count
       FROM threat_intel_iocs
       WHERE value = $1
         AND active = TRUE
         AND (organization_id = $2 OR organization_id IS NULL)
       LIMIT 1`,
      [String(value).trim(), orgId]
    );
    if (result.rows[0]) {
      // Track last hit — fire-and-forget
      query(`UPDATE threat_intel_iocs SET last_seen = NOW() WHERE id = $1`, [result.rows[0].id]).catch(() => {});
    }
    return result.rows[0] || null;
  } catch (err) {
    logger.debug('IOC match check error:', err.message);
    return null;
  }
};

// ── Task 5.1: Full IP enrichment (VT + OTX + local cache) ────────────────────
const enrichIP = async (ip, organizationId) => {
  if (!ip) return null;
  // Skip RFC-1918 addresses
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1$)/.test(ip)) {
    return { ip, isPrivate: true };
  }

  // Local IOC DB first
  const ioc = await checkIOCMatch(ip, organizationId);
  if (ioc) return { ip, cached: true, isMalicious: true, severity: ioc.severity, confidence: ioc.confidence, ioc };

  // External sources in parallel
  const [vtRes, otxRes] = await Promise.allSettled([
    checkVirusTotal(ip, 'ip_addresses'),
    checkOTX(ip, 'IPv4'),
  ]);
  const vt  = vtRes.status  === 'fulfilled' ? vtRes.value  : null;
  const otx = otxRes.status === 'fulfilled' ? otxRes.value : null;

  const isMalicious = (vt?.malicious > 0) || (otx?.pulseCount > 2);
  const confidence  = vt ? Math.min(100, vt.score + (otx?.pulseCount || 0) * 5) : 0;
  const severity    = confidence >= 80 ? 'critical' : confidence >= 60 ? 'high'
                    : confidence >= 40 ? 'medium'   : confidence > 0  ? 'low' : 'informational';

  // Persist newly confirmed malicious IPs to IOC DB
  if (isMalicious && confidence > 30) {
    await query(
      `INSERT INTO threat_intel_iocs
         (organization_id, ioc_type, value, severity, confidence, source, vt_score, otx_pulse_count, metadata)
       VALUES ($1,'ip',$2,$3,$4,'auto-enrichment',$5,$6,$7)
       ON CONFLICT (value, ioc_type) DO UPDATE
         SET vt_score = $5, otx_pulse_count = $6, last_seen = NOW(), metadata = $7, active = TRUE`,
      [organizationId, ip, severity, confidence, vt?.score, otx?.pulseCount, JSON.stringify({ vt, otx })]
    );
  }

  return { ip, isMalicious, confidence, severity, vt, otx };
};

// ── Task 5.1: Async enrichment called after alert creation ────────────────────
const enrichAlertAsync = async (alertId, sourceIp, orgId) => {
  if (!sourceIp) return;
  try {
    const enrichment = await enrichIP(sourceIp, orgId);
    if (!enrichment) return;
    await query(
      `UPDATE alerts
         SET enrichment_data = enrichment_data || $1::jsonb
       WHERE id = $2`,
      [JSON.stringify({ ipEnrichment: enrichment }), alertId]
    );
  } catch (err) {
    logger.debug('Async alert enrichment error:', err.message);
  }
};

// ── Task 5.2: Pull OTX subscribed pulse feed ──────────────────────────────────
const pullOTXFeed = async (organizationId) => {
  if (!process.env.OTX_API_KEY) return 0;
  try {
    const since = new Date(Date.now() - 86_400_000).toISOString();
    const resp = await axios.get(
      `${OTX_BASE}/pulses/subscribed?limit=50&modified_since=${since}`,
      { headers: { 'X-OTX-API-KEY': process.env.OTX_API_KEY }, timeout: 30000 }
    );

    let inserted = 0;
    for (const pulse of resp.data?.results || []) {
      for (const ind of pulse.indicators || []) {
        const iocType = { IPv4: 'ip', domain: 'domain', URL: 'url', FileHash: 'hash', email: 'email' }[ind.type];
        if (!iocType) continue;
        await query(
          `INSERT INTO threat_intel_iocs
             (ioc_type, value, threat_type, severity, confidence, source, description, tags)
           VALUES ($1,$2,$3,'high',70,'OTX',$4,$5)
           ON CONFLICT (value, ioc_type) DO UPDATE
             SET last_seen = NOW(), active = TRUE`,
          [iocType, ind.indicator, pulse.name, pulse.description?.slice(0, 500), pulse.tags]
        ).catch(() => {});
        inserted++;
      }
    }
    logger.info(`OTX feed: processed ${inserted} IOCs from ${resp.data?.results?.length ?? 0} pulses`);
    return inserted;
  } catch (err) {
    logger.error('OTX feed pull error:', err.message);
    return 0;
  }
};

// ── Task 5.2: Batch enrich OTX IOCs with VirusTotal (rate-limited) ───────────
const batchEnrichWithVT = async () => {
  if (!process.env.VIRUSTOTAL_API_KEY) return 0;
  try {
    const result = await query(
      `SELECT id, ioc_type, value FROM threat_intel_iocs
       WHERE source = 'OTX' AND vt_score IS NULL AND active = TRUE
       ORDER BY created_at DESC LIMIT 20`
    );

    const vtTypeMap = { ip: 'ip_addresses', domain: 'domains', url: 'urls', hash: 'files' };
    let enriched = 0;

    for (const ioc of result.rows) {
      const vtType = vtTypeMap[ioc.ioc_type];
      if (!vtType) continue;
      const vt = await checkVirusTotal(ioc.value, vtType);
      if (vt) {
        await query(
          `UPDATE threat_intel_iocs
             SET vt_score = $1, metadata = metadata || $2::jsonb, updated_at = NOW()
           WHERE id = $3`,
          [vt.score, JSON.stringify({ vt }), ioc.id]
        ).catch(() => {});
        enriched++;
      }
      // VT free tier: 4 req/min — stay under limit
      await new Promise(r => setTimeout(r, 250));
    }

    logger.info(`VT batch enrichment: ${enriched}/${result.rows.length} IOCs updated`);
    return enriched;
  } catch (err) {
    logger.error('VT batch enrichment error:', err.message);
    return 0;
  }
};

// ── Task 5.2: Expire IOCs with no hits in 30 days ────────────────────────────
const expireStaleIOCs = async () => {
  try {
    const result = await query(
      `UPDATE threat_intel_iocs SET active = FALSE
       WHERE active = TRUE
         AND last_seen < NOW() - INTERVAL '30 days'
         AND source NOT IN ('manual','auto-enrichment')
       RETURNING id`
    );
    if (result.rowCount) logger.info(`Expired ${result.rowCount} stale IOCs`);
    return result.rowCount;
  } catch (err) {
    logger.error('IOC expiry error:', err.message);
    return 0;
  }
};

// ── Task 5.4: Dashboard stats ─────────────────────────────────────────────────
const getThreatIntelStats = async (orgId) => {
  const [totals, byType, bySev, hits, feedMeta] = await Promise.all([
    query(
      `SELECT COUNT(*)::int                                              AS total,
              COUNT(*) FILTER (WHERE active)::int                        AS active,
              COUNT(*) FILTER (WHERE source = 'OTX')::int               AS from_otx,
              COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours')::int AS added_today
       FROM threat_intel_iocs
       WHERE organization_id = $1 OR organization_id IS NULL`,
      [orgId]
    ),
    query(
      `SELECT ioc_type, COUNT(*)::int AS count
       FROM threat_intel_iocs
       WHERE (organization_id = $1 OR organization_id IS NULL) AND active = TRUE
       GROUP BY ioc_type ORDER BY count DESC`,
      [orgId]
    ),
    query(
      `SELECT severity, COUNT(*)::int AS count
       FROM threat_intel_iocs
       WHERE (organization_id = $1 OR organization_id IS NULL) AND active = TRUE AND severity IS NOT NULL
       GROUP BY severity ORDER BY count DESC`,
      [orgId]
    ),
    query(
      `SELECT a.id, a.title, a.severity, a.created_at, a.source_ip,
              a.enrichment_data->'ioc_match' AS ioc_match
       FROM alerts a
       WHERE a.organization_id = $1
         AND a.enrichment_data ? 'ioc_match'
       ORDER BY a.created_at DESC LIMIT 20`,
      [orgId]
    ),
    query(
      `SELECT source,
              MAX(created_at) AS last_import,
              COUNT(*)::int   AS total_iocs
       FROM threat_intel_iocs
       WHERE (organization_id = $1 OR organization_id IS NULL)
       GROUP BY source`,
      [orgId]
    ),
  ]);

  return {
    ...totals.rows[0],
    by_type:     byType.rows,
    by_severity: bySev.rows,
    recent_hits: hits.rows,
    feed_status: feedMeta.rows,
  };
};

module.exports = {
  checkVirusTotal,
  checkOTX,
  checkIOCMatch,
  enrichIP,
  enrichAlertAsync,
  pullOTXFeed,
  batchEnrichWithVT,
  expireStaleIOCs,
  getThreatIntelStats,
};
