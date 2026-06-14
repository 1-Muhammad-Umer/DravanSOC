'use strict';
const axios  = require('axios');
const { query, transaction } = require('../config/database');
const { emitToOrg }  = require('./socketService');
const logger = require('../utils/logger');

// ─── Redis (optional — all calls are fault-tolerant) ──────────────────────────
let _redis = null;
const getRedis = () => {
  if (!_redis) {
    try { _redis = require('../config/redis').getRedis(); } catch { /* unavailable */ }
  }
  return _redis;
};

const redisGet = async (key) => {
  try { return await getRedis()?.get(key); } catch { return null; }
};
const redisSet = async (key, val, ex = 86400) => {
  try { await getRedis()?.set(key, val, 'EX', ex); } catch { /* ignore */ }
};

// ─── Table bootstrap (idempotent) ─────────────────────────────────────────────
const initUEBA = async () => {
  await query(`
    CREATE TABLE IF NOT EXISTS user_behavior_profiles (
      id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
      organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      username          VARCHAR(255) NOT NULL,
      user_id           UUID REFERENCES users(id),
      login_hours       JSONB NOT NULL DEFAULT '[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]',
      known_ips         TEXT[]  DEFAULT '{}',
      known_countries   JSONB   DEFAULT '{}',
      vol_count         BIGINT  DEFAULT 0,
      vol_mean          DOUBLE PRECISION DEFAULT 0,
      vol_m2            DOUBLE PRECISION DEFAULT 0,
      vol_max           BIGINT  DEFAULT 0,
      evt_count         BIGINT  DEFAULT 0,
      anomaly_count_7d  INTEGER DEFAULT 0,
      anomaly_count_30d INTEGER DEFAULT 0,
      alert_count_30d   INTEGER DEFAULT 0,
      failed_auth_7d    INTEGER DEFAULT 0,
      risk_score        DECIMAL(5,2) DEFAULT 0,
      risk_level        VARCHAR(20)  DEFAULT 'low',
      risk_factors      JSONB DEFAULT '[]',
      last_event_at     TIMESTAMPTZ,
      last_scored_at    TIMESTAMPTZ,
      created_at        TIMESTAMPTZ DEFAULT NOW(),
      updated_at        TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(organization_id, username)
    )
  `);

  await query(`
    CREATE TABLE IF NOT EXISTS ueba_anomalies (
      id                UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
      organization_id   UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
      username          VARCHAR(255) NOT NULL,
      user_id           UUID REFERENCES users(id),
      anomaly_type      VARCHAR(100) NOT NULL,
      title             VARCHAR(500) NOT NULL,
      description       TEXT,
      severity          VARCHAR(50)  NOT NULL DEFAULT 'medium',
      anomaly_score     DECIMAL(5,2) DEFAULT 0,
      source_ip         INET,
      event_data        JSONB DEFAULT '{}',
      baseline_snapshot JSONB DEFAULT '{}',
      status            VARCHAR(50)  DEFAULT 'open',
      created_at        TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await query(`CREATE INDEX IF NOT EXISTS idx_ueba_profiles_risk  ON user_behavior_profiles(organization_id, risk_score DESC)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_org  ON ueba_anomalies(organization_id, created_at DESC)`);
  await query(`CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_user ON ueba_anomalies(organization_id, username)`);

  logger.info('UEBA tables ready');
};

// ─── Geo-IP (ipinfo.io, Redis-cached 7 days per IP) ───────────────────────────
const getGeo = async (ip) => {
  if (!ip || isPrivateIP(ip)) return null;
  const cacheKey = `geo:${ip}`;
  const cached = await redisGet(cacheKey);
  if (cached) return JSON.parse(cached);

  try {
    const token = process.env.IPINFO_TOKEN ? `?token=${process.env.IPINFO_TOKEN}` : '';
    const r = await axios.get(`https://ipinfo.io/${ip}/json${token}`, { timeout: 5000 });
    const { country, loc, city } = r.data;
    if (!country) return null;
    const [lat, lon] = (loc || '').split(',').map(Number);
    const geo = { ip, country, city, lat: lat || 0, lon: lon || 0 };
    await redisSet(cacheKey, JSON.stringify(geo), 604800); // 7 days
    return geo;
  } catch {
    return null;
  }
};

const isPrivateIP = (ip) =>
  /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^127\.|^::1$|^fc00:/i.test(ip || '');

// Haversine distance in km
const haversineKm = (lat1, lon1, lat2, lon2) => {
  const R = 6371;
  const d2r = Math.PI / 180;
  const dLat = (lat2 - lat1) * d2r;
  const dLon = (lon2 - lon1) * d2r;
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * d2r) * Math.cos(lat2 * d2r) * Math.sin(dLon / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
};

// ─── Profile CRUD ─────────────────────────────────────────────────────────────
const getOrCreateProfile = async (username, orgId) => {
  const res = await query(
    `INSERT INTO user_behavior_profiles (organization_id, username)
     VALUES ($1, $2)
     ON CONFLICT (organization_id, username) DO UPDATE SET updated_at = NOW()
     RETURNING *`,
    [orgId, username]
  );
  return res.rows[0];
};

// ─── Welford online mean/variance update ──────────────────────────────────────
const welfordUpdate = (count, mean, m2, value) => {
  count += 1;
  const delta  = value - mean;
  mean += delta / count;
  const delta2 = value - mean;
  m2 += delta * delta2;
  return { count, mean, m2 };
};

const welfordStddev = (count, m2) =>
  count < 2 ? 0 : Math.sqrt(m2 / count);

// ─── Task 2.1: Update behavioral baseline ─────────────────────────────────────
const updateBaseline = async (username, orgId, event) => {
  if (!username || !orgId) return;
  try {
    const profile = await getOrCreateProfile(username, orgId);

    const hour = new Date(event.timestamp || Date.now()).getUTCHours();
    const loginHours = Array.isArray(profile.login_hours)
      ? [...profile.login_hours]
      : JSON.parse(profile.login_hours);
    loginHours[hour] = (loginHours[hour] || 0) + 1;

    // Update known IPs (cap at 200)
    const ip = event.source_ip;
    const knownIps = profile.known_ips || [];
    const newKnownIps = ip && !knownIps.includes(ip) && knownIps.length < 200
      ? [...knownIps, ip]
      : knownIps;

    // Update known countries
    const knownCountries = profile.known_countries || {};
    // Country will be updated lazily by analyzeEvent (which does geo lookup)

    // Welford update for bytes_out volume
    let { vol_count, vol_mean, vol_m2, vol_max } = profile;
    if (event.bytes_out > 0) {
      const w = welfordUpdate(vol_count, vol_mean, vol_m2, event.bytes_out);
      vol_count = w.count;
      vol_mean  = w.mean;
      vol_m2    = w.m2;
      vol_max   = Math.max(vol_max, event.bytes_out);
    }

    // Increment failed auth counter
    const isFailedAuth = event.action === 'failed_auth' || event.result === 'failure';

    await query(
      `UPDATE user_behavior_profiles SET
         login_hours     = $1,
         known_ips       = $2,
         vol_count       = $3,
         vol_mean        = $4,
         vol_m2          = $5,
         vol_max         = $6,
         evt_count       = evt_count + 1,
         failed_auth_7d  = CASE WHEN $7 THEN failed_auth_7d + 1 ELSE failed_auth_7d END,
         last_event_at   = NOW(),
         updated_at      = NOW()
       WHERE organization_id = $8 AND username = $9`,
      [
        JSON.stringify(loginHours),
        newKnownIps,
        vol_count, vol_mean, vol_m2, vol_max,
        isFailedAuth,
        orgId, username,
      ]
    );
  } catch (err) {
    logger.debug('UEBA baseline update error:', err.message);
  }
};

// ─── Anomaly persistence helper ───────────────────────────────────────────────
const persistAnomaly = async (orgId, username, type, title, desc, severity, score, sourceIp, eventData, baselineSnap) => {
  const severityOrder = ['informational', 'low', 'medium', 'high', 'critical'];
  const safeSev = severityOrder.includes(severity) ? severity : 'medium';

  const res = await query(
    `INSERT INTO ueba_anomalies
       (organization_id, username, anomaly_type, title, description, severity, anomaly_score, source_ip, event_data, baseline_snapshot)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     RETURNING id`,
    [orgId, username, type, title, desc, safeSev, score,
     sourceIp || null, JSON.stringify(eventData), JSON.stringify(baselineSnap)]
  );

  // Increment anomaly counters on profile
  await query(
    `UPDATE user_behavior_profiles
     SET anomaly_count_7d  = anomaly_count_7d  + 1,
         anomaly_count_30d = anomaly_count_30d + 1,
         updated_at        = NOW()
     WHERE organization_id = $1 AND username = $2`,
    [orgId, username]
  );

  return res.rows[0]?.id;
};

// ─── Task 2.2: Anomaly detectors ──────────────────────────────────────────────

// 2.2-A: Off-hours login
const detectOffHoursLogin = async (profile, event, orgId) => {
  const isLoginEvent = ['login', 'auth', 'authentication', 'session_start'].includes(event.action || event.event_type);
  if (!isLoginEvent || profile.evt_count < 30) return null;

  const loginHours = Array.isArray(profile.login_hours)
    ? profile.login_hours
    : JSON.parse(profile.login_hours);

  const total = loginHours.reduce((s, c) => s + c, 0);
  if (total === 0) return null;

  // Count logins during "night" hours 22:00–05:59 UTC
  const nightHours = [22, 23, 0, 1, 2, 3, 4, 5];
  const nightCount = nightHours.reduce((s, h) => s + (loginHours[h] || 0), 0);
  const nightRatio = nightCount / total;

  const hour = new Date(event.timestamp || Date.now()).getUTCHours();
  const isNightNow = nightHours.includes(hour);

  if (isNightNow && nightRatio < 0.05) {
    // Current hour is at night but user almost never logs in at night
    const score = Math.round(50 + (0.05 - nightRatio) * 1000);
    return {
      type: 'OFF_HOURS_LOGIN',
      title: `Off-Hours Login: ${event.username || profile.username}`,
      desc: `User logged in at ${hour}:00 UTC (night hour). Baseline: ${(nightRatio * 100).toFixed(1)}% night activity.`,
      severity: 'medium',
      score: Math.min(75, score),
    };
  }
  return null;
};

// 2.2-B: New location / unknown IP
const detectNewLocation = async (profile, event, geo) => {
  if (!event.source_ip || isPrivateIP(event.source_ip) || profile.evt_count < 10) return null;

  const knownIps = profile.known_ips || [];
  const isNewIp  = !knownIps.includes(event.source_ip);

  const knownCountries = profile.known_countries || {};
  const country = geo?.country;
  const isNewCountry = country && !knownCountries[country];

  if (!isNewIp && !isNewCountry) return null;

  const severity = isNewCountry ? 'high' : 'medium';
  const score    = isNewCountry ? 65 : 40;

  return {
    type: 'NEW_LOCATION',
    title: `New Login Location: ${event.username || profile.username}`,
    desc: `Login from ${isNewCountry ? `new country ${country}` : 'new IP'} ${event.source_ip}. ` +
      `Known countries: ${Object.keys(knownCountries).join(', ') || 'none yet'}.`,
    severity,
    score,
  };
};

// 2.2-C: Impossible travel
const detectImpossibleTravel = async (username, orgId, event, geo) => {
  if (!geo || !event.source_ip || isPrivateIP(event.source_ip)) return null;

  const isLoginEvent = ['login', 'auth', 'authentication', 'session_start'].includes(event.action || event.event_type);
  if (!isLoginEvent) return null;

  const redisKey = `ueba:last_login:${orgId}:${username}`;
  const lastRaw = await redisGet(redisKey);

  // Use event timestamp if provided so simulated/historical events work correctly
  const now = event.timestamp ? new Date(event.timestamp).getTime() : Date.now();
  const currentGeo = { ip: event.source_ip, lat: geo.lat, lon: geo.lon, country: geo.country, ts: now };
  await redisSet(redisKey, JSON.stringify(currentGeo), 86400);

  if (!lastRaw) return null;

  let last;
  try { last = JSON.parse(lastRaw); } catch { return null; }

  const timeDiffHours = (now - last.ts) / 3_600_000;
  if (timeDiffHours < 0.05 || timeDiffHours > 12) return null; // < 3min or > 12h → skip

  const distKm = haversineKm(last.lat, last.lon, geo.lat, geo.lon);
  const speedKmh = distKm / timeDiffHours;

  if (speedKmh > 900) { // faster than commercial aircraft
    return {
      type: 'IMPOSSIBLE_TRAVEL',
      title: `Impossible Travel: ${username}`,
      desc: `Login from ${geo.country} (${event.source_ip}) only ${timeDiffHours.toFixed(1)}h after login from ${last.country} (${last.ip}). ` +
        `Distance: ${Math.round(distKm)} km, implied speed: ${Math.round(speedKmh)} km/h.`,
      severity: 'critical',
      score: 90,
    };
  }
  return null;
};

// 2.2-D: Volume spike (bytes_out significantly above baseline)
const detectVolumeSpike = (profile, event) => {
  if (!event.bytes_out || event.bytes_out <= 0 || profile.vol_count < 10) return null;

  const stddev = welfordStddev(profile.vol_count, profile.vol_m2);
  if (stddev < 10000) return null; // not enough variance to detect meaningfully

  const threshold = profile.vol_mean + 3 * stddev;
  if (event.bytes_out <= threshold) return null;

  const zScore = (event.bytes_out - profile.vol_mean) / stddev;
  const score  = Math.min(85, Math.round(50 + zScore * 5));

  return {
    type: 'VOLUME_SPIKE',
    title: `Abnormal Data Volume: ${event.username}`,
    desc: `User transferred ${(event.bytes_out / 1e6).toFixed(1)} MB outbound. ` +
      `Baseline mean: ${(profile.vol_mean / 1e6).toFixed(1)} MB (σ=${(stddev / 1e6).toFixed(1)} MB). Z-score: ${zScore.toFixed(1)}.`,
    severity: zScore > 6 ? 'critical' : 'high',
    score,
  };
};

// 2.2-E: Mass data access
const detectMassAccess = (profile, event) => {
  const accessed = event.records_accessed || event.db_rows_returned;
  if (!accessed || accessed < 500) return null;

  const severity = accessed > 10000 ? 'critical' : accessed > 2000 ? 'high' : 'medium';
  const score    = Math.min(90, Math.round(50 + Math.log10(accessed) * 10));

  return {
    type: 'MASS_DATA_ACCESS',
    title: `Mass Data Access: ${event.username}`,
    desc: `User accessed ${accessed.toLocaleString()} records in a single session. This exceeds the normal threshold.`,
    severity,
    score,
  };
};

// ─── Task 2.2 orchestrator ────────────────────────────────────────────────────
const analyzeEvent = async (username, orgId, event, io) => {
  if (!username || !orgId) return [];
  try {
    const profile = await getOrCreateProfile(username, orgId);
    const geo     = await getGeo(event.source_ip).catch(() => null);

    // Update known countries from geo
    if (geo?.country) {
      const countries = profile.known_countries || {};
      countries[geo.country] = (countries[geo.country] || 0) + 1;
      await query(
        `UPDATE user_behavior_profiles SET known_countries = $1 WHERE organization_id = $2 AND username = $3`,
        [JSON.stringify(countries), orgId, username]
      );
    }

    // Run all detectors
    const checks = await Promise.allSettled([
      detectOffHoursLogin(profile, event, orgId),
      detectNewLocation(profile, event, geo),
      detectImpossibleTravel(username, orgId, event, geo),
      Promise.resolve(detectVolumeSpike(profile, event)),
      Promise.resolve(detectMassAccess(profile, event)),
    ]);

    const anomalies = checks
      .filter(r => r.status === 'fulfilled' && r.value)
      .map(r => r.value);

    const persisted = [];
    for (const a of anomalies) {
      const id = await persistAnomaly(
        orgId, username, a.type, a.title, a.desc, a.severity, a.score,
        event.source_ip,
        { bytes_out: event.bytes_out, action: event.action, timestamp: event.timestamp },
        { vol_mean: profile.vol_mean, vol_count: profile.vol_count, evt_count: profile.evt_count }
      );
      persisted.push({ id, ...a });
    }

    if (persisted.length > 0) {
      await scoreUser(username, orgId); // re-score after each anomaly
      if (io) {
        const updatedProfile = await getOrCreateProfile(username, orgId);
        emitToOrg(io, orgId, 'ueba:anomaly', { username, anomalies: persisted, riskScore: updatedProfile.risk_score });
      }
    }

    return persisted;
  } catch (err) {
    logger.debug('UEBA analyzeEvent error:', err.message);
    return [];
  }
};

// ─── Task 2.3: Insider threat scoring ─────────────────────────────────────────
const scoreUser = async (username, orgId) => {
  try {
    // Fetch recent anomalies (30d) with timestamps for time-decay weighting
    const anomalyRes = await query(
      `SELECT anomaly_score, severity, created_at FROM ueba_anomalies
       WHERE organization_id = $1 AND username = $2 AND created_at > NOW() - INTERVAL '30 days'
       ORDER BY created_at DESC`,
      [orgId, username]
    );

    const profile = await getOrCreateProfile(username, orgId);
    const now = Date.now();

    // Time-decayed anomaly score (half-life ≈ 7 days)
    let anomalyScore = 0;
    for (const a of anomalyRes.rows) {
      const daysOld = (now - new Date(a.created_at).getTime()) / 86_400_000;
      const decay   = 1 / (1 + daysOld * 0.15);
      anomalyScore += (a.anomaly_score || 50) * decay;
    }
    anomalyScore = Math.min(60, anomalyScore);

    // Alert score: alerts referencing this user in last 30d
    const alertRes = await query(
      `SELECT COUNT(*)::int as cnt FROM alerts
       WHERE organization_id = $1 AND username = $2 AND created_at > NOW() - INTERVAL '30 days'`,
      [orgId, username]
    );
    const alertScore = Math.min(25, (alertRes.rows[0]?.cnt || 0) * 3);

    // Auth failure score
    const authScore = Math.min(15, (profile.failed_auth_7d || 0) * 2);

    const totalScore = Math.min(100, Math.round(anomalyScore + alertScore + authScore));
    const riskLevel  = totalScore >= 66 ? 'critical' : totalScore >= 41 ? 'high' : totalScore >= 21 ? 'medium' : 'low';

    const riskFactors = [];
    if (anomalyScore > 5)  riskFactors.push({ factor: 'Recent anomalies', score: Math.round(anomalyScore) });
    if (alertScore > 3)    riskFactors.push({ factor: 'Alert activity',   score: alertScore });
    if (authScore > 2)     riskFactors.push({ factor: 'Auth failures',    score: authScore });

    await query(
      `UPDATE user_behavior_profiles
       SET risk_score = $1, risk_level = $2, risk_factors = $3, last_scored_at = NOW(), alert_count_30d = $4
       WHERE organization_id = $5 AND username = $6`,
      [totalScore, riskLevel, JSON.stringify(riskFactors), alertRes.rows[0]?.cnt || 0, orgId, username]
    );

    return { riskScore: totalScore, riskLevel, riskFactors };
  } catch (err) {
    logger.debug('UEBA scoreUser error:', err.message);
    return null;
  }
};

// Score all users in an org (called by scheduled job)
const scoreAllUsers = async (orgId) => {
  try {
    // Reset stale 7d counters (run once daily)
    await query(
      `UPDATE user_behavior_profiles
       SET failed_auth_7d = 0, anomaly_count_7d = 0
       WHERE organization_id = $1 AND last_scored_at < NOW() - INTERVAL '1 day'`,
      [orgId]
    );

    const users = await query(
      `SELECT username FROM user_behavior_profiles WHERE organization_id = $1`,
      [orgId]
    );

    let scored = 0;
    for (const u of users.rows) {
      await scoreUser(u.username, orgId);
      scored++;
    }
    return scored;
  } catch (err) {
    logger.error('UEBA scoreAllUsers error:', err.message);
    return 0;
  }
};

// ─── Exports ──────────────────────────────────────────────────────────────────
module.exports = {
  initUEBA,
  updateBaseline,
  analyzeEvent,
  scoreUser,
  scoreAllUsers,
};
