'use strict';
const cron = require('node-cron');
const { query }       = require('../config/database');
const { getRedis }    = require('../config/redis');
const { pullOTXFeed, batchEnrichWithVT, expireStaleIOCs } = require('../services/threatIntelService');
const { scoreAllUsers } = require('../services/uebaService');
const { sendEmail }   = require('../services/emailService');
const { generateWeeklyPDF } = require('../services/reportGenerator');
const { runBackup }   = require('../scripts/backup');
const logger = require('../utils/logger');

const initScheduledJobs = () => {
  // ── Every 5 min: check SLA breaches and send alerts ──────────────────────
  cron.schedule('*/5 * * * *', async () => {
    try {
      const result = await query(
        `SELECT i.*, u.email, u.first_name, o.name as org_name
         FROM incidents i
         JOIN organizations o ON o.id = i.organization_id
         LEFT JOIN users u ON u.id = i.assigned_to
         WHERE i.sla_due_at < NOW() + INTERVAL '30 minutes'
           AND i.sla_due_at > NOW()
           AND i.status NOT IN ('resolved','closed')
           AND i.sla_notified IS NOT TRUE`
      );

      for (const inc of result.rows) {
        if (inc.email) {
          await sendEmail({
            to: inc.email,
            subject: `⏰ SLA Warning: ${inc.title}`,
            html: `<p>Hi ${inc.first_name}, incident <strong>${inc.title}</strong> SLA expires in 30 minutes. Please resolve it now.</p>`,
          });
        }
        await query('UPDATE incidents SET sla_notified = TRUE WHERE id = $1', [inc.id]);
      }
      if (result.rows.length) logger.info(`SLA alerts sent for ${result.rows.length} incidents`);
    } catch (err) {
      logger.error('SLA check error:', err.message);
    }
  });

  // ── Every hour: pull OTX threat intel feed ───────────────────────────────
  cron.schedule('0 * * * *', async () => {
    try {
      const count = await pullOTXFeed(null);
      if (count) logger.info(`OTX feed refreshed: ${count} IOCs`);
    } catch (err) {
      logger.error('OTX feed error:', err.message);
    }
  });

  // ── Every 6 hours: enrich OTX IOCs with VirusTotal scores ────────────────
  cron.schedule('0 */6 * * *', async () => {
    try {
      const count = await batchEnrichWithVT();
      if (count) logger.info(`VT batch enrichment: ${count} IOCs updated`);
    } catch (err) {
      logger.error('VT batch enrichment job error:', err.message);
    }
  });

  // ── Every day at 05:00: expire stale IOCs (no hits in 30 days) ───────────
  cron.schedule('0 5 * * *', async () => {
    try {
      const count = await expireStaleIOCs();
      if (count) logger.info(`IOC expiry: deactivated ${count} stale IOCs`);
    } catch (err) {
      logger.error('IOC expiry job error:', err.message);
    }
  });

  // ── Every midnight: reset daily log counters ──────────────────────────────
  cron.schedule('0 0 * * *', async () => {
    try {
      await query('UPDATE data_sources SET events_today = 0');
      logger.info('Daily log counters reset');
    } catch (err) {
      logger.error('Counter reset error:', err.message);
    }
  });

  // ── Every Sunday 08:00 UTC: weekly executive PDF report ──────────────────
  cron.schedule('0 8 * * 0', async () => {
    try {
      const orgs = await query(
        `SELECT o.id, o.name, u.email, u.first_name
         FROM organizations o
         JOIN subscriptions s ON s.organization_id = o.id
         JOIN users u ON u.organization_id = o.id AND u.role = 'admin'
         WHERE s.tier IN ('professional','enterprise') AND s.status = 'active'`
      );

      for (const org of orgs.rows) {
        try {
          const pdfBuffer = await generateWeeklyPDF(org.id, org.name, 7);
          const dateStr   = new Date().toISOString().slice(0, 10);
          await sendEmail({
            to: org.email,
            subject: `SOC Platform — Weekly Security Report (${org.name})`,
            html: `<div style="font-family:sans-serif;max-width:700px;margin:0 auto;padding:24px">
              <h1 style="color:#0ea5e9">Weekly Security Report</h1>
              <p>Hi ${org.first_name},</p>
              <p>Your weekly security report for <strong>${org.name}</strong> is attached as a PDF.
                 It includes MTTD, MTTR, SLA compliance, posture score, and top open risks.</p>
              <p style="color:#94a3b8;font-size:12px">Generated ${new Date().toUTCString()}</p>
            </div>`,
            attachments: [{
              filename: `security_report_${dateStr}.pdf`,
              content:  pdfBuffer,
              contentType: 'application/pdf',
            }],
          });
          logger.info(`Weekly PDF report sent: ${org.name}`);
        } catch (orgErr) {
          logger.error(`Weekly report failed for org ${org.id}:`, orgErr.message);
        }
      }
    } catch (err) {
      logger.error('Weekly report job error:', err.message);
    }
  });

  // ── Every day at 03:00: expire old refresh tokens ─────────────────────────
  cron.schedule('0 3 * * *', async () => {
    try {
      const result = await query('DELETE FROM refresh_tokens WHERE expires_at < NOW()');
      logger.info(`Expired ${result.rowCount} refresh tokens`);
    } catch (err) {
      logger.error('Token cleanup error:', err.message);
    }
  });

  // ── Every day at 04:00: expire old approval requests ─────────────────────
  cron.schedule('0 4 * * *', async () => {
    try {
      const result = await query(
        `UPDATE approval_requests SET status = 'expired'
         WHERE status = 'pending' AND expires_at < NOW()`
      );
      logger.info(`Expired ${result.rowCount} approval requests`);
    } catch (err) {
      logger.error('Approval cleanup error:', err.message);
    }
  });

  // ── Every day at 02:00: UEBA re-score all users ──────────────────────────
  cron.schedule('0 2 * * *', async () => {
    try {
      const orgs = await query(`SELECT id FROM organizations`);
      let total = 0;
      for (const org of orgs.rows) {
        total += await scoreAllUsers(org.id);
      }
      logger.info(`UEBA: scored ${total} users across ${orgs.rows.length} orgs`);
    } catch (err) {
      logger.error('UEBA scoring job error:', err.message);
    }
  });

  // ── Every day at 01:00: automated backup (Postgres + Redis) ─────────────
  cron.schedule('0 1 * * *', async () => {
    try {
      const result = await runBackup();
      if (!result.success) {
        logger.error('Daily backup completed with errors:', result.errors);
        // Notify admin on backup failure
        const admins = await query(
          `SELECT u.email, u.first_name FROM users u
           WHERE u.role IN ('super_admin','admin') AND u.is_active = TRUE
           LIMIT 3`
        );
        for (const admin of admins.rows) {
          await sendEmail({
            to:      admin.email,
            subject: 'SOC Platform — Backup Failure Alert',
            html:    `<p>Hi ${admin.first_name},</p>
                      <p>The daily backup job encountered errors:</p>
                      <pre>${JSON.stringify(result.errors, null, 2)}</pre>
                      <p>Please investigate immediately.</p>`,
          }).catch(() => {});
        }
      } else {
        logger.info(`Daily backup complete: ${result.files.length} file(s) in ${result.duration_ms}ms`);
      }
    } catch (err) {
      logger.error('Daily backup job crashed:', err.message);
    }
  });

  // ── Every 5 min: deep health monitoring — alert on degradation ───────────
  cron.schedule('*/5 * * * *', async () => {
    try {
      const checks  = {};
      let degraded  = false;

      // Postgres
      try { await query('SELECT 1'); checks.postgres = 'ok'; }
      catch { checks.postgres = 'error'; degraded = true; }

      // Redis
      try { await getRedis().ping(); checks.redis = 'ok'; }
      catch { checks.redis = 'error'; degraded = true; }

      if (degraded) {
        logger.error('Health check DEGRADED:', checks);
        // Rate-limit notifications: only send once per 30 min
        const key = 'health:alerted';
        let alerted = false;
        try { alerted = !!(await getRedis().get(key)); } catch {}

        if (!alerted) {
          try { await getRedis().setex(key, 1800, '1'); } catch {}
          const admins = await query(
            `SELECT u.email, u.first_name FROM users u
             WHERE u.role = 'super_admin' AND u.is_active = TRUE LIMIT 2`
          ).catch(() => ({ rows: [] }));
          for (const admin of admins.rows) {
            await sendEmail({
              to:      admin.email,
              subject: '🚨 SOC Platform — Service Degradation Detected',
              html:    `<p>Hi ${admin.first_name},</p>
                        <p>One or more critical services are degraded:</p>
                        <pre>${JSON.stringify(checks, null, 2)}</pre>
                        <p>Uptime: ${Math.round(process.uptime())}s</p>
                        <p>Please investigate immediately.</p>`,
            }).catch(() => {});
          }
        }
      }
    } catch (err) {
      logger.error('Health monitoring job error:', err.message);
    }
  });

  logger.info('✅ Scheduled jobs initialized');
};

module.exports = { initScheduledJobs };
