'use strict';
const axios = require('axios');
const { query } = require('../config/database');
const { sendEmail } = require('./emailService');
const logger = require('../utils/logger');

const sendTelegram = async (message) => {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatId = process.env.TELEGRAM_CHAT_ID;
  if (!token || !chatId) return;
  try {
    await axios.post(`https://api.telegram.org/bot${token}/sendMessage`, {
      chat_id: chatId,
      text: message,
      parse_mode: 'HTML',
    });
  } catch (err) {
    logger.error('Telegram notification error:', err.message);
  }
};

const notifyIncident = async (incident, event = 'created') => {
  try {
    // Get org users who want notifications
    const usersResult = await query(
      `SELECT u.email, u.first_name, u.notification_prefs, o.name as org_name
       FROM users u JOIN organizations o ON o.id = u.organization_id
       WHERE u.organization_id = $1 AND u.is_active = TRUE
       AND (u.role IN ('admin','responder') OR u.notification_prefs->>'email' = 'true')`,
      [incident.organization_id]
    );

    const isCritical = incident.severity === 'critical' || incident.severity === 'high';
    const frontendUrl = process.env.FRONTEND_URL;

    // Email notifications
    for (const user of usersResult.rows) {
      const prefs = user.notification_prefs || {};
      if (prefs.email !== false && (isCritical || event === 'created')) {
        await sendEmail({
          to: user.email,
          template: 'critical-alert',
          data: {
            orgName: user.org_name,
            incidentTitle: incident.title,
            severity: incident.severity,
            link: `${frontendUrl}/incidents/${incident.id}`,
          },
        });
      }
    }

    // Telegram notification for critical/high
    if (isCritical && event === 'created') {
      const emoji = incident.severity === 'critical' ? '🔴' : '🟠';
      await sendTelegram(
        `${emoji} <b>SOC Alert [${incident.severity?.toUpperCase()}]</b>\n\n` +
        `<b>${incident.title}</b>\n\n` +
        `Status: ${incident.status}\n` +
        `Risk Score: ${incident.risk_score ?? 'Calculating...'}\n` +
        `<a href="${frontendUrl}/incidents/${incident.id}">View Incident →</a>`
      );
    }
  } catch (err) {
    logger.error('Notification error:', err.message);
  }
};

const notifyApprovalRequired = async (approval) => {
  try {
    const result = await query(
      `SELECT u.email, u.first_name, o.name as org_name
       FROM users u JOIN organizations o ON o.id = u.organization_id
       WHERE u.organization_id = $1 AND u.role IN ('admin','responder') AND u.is_active = TRUE`,
      [approval.organization_id]
    );

    for (const user of result.rows) {
      await sendEmail({
        to: user.email,
        subject: `Action Approval Required: ${approval.action_type}`,
        html: `
          <div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:40px 20px">
            <h2>Approval Required</h2>
            <p>Hi ${user.first_name}, an automated action requires your approval:</p>
            <p><strong>${approval.description}</strong></p>
            <p>Risk Level: ${approval.risk_level}</p>
            <a href="${process.env.FRONTEND_URL}/approvals" style="display:inline-block;padding:12px 24px;background:#0ea5e9;color:#fff;text-decoration:none;border-radius:8px;font-weight:600">
              Review Now →
            </a>
            <p style="color:#94a3b8;font-size:12px">Expires in 2 hours</p>
          </div>`,
      });
    }
  } catch (err) {
    logger.error('Approval notification error:', err.message);
  }
};

module.exports = { notifyIncident, notifyApprovalRequired, sendTelegram };
