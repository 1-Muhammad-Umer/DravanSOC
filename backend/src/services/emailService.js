'use strict';
const nodemailer = require('nodemailer');
const logger = require('../utils/logger');

let transporter;

const getTransporter = () => {
  if (!transporter) {
    const cfg = {
      host: process.env.SMTP_HOST,
      port: parseInt(process.env.SMTP_PORT || '587'),
      secure: process.env.SMTP_PORT === '465',
    };
    if (process.env.SMTP_USER) {
      cfg.auth = { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS };
    }
    transporter = nodemailer.createTransport(cfg);
  }
  return transporter;
};

const TEMPLATES = {
  'email-verify': ({ name, verifyUrl }) => ({
    subject: 'Verify your SOC Platform account',
    html: `
      <div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:40px 20px">
        <div style="background:#040d1a;padding:20px;border-radius:12px;margin-bottom:24px;text-align:center">
          <span style="color:#0ea5e9;font-size:22px;font-weight:800">⚡ SOC Platform</span>
        </div>
        <h2 style="color:#1e293b">Hi ${name},</h2>
        <p style="color:#475569;line-height:1.7">
          Please verify your email address to activate your SOC Platform account.
        </p>
        <a href="${verifyUrl}" style="display:inline-block;margin:24px 0;padding:14px 28px;background:#0ea5e9;color:#fff;text-decoration:none;border-radius:8px;font-weight:600">
          Verify Email Address
        </a>
        <p style="color:#94a3b8;font-size:13px">This link expires in 24 hours.</p>
      </div>`,
  }),

  'password-reset': ({ name, resetUrl }) => ({
    subject: 'Reset your SOC Platform password',
    html: `
      <div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:40px 20px">
        <div style="background:#040d1a;padding:20px;border-radius:12px;margin-bottom:24px;text-align:center">
          <span style="color:#0ea5e9;font-size:22px;font-weight:800">⚡ SOC Platform</span>
        </div>
        <h2 style="color:#1e293b">Password Reset</h2>
        <p style="color:#475569;line-height:1.7">Hi ${name}, we received a request to reset your password.</p>
        <a href="${resetUrl}" style="display:inline-block;margin:24px 0;padding:14px 28px;background:#0ea5e9;color:#fff;text-decoration:none;border-radius:8px;font-weight:600">
          Reset Password
        </a>
        <p style="color:#94a3b8;font-size:13px">This link expires in 1 hour. If you didn't request this, you can safely ignore it.</p>
      </div>`,
  }),

  'critical-alert': ({ orgName, incidentTitle, severity, link }) => ({
    subject: `🚨 [${severity?.toUpperCase()}] ${incidentTitle}`,
    html: `
      <div style="font-family:sans-serif;max-width:560px;margin:0 auto;padding:40px 20px">
        <div style="background:#7f1d1d;padding:16px;border-radius:12px;margin-bottom:20px">
          <span style="color:#fca5a5;font-weight:800">🚨 CRITICAL SECURITY ALERT — ${orgName}</span>
        </div>
        <h2 style="color:#1e293b">${incidentTitle}</h2>
        <p style="color:#475569">Severity: <strong>${severity}</strong></p>
        <a href="${link}" style="display:inline-block;margin:20px 0;padding:12px 24px;background:#ef4444;color:#fff;text-decoration:none;border-radius:8px;font-weight:600">
          View Incident
        </a>
      </div>`,
  }),
};

const sendEmail = async ({ to, subject, template, data, html: rawHtml }) => {
  try {
    const transport = getTransporter();
    const rendered = template ? TEMPLATES[template]?.(data) : null;

    await transport.sendMail({
      from: `"${process.env.SMTP_FROM_NAME || 'SOC Platform'}" <${process.env.SMTP_FROM}>`,
      to,
      subject: rendered?.subject || subject,
      html: rendered?.html || rawHtml || `<p>${subject}</p>`,
    });

    logger.info(`Email sent to ${to}: ${rendered?.subject || subject}`);
  } catch (err) {
    logger.error('Email send error:', err.message);
    // Don't throw — email failure should not break the request
  }
};

module.exports = { sendEmail };
