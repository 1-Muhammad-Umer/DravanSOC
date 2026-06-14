'use strict';
const { query } = require('../config/database');
const logger = require('../utils/logger');

const createAuditLog = async ({
  organizationId, userId = null, action, resourceType = null,
  resourceId = null, ipAddress = null, userAgent = null,
  oldValues = null, newValues = null, metadata = {}
}) => {
  try {
    await query(
      `INSERT INTO audit_logs
         (organization_id, user_id, action, resource_type, resource_id,
          ip_address, user_agent, old_values, new_values, metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [
        organizationId, userId, action, resourceType, resourceId,
        ipAddress, userAgent,
        oldValues ? JSON.stringify(oldValues) : null,
        newValues ? JSON.stringify(newValues) : null,
        JSON.stringify(metadata),
      ]
    );
  } catch (err) {
    // Audit logging must never break the main flow
    logger.error('Failed to create audit log:', err.message);
  }
};

module.exports = { createAuditLog };
