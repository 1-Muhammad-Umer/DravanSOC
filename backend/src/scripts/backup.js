#!/usr/bin/env node
'use strict';
/**
 * Backup script — runs standalone or via scheduled job.
 * Usage: node src/scripts/backup.js [--days-to-keep=30]
 *
 * Backs up:
 *   1. PostgreSQL via pg_dump (compressed)
 *   2. Redis RDB snapshot trigger
 *   3. Optional S3 upload (set AWS_S3_BACKUP_BUCKET)
 *
 * Rotates backups older than DAYS_TO_KEEP days.
 */
require('dotenv').config();
const { exec }     = require('child_process');
const { promisify} = require('util');
const fs           = require('fs');
const path         = require('path');
const logger       = require('../utils/logger');

const execAsync = promisify(exec);

const BACKUP_DIR    = process.env.BACKUP_DIR   || path.join(process.cwd(), 'backups');
const DAYS_TO_KEEP  = parseInt(process.env.BACKUP_RETENTION_DAYS || '30');
const S3_BUCKET     = process.env.AWS_S3_BACKUP_BUCKET;   // optional
const DB_HOST       = process.env.DB_HOST       || 'localhost';
const DB_PORT       = process.env.DB_PORT       || '5432';
const DB_NAME       = process.env.DB_NAME       || 'soc_platform';
const DB_USER       = process.env.DB_USER       || 'soc_user';
const DB_PASS       = process.env.DB_PASSWORD   || '';
const REDIS_HOST    = process.env.REDIS_HOST    || 'localhost';
const REDIS_PORT    = process.env.REDIS_PORT    || '6379';
const REDIS_PASS    = process.env.REDIS_PASSWORD || '';

// ── Helpers ───────────────────────────────────────────────────────────────────

function timestamp() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

function ensureDir(dir) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

async function s3Upload(localPath, s3Key) {
  if (!S3_BUCKET) return;
  const { stdout } = await execAsync(
    `aws s3 cp "${localPath}" "s3://${S3_BUCKET}/${s3Key}" --sse AES256`
  );
  logger.info(`S3 upload: ${s3Key}`);
}

// ── PostgreSQL backup ─────────────────────────────────────────────────────────

async function backupPostgres(dir) {
  const ts   = timestamp();
  const file = path.join(dir, `postgres_${ts}.dump`);

  const env  = { ...process.env, PGPASSWORD: DB_PASS };
  const cmd  = `pg_dump -h ${DB_HOST} -p ${DB_PORT} -U ${DB_USER} -d ${DB_NAME} -Fc -Z9 -f "${file}"`;

  logger.info(`Starting PostgreSQL backup → ${file}`);
  const { stderr } = await execAsync(cmd, { env });
  if (stderr) logger.warn('pg_dump stderr:', stderr);

  const stat = fs.statSync(file);
  logger.info(`PostgreSQL backup complete: ${(stat.size / 1024 / 1024).toFixed(1)} MB`);

  await s3Upload(file, `postgres/${path.basename(file)}`);
  return file;
}

// ── Redis backup ──────────────────────────────────────────────────────────────

async function backupRedis(dir) {
  const ts    = timestamp();
  const file  = path.join(dir, `redis_${ts}.rdb`);
  const auth  = REDIS_PASS ? `-a "${REDIS_PASS}" ` : '';

  // Trigger a foreground save and copy the RDB
  const saveCmd = `redis-cli -h ${REDIS_HOST} -p ${REDIS_PORT} ${auth}BGSAVE`;
  await execAsync(saveCmd).catch(() => {}); // best-effort
  // Wait for save to complete (poll LASTSAVE)
  for (let i = 0; i < 30; i++) {
    await new Promise(r => setTimeout(r, 1000));
    const { stdout } = await execAsync(
      `redis-cli -h ${REDIS_HOST} -p ${REDIS_PORT} ${auth}LASTSAVE`
    ).catch(() => ({ stdout: '0' }));
    if (parseInt(stdout.trim()) > 0) break;
  }

  // Locate the RDB file on the Redis server
  const { stdout: rdirOut } = await execAsync(
    `redis-cli -h ${REDIS_HOST} -p ${REDIS_PORT} ${auth}CONFIG GET dir`
  ).catch(() => ({ stdout: '' }));
  const redisDumpDir = rdirOut.split('\n')[1]?.trim() || '/data';
  const rdbSrc       = path.join(redisDumpDir, 'dump.rdb');

  if (fs.existsSync(rdbSrc)) {
    fs.copyFileSync(rdbSrc, file);
    const stat = fs.statSync(file);
    logger.info(`Redis backup complete: ${(stat.size / 1024).toFixed(0)} KB`);
    await s3Upload(file, `redis/${path.basename(file)}`);
  } else {
    logger.warn(`Redis RDB not found at ${rdbSrc} — skipping file copy`);
  }

  return file;
}

// ── Rotation: delete backups older than DAYS_TO_KEEP ─────────────────────────

function rotateBackups(dir) {
  const cutoff = Date.now() - DAYS_TO_KEEP * 24 * 60 * 60 * 1000;
  let deleted  = 0;

  for (const file of fs.readdirSync(dir)) {
    const fullPath = path.join(dir, file);
    const stat     = fs.statSync(fullPath);
    if (stat.mtimeMs < cutoff && (file.endsWith('.dump') || file.endsWith('.rdb'))) {
      fs.unlinkSync(fullPath);
      deleted++;
    }
  }

  if (deleted) logger.info(`Backup rotation: removed ${deleted} file(s) older than ${DAYS_TO_KEEP} days`);
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function runBackup() {
  ensureDir(BACKUP_DIR);
  const results = { success: true, files: [], errors: [] };
  const start   = Date.now();

  try {
    const pgFile = await backupPostgres(BACKUP_DIR);
    results.files.push(pgFile);
  } catch (err) {
    results.errors.push({ type: 'postgres', message: err.message });
    results.success = false;
    logger.error('PostgreSQL backup failed:', err.message);
  }

  try {
    const redisFile = await backupRedis(BACKUP_DIR);
    results.files.push(redisFile);
  } catch (err) {
    results.errors.push({ type: 'redis', message: err.message });
    logger.error('Redis backup failed:', err.message);
  }

  rotateBackups(BACKUP_DIR);

  results.duration_ms = Date.now() - start;
  logger.info(`Backup run complete in ${results.duration_ms}ms. Success: ${results.success}`);
  return results;
}

// Run directly when invoked as a script
if (require.main === module) {
  runBackup()
    .then(r => {
      if (!r.success) { console.error('Backup had errors:', r.errors); process.exit(1); }
      console.log('Backup complete:', r.files);
      process.exit(0);
    })
    .catch(err => { console.error('Backup crashed:', err); process.exit(1); });
}

module.exports = { runBackup };
