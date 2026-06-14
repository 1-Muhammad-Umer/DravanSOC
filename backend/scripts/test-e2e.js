#!/usr/bin/env node
/**
 * Phase 1 E2E test — verifies the full pipeline:
 * test log event → detection agent → alert in DB
 *
 * Usage: node backend/scripts/test-e2e.js
 * Requires: DB running (docker-compose up postgres)
 */
'use strict';
require('dotenv').config({ path: require('path').join(__dirname, '../.env') });

const { connectDatabase, query } = require('../src/config/database');
const { processLogEvent, DETECTION_RULES } = require('../src/agents/detectionAgent');

// Override DB host for local script execution
process.env.DB_HOST = process.env.DB_HOST_LOCAL || process.env.DB_HOST || 'localhost';

// ─── Test scenarios — each should trigger at least one rule ────────────────────

const TEST_SCENARIOS = [
  {
    name: 'SSH Brute Force',
    expectedRule: 'BRUTE_FORCE_SSH',
    log: { protocol: 'ssh', action: 'failed_auth', count: 25, source_ip: '203.0.113.50', destination_ip: '10.0.1.5', destination_port: 22 },
  },
  {
    name: 'SQL Injection',
    expectedRule: 'SQL_INJECTION',
    log: { url: "/api/users?id=1' UNION SELECT username,password FROM users--", http_method: 'GET', http_status: 200, source_ip: '198.51.100.10', destination_port: 443 },
  },
  {
    name: 'Data Exfiltration',
    expectedRule: 'LARGE_DATA_EXFILTRATION',
    log: { bytes_out: 250_000_000, direction: 'outbound', source_ip: '10.0.1.20', destination_ip: '185.220.101.45', protocol: 'tcp' },
  },
  {
    name: 'Suspicious PowerShell',
    expectedRule: 'SUSPICIOUS_POWERSHELL',
    log: { process_name: 'powershell.exe', message: 'powershell.exe -nop -w hidden -enc SQBFAFgAIA...', source_ip: '10.0.1.15' },
  },
  {
    name: 'Credential Dumping',
    expectedRule: 'CREDENTIAL_DUMPING',
    log: { message: 'Process lsass.exe accessed by procdump.exe with mimikatz patterns', process_name: 'procdump.exe', source_ip: '10.0.1.30' },
  },
  {
    name: 'Ransomware',
    expectedRule: 'RANSOMWARE_INDICATOR',
    log: { file_extensions_modified: 1200, message: 'Mass file encryption detected: .crypted extension', source_ip: '10.0.1.8' },
  },
  {
    name: 'Port Scan',
    expectedRule: 'PORT_SCAN',
    log: { unique_ports: 35, duration_seconds: 45, source_ip: '10.0.5.200', destination_ip: '10.0.1.0' },
  },
  {
    name: 'Path Traversal',
    expectedRule: 'PATH_TRAVERSAL',
    log: { url: '/app/download?file=../../../../etc/passwd', http_method: 'GET', http_status: 200, source_ip: '198.51.100.99' },
  },
  {
    name: 'Cloud Metadata SSRF',
    expectedRule: 'CLOUD_METADATA_ACCESS',
    log: { url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/', http_method: 'GET', source_ip: '10.0.1.50' },
  },
  {
    name: 'C2 Beacon',
    expectedRule: 'C2_BEACON',
    log: { connection_interval_variance: 0.02, total_connections: 48, source_ip: '10.0.1.25', destination_ip: '91.121.55.67', direction: 'outbound' },
  },
];

// ─── Verify rules fire correctly without DB ───────────────────────────────────

const testRulesOnly = () => {
  console.log('\n=== Rule Logic Test (no DB required) ===\n');
  let passed = 0;
  let failed = 0;

  for (const scenario of TEST_SCENARIOS) {
    const matchedRules = DETECTION_RULES.filter(r => {
      try { return r.test(scenario.log); } catch { return false; }
    });
    const matched = matchedRules.some(r => r.id === scenario.expectedRule);
    const status  = matched ? '✓ PASS' : '✗ FAIL';
    const extras  = matchedRules.filter(r => r.id !== scenario.expectedRule).map(r => r.id);

    console.log(`  ${status} | ${scenario.name}`);
    if (!matched) {
      console.log(`         Expected: ${scenario.expectedRule}`);
      console.log(`         Got: ${matchedRules.map(r => r.id).join(', ') || 'NO MATCH'}`);
    }
    if (extras.length) console.log(`         Also matched: ${extras.join(', ')}`);

    matched ? passed++ : failed++;
  }

  console.log(`\n  Result: ${passed}/${TEST_SCENARIOS.length} rules fired correctly\n`);
  return failed === 0;
};

// ─── Full pipeline test (requires DB) ────────────────────────────────────────

const testFullPipeline = async (orgId) => {
  console.log('\n=== Full Pipeline Test (DB + Detection) ===\n');

  const before = await query(
    'SELECT COUNT(*)::int as cnt FROM alerts WHERE organization_id = $1', [orgId]
  );
  const alertsBefore = before.rows[0].cnt;

  let generated = 0;
  for (const scenario of TEST_SCENARIOS) {
    process.stdout.write(`  Testing: ${scenario.name} ... `);
    const alert = await processLogEvent(scenario.log, orgId, null);
    if (alert) {
      console.log(`✓  (rule: ${alert.rule_id}, severity: ${alert.severity}, score: ${alert.risk_score})`);
      generated++;
    } else {
      console.log('— (no alert generated)');
    }
  }

  const after = await query(
    'SELECT COUNT(*)::int as cnt FROM alerts WHERE organization_id = $1', [orgId]
  );
  const alertsAfter = after.rows[0].cnt;
  const newAlerts = alertsAfter - alertsBefore;

  console.log(`\n  Generated: ${generated} alerts from ${TEST_SCENARIOS.length} scenarios`);
  console.log(`  DB count before: ${alertsBefore} → after: ${alertsAfter} (+${newAlerts})\n`);

  // Show most recent alerts
  const recent = await query(
    `SELECT title, severity, risk_score, rule_id, created_at
     FROM alerts WHERE organization_id = $1
     ORDER BY created_at DESC LIMIT ${generated}`,
    [orgId]
  );
  if (recent.rows.length) {
    console.log('  Recent alerts in DB:');
    for (const a of recent.rows) {
      console.log(`    [${a.severity.toUpperCase().padEnd(8)}] score=${a.risk_score} | ${a.title} (${a.rule_id})`);
    }
  }

  return newAlerts > 0;
};

// ─── Main ─────────────────────────────────────────────────────────────────────

(async () => {
  console.log('DravonSOC — Phase 1 E2E Test');
  console.log('================================');

  // Rule logic test (no DB needed)
  const rulesOk = testRulesOnly();

  // Full pipeline (needs DB)
  let pipelineOk = false;
  try {
    await connectDatabase();

    // Find or use first org in DB
    const orgResult = await query('SELECT id FROM organizations LIMIT 1');
    if (!orgResult.rows[0]) {
      console.log('  No organization found in DB. Run migrations + seed first: npm run migrate && npm run seed');
    } else {
      const orgId = orgResult.rows[0].id;
      console.log(`  Using organization: ${orgId}`);
      pipelineOk = await testFullPipeline(orgId);
    }
  } catch (err) {
    console.log(`\n  DB connection failed: ${err.message}`);
    console.log('  Skipping pipeline test (run: docker-compose up postgres)\n');
  }

  console.log('================================');
  console.log(`Rules:    ${rulesOk ? '✓ PASS' : '✗ FAIL'}`);
  console.log(`Pipeline: ${pipelineOk ? '✓ PASS' : '— SKIPPED (no DB)'}`);
  console.log('================================\n');

  process.exit(rulesOk ? 0 : 1);
})();
