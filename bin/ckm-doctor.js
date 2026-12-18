#!/usr/bin/env node
/**
 * MSuite-Handler provisioning doctor.
 *
 * Read-only diagnostic for the softphone / handset provisioning path. It reports
 * which gate is failing (data, encryption keys, PIN state, license, transport
 * flags, HTTP listener) without claiming PINs or mutating the database.
 *
 * Usage:
 *   node bin/ckm-doctor.js
 *   node bin/ckm-doctor.js --port 3000
 */
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');

const APP_DIR = path.resolve(__dirname, '..');
const argv = process.argv.slice(2);
const portArgIdx = argv.indexOf('--port');
const PORT = portArgIdx >= 0 ? Number(argv[portArgIdx + 1]) : null;

const results = [];
function pass(label, detail) { results.push({ ok: true, label, detail }); }
function fail(label, detail) { results.push({ ok: false, label, detail }); }
function info(label, detail) { results.push({ ok: null, label, detail }); }

// ---------------------------------------------------------------------------
// .env parsing (mirrors dotenv closely enough for diagnostics)
// ---------------------------------------------------------------------------
function parseEnvFile(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  for (const rawLine of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    } else {
      // dotenv treats an unquoted '#' as the start of an inline comment.
      const hash = value.indexOf('#');
      if (hash >= 0) value = value.slice(0, hash).trim();
    }
    out[key] = value;
  }
  return out;
}

const envFile = path.join(APP_DIR, '.env');
const env = parseEnvFile(envFile);
const dataDir = env.DATA_DIR ? path.resolve(APP_DIR, env.DATA_DIR) : path.join(APP_DIR, 'data');
const systemDbPath = path.join(dataDir, 'system.db');
const vaultDbPath = path.join(dataDir, 'vault', 'comms_vault.db');
const resolvedPort = PORT || Number(env.PORT) || 3000;

// Make the compiled app modules resolve the same data directory the service uses.
process.env.DATA_DIR = dataDir;
for (const key of [
  'APP_SECRET_KEY', 'DATA_ENCRYPTION_KEY', 'ADMIN_PASS',
  'TRUST_PROXY', 'PUBLIC_BASE_URL'
]) {
  if (env[key] !== undefined) process.env[key] = env[key];
}

// ---------------------------------------------------------------------------
// SQLite access (read-only, same engine fallback as the app)
// ---------------------------------------------------------------------------
function openReadonly(dbPath) {
  try {
    const BetterSqlite3 = require('better-sqlite3');
    return { db: new BetterSqlite3(dbPath, { readonly: true }), engine: 'better-sqlite3' };
  } catch {
    const { DatabaseSync } = require('node:sqlite');
    return { db: new DatabaseSync(dbPath, { readOnly: true }), engine: 'node:sqlite (fallback)' };
  }
}

function one(db, sql, params = []) {
  const stmt = db.prepare(sql);
  const row = stmt.get(...params);
  return row && typeof row === 'object' ? { ...row } : row;
}
function all(db, sql, params = []) {
  return db.prepare(sql).all(...params).map((r) => (r && typeof r === 'object' ? { ...r } : r));
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------
const quietTargets = ['log', 'info'];

function withQuietLogs(fn) {
  const originals = quietTargets.map((k) => console[k]);
  for (const k of quietTargets) console[k] = () => {};
  try {
    return fn();
  } finally {
    quietTargets.forEach((k, i) => { console[k] = originals[i]; });
  }
}

function loadAppModule(relativePath) {
  return withQuietLogs(() => require(path.join(APP_DIR, 'dist', relativePath)));
}

function checkRuntime() {
  const serverJs = path.join(APP_DIR, 'dist', 'server.js');
  if (fs.existsSync(serverJs)) pass('Build artifact', `dist/server.js present`);
  else fail('Build artifact', 'dist/server.js missing — run `npm run build`');

  try {
    require.resolve('better-sqlite3', { paths: [APP_DIR] });
    pass('Native SQLite', 'better-sqlite3 resolves');
  } catch {
    fail('Native SQLite', 'better-sqlite3 NOT resolvable — app is using the node:sqlite fallback (rebuild native module)');
  }

  if (fs.existsSync(envFile)) pass('.env', envFile);
  else fail('.env', `missing at ${envFile}`);
}

function checkConfig() {
  const flags = [
    ['TRUST_PROXY', env.TRUST_PROXY],
    ['PUBLIC_BASE_URL', env.PUBLIC_BASE_URL]
  ];
  for (const [k, v] of flags) info(k, v === undefined || v === '' ? '(unset)' : v);
  info('Provisioning contract', 'POST responses include plaintext `sip` for MSuite SIP by default; CKM-ENC-V1 envelope also present');

  const keyFile = path.join(dataDir, '.app_secret_key');
  if (env.APP_SECRET_KEY) pass('APP_SECRET_KEY', `from .env (${env.APP_SECRET_KEY.length} chars)`);
  else if (fs.existsSync(keyFile)) pass('APP_SECRET_KEY', `from ${keyFile}`);
  else fail('APP_SECRET_KEY', 'not in .env and no .app_secret_key file — credentials cannot be decrypted');

}

function checkDatabase() {
  if (!fs.existsSync(systemDbPath)) {
    fail('system.db', `missing at ${systemDbPath}`);
    return null;
  }
  const size = fs.statSync(systemDbPath).size;
  info('system.db', `${systemDbPath} (${size} bytes)`);
  if (size < 16384) {
    fail('system.db size', `${size} bytes — below the 16KB "fresh database" threshold; startup auto-recovery may overwrite it with a legacy DB`);
  }

  let opened;
  try {
    opened = openReadonly(systemDbPath);
  } catch (err) {
    fail('Open system.db', err.message);
    return null;
  }
  info('DB engine', opened.engine);

  const db = opened.db;
  try {
    const integrity = one(db, 'PRAGMA integrity_check');
    const status = String(Object.values(integrity || {})[0] || 'unknown');
    if (status.toLowerCase() === 'ok') pass('Integrity', 'ok');
    else fail('Integrity', status);
  } catch (err) {
    fail('Integrity', err.message);
  }

  const counts = {};
  for (const table of ['extensions', 'softphone_pins', 'user_licenses', 'physical_handsets', 'pbx_instances']) {
    try {
      counts[table] = Number(one(db, `SELECT COUNT(*) AS c FROM ${table}`)?.c ?? 0);
    } catch {
      counts[table] = null;
    }
  }
  info('Row counts', Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(' '));
  return db;
}

function checkExtensions(db) {
  if (!db) return [];
  let rows = [];
  try {
    rows = all(db, 'SELECT extension, sip_username, sip_password, is_active FROM extensions ORDER BY extension');
  } catch (err) {
    fail('Extensions', err.message);
    return [];
  }
  const active = rows.filter((r) => Number(r.is_active) === 1);
  if (rows.length === 0) {
    fail('Extensions', '0 rows — nothing can be provisioned; the live DB is empty');
    return rows;
  }
  pass('Extensions', `${rows.length} total, ${active.length} active`);

  // At-rest decryption of SIP secrets is required before a PIN can be claimed.
  let decryptSecret = null;
  try {
    ({ decryptSecret } = loadAppModule('services/credentialCrypto'));
  } catch (err) {
    info('At-rest decrypt', `cannot load credentialCrypto: ${err.message}`);
  }
  if (decryptSecret && active.length > 0) {
    const undecryptable = active.filter((r) => String(r.sip_password || '').startsWith('enc:v1:') && !decryptSecret(r.sip_password).trim());
    if (undecryptable.length > 0) {
      fail('SIP secrets', `${undecryptable.length}/${active.length} active extensions cannot be decrypted (wrong APP_SECRET_KEY/DATA_ENCRYPTION_KEY). e.g. ${undecryptable.slice(0, 5).map((r) => r.extension).join(', ')}`);
    }
    const webHashes = active.filter((r) => {
      const plain = decryptSecret(r.sip_password || '').trim();
      return /^[a-f0-9]{64}$/i.test(plain);
    });
    if (webHashes.length > 0) {
      fail('SIP secrets', `${webHashes.length}/${active.length} active extensions store a 64-char web hash which MSuite SIP rejects before SIP registration. e.g. ${webHashes.slice(0, 8).map((r) => r.extension).join(', ')} - sync from PBX or use Generate PIN to rotate the secret`);
    } else if (undecryptable.length === 0) {
      const missing = active.filter((r) => !decryptSecret(r.sip_password || '').trim());
      if (missing.length > 0) {
        fail('SIP secrets', `${missing.length}/${active.length} active extensions have no stored SIP secret. e.g. ${missing.slice(0, 8).map((r) => r.extension).join(', ')}`);
      } else {
        pass('SIP secrets', `all ${active.length} active extensions have usable decrypted SIP secrets`);
      }
    }
  }
  return rows;
}

function checkPbx(db) {
  if (!db) return;
  try {
    const instances = all(db, 'SELECT id, name, pbx_type, host, api_host, api_port, is_active, auto_sync_enabled, last_sync_at, last_sync_status FROM pbx_instances ORDER BY id');
    if (!instances.length) {
      info('PBX instances', 'none in pbx_instances (legacy server_config sync path)');
      return;
    }
    const summary = instances.map((i) => {
      const host = i.api_host || i.host || '(no host)';
      const status = i.last_sync_status || 'never';
      return `${i.id}/${i.name || 'unnamed'}: type=${i.pbx_type} host=${host}:${i.api_port || ''} active=${i.is_active} auto=${i.auto_sync_enabled} lastSync=${status}`;
    }).join('; ');
    info('PBX instances', summary);
    const extRows = all(db, "SELECT extension, pbx_id FROM extensions WHERE is_active = 1");
    if (extRows.length > 0) {
      const byPbx = {};
      for (const row of extRows) {
        const key = row.pbx_id || 'default';
        byPbx[key] = (byPbx[key] || 0) + 1;
      }
      info('Extensions per PBX', Object.entries(byPbx).map(([k, v]) => `${k}=${v}`).join(' '));
    }
  } catch (err) {
    info('PBX instances', err.message);
  }
}

function checkLicenses(db) {
  if (!db) return;
  try {
    const byStatus = all(db, 'SELECT status, COUNT(*) AS c FROM user_licenses GROUP BY status');
    info('Licenses', byStatus.length ? byStatus.map((r) => `${r.status}=${r.c}`).join(' ') : 'none issued');
  } catch (err) {
    fail('Licenses', err.message);
    return;
  }
  try {
    const missing = all(db, `
      SELECT e.extension FROM extensions e
      LEFT JOIN user_licenses l ON l.extension = e.extension AND l.status = 'active'
      WHERE e.is_active = 1 AND l.id IS NULL
      ORDER BY e.extension
    `);
    const activeExtensions = Number(one(db, 'SELECT COUNT(*) AS c FROM extensions WHERE is_active = 1')?.c ?? 0);
    if (activeExtensions === 0) {
      info('License gate', 'no active extensions to evaluate');
    } else if (missing.length === 0) pass('License gate', 'every active extension has an active license');
    else fail('License gate', `${missing.length} active extension(s) have NO active license — provisioning returns a generic "Invalid or expired provisioning PIN" (404). e.g. ${missing.slice(0, 8).map((r) => r.extension).join(', ')}`);
  } catch (err) {
    fail('License gate', err.message);
  }
}

function checkPins(db) {
  if (!db) return;
  let pins = [];
  try {
    pins = all(db, 'SELECT code, extension, claimed, expires_at, code_enc, created_at FROM softphone_pins ORDER BY created_at DESC LIMIT 50');
  } catch (err) {
    fail('PINs', err.message);
    return;
  }
  const now = Date.now();
  const live = pins.filter((p) => Number(p.claimed) !== 1 && (!p.expires_at || new Date(p.expires_at).getTime() > now));
  if (pins.length === 0) info('PINs', 'no PIN rows (generate one from the dashboard)');
  else pass('PINs', `${pins.length} recent, ${live.length} unclaimed and unexpired`);

  let hashPinCode = null;
  let decryptPinCode = null;
  try {
    ({ hashPinCode, decryptPinCode } = loadAppModule('services/pinCrypto'));
  } catch (err) {
    info('PIN key check', `cannot load pinCrypto: ${err.message}`);
  }
  if (!hashPinCode || !decryptPinCode || live.length === 0) return;

  const sample = live.slice(0, 5);
  let keyMatches = 0;
  let decryptable = 0;
  for (const pin of sample) {
    try {
      const plain = decryptPinCode(pin.code_enc);
      if (plain) {
        decryptable += 1;
        if (hashPinCode(plain) === pin.code) keyMatches += 1;
      }
    } catch { /* ignore */ }
  }
  if (decryptable === 0) {
    fail('PIN key check', 'stored code_enc values cannot be decrypted — APP_SECRET_KEY changed since the PINs were issued');
  } else if (keyMatches === 0) {
    fail('PIN key check', 'decrypted PIN does not match the stored lookup hash — APP_SECRET_KEY changed; outstanding PINs are invalid');
  } else {
    pass('PIN key check', `${keyMatches}/${decryptable} sampled PINs validate against the current APP_SECRET_KEY`);
  }
}

function checkHttp() {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port: resolvedPort, path: '/api/health', timeout: 4000 }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        if (res.statusCode === 200) pass('HTTP listener', `:${resolvedPort}/api/health -> 200`);
        else fail('HTTP listener', `:${resolvedPort}/api/health -> ${res.statusCode}`);
        resolve();
      });
    });
    req.on('timeout', () => { req.destroy(); fail('HTTP listener', `:${resolvedPort} timed out`); resolve(); });
    req.on('error', (err) => { fail('HTTP listener', `:${resolvedPort} ${err.code || err.message}`); resolve(); });
  });
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------
(async function main() {
  console.log('MSuite-Handler provisioning doctor (read-only)');
  console.log(`App dir:  ${APP_DIR}`);
  console.log(`Data dir: ${dataDir}`);
  console.log('');

  checkRuntime();
  checkConfig();
  const db = checkDatabase();
  checkExtensions(db);
  checkPbx(db);
  checkLicenses(db);
  checkPins(db);
  await checkHttp();
  try { if (db) db.close(); } catch { /* ignore */ }

  console.log('Findings');
  for (const r of results) {
    const tag = r.ok === true ? 'PASS' : r.ok === false ? 'FAIL' : 'INFO';
    console.log(`  [${tag}] ${r.label}: ${r.detail}`);
  }

  const failures = results.filter((r) => r.ok === false);
  console.log('');
  if (failures.length === 0) {
    console.log('Verdict: no blocking issue detected. If a client still fails, capture its exact response body and the server log line.');
  } else {
    console.log(`Verdict: ${failures.length} blocking issue(s). Fix the FAIL lines above first.`);
  }
  console.log('');
  console.log('Next: pm2 logs ckm-handler --lines 200 | grep -i -E "provision|PIN|license|decrypt"');
  process.exitCode = failures.length === 0 ? 0 : 1;
})().catch((err) => {
  console.error('Doctor crashed:', err);
  process.exitCode = 2;
});
