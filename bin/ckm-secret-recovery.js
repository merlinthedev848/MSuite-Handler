#!/usr/bin/env node
/**
 * ckm-secret-recovery - inspect local DB backups and restore real SIP secrets.
 *
 * For every extension it reports what is currently stored (empty / hash /
 * placeholder / real) and whether any backup on this server holds a real
 * (non-hash, non-placeholder) secret. Values are NEVER printed.
 *
 * Usage:
 *   node bin/ckm-secret-recovery.js            # report only (read-only)
 *   node bin/ckm-secret-recovery.js --apply    # restore the newest real secret per extension
 *
 * Requires a built app (npm run build). Stop the service before --apply, or
 * accept WAL-safe concurrent access.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const APP_DIR = path.resolve(__dirname, '..');
const APPLY = process.argv.includes('--apply');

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
      const hash = value.indexOf('#');
      if (hash >= 0) value = value.slice(0, hash).trim();
    }
    out[key] = value;
  }
  return out;
}

const env = parseEnvFile(path.join(APP_DIR, '.env'));
const dataDir = env.DATA_DIR ? path.resolve(APP_DIR, env.DATA_DIR) : path.join(APP_DIR, 'data');
process.env.DATA_DIR = dataDir;
for (const key of ['APP_SECRET_KEY', 'DATA_ENCRYPTION_KEY', 'LEGACY_APP_SECRET_KEY']) {
  if (env[key] !== undefined) process.env[key] = env[key];
}

const { openSqliteDatabase } = require(path.join(APP_DIR, 'dist/database/sqliteAdapter'));
const { encryptSecret, decryptSecret } = require(path.join(APP_DIR, 'dist/services/credentialCrypto'));

const SYSTEM_DB = path.join(dataDir, 'system.db');
const BACKUPS_DIR = path.join(dataDir, 'backups');

function classify(plain) {
  const value = String(plain || '').trim();
  if (!value) return { kind: 'empty' };
  if (/^[a-f0-9]{64}$/i.test(value)) return { kind: 'hash' };
  if (/^\d{2,10}$/.test(value)) return { kind: 'placeholder', note: 'numeric (could be an extension number)' };
  return { kind: 'real', length: value.length };
}

function readExtensions(db) {
  const map = new Map();
  try {
    const rows = db.prepare('SELECT extension, sip_password FROM extensions').all();
    for (const row of rows) {
      const ext = String(row.extension || '').trim();
      if (!ext) continue;
      map.set(ext, { stored: String(row.sip_password || ''), plain: String(decryptSecret(row.sip_password || '') || '').trim() });
    }
  } catch {}
  return map;
}

(async () => {
  if (!fs.existsSync(SYSTEM_DB)) {
    console.error(`[-] ${SYSTEM_DB} not found.`);
    process.exit(2);
  }

  const liveDb = openSqliteDatabase(SYSTEM_DB, { readonly: true });
  const live = readExtensions(liveDb);
  liveDb.close();

  const backups = fs.existsSync(BACKUPS_DIR)
    ? fs.readdirSync(BACKUPS_DIR).filter((name) => /^system-\d{8}-\d{6}\.db$/.test(name)).sort().reverse()
    : [];

  console.log(`Live database: ${live.size} extension(s)`);
  console.log(`Backups scanned: ${backups.length}${backups.length ? ` (newest: ${backups[0]})` : ''}\n`);

  // Newest real secret per extension found in any backup.
  const best = new Map();
  for (const name of backups) {
    let db = null;
    try {
      db = openSqliteDatabase(path.join(BACKUPS_DIR, name), { readonly: true });
      for (const [ext, row] of readExtensions(db)) {
        const c = classify(row.plain);
        if (c.kind !== 'real') continue;
        if (!best.has(ext)) best.set(ext, { plain: row.plain, source: name });
      }
    } catch (err) {
      console.log(`  ! could not read ${name}: ${err.message}`);
    } finally {
      try { db?.close(); } catch {}
    }
  }

  let recoverable = 0;
  let unrecoverable = 0;
  const toApply = [];
  for (const [ext, row] of [...live].sort((a, b) => a[0].localeCompare(b[0], undefined, { numeric: true }))) {
    const current = classify(row.plain);
    if (current.kind === 'real') continue;
    const candidate = best.get(ext);
    if (candidate) {
      recoverable++;
      toApply.push({ ext, plain: candidate.plain });
      console.log(`${ext.padEnd(8)} current: ${current.kind.padEnd(11)} -> recoverable from ${candidate.source} (len=${candidate.plain.length})`);
    } else {
      unrecoverable++;
      console.log(`${ext.padEnd(8)} current: ${current.kind.padEnd(11)} -> NO real secret in any backup`);
    }
  }

  console.log(`\nSummary: ${recoverable} recoverable, ${unrecoverable} not recoverable from backups.`);

  if (!APPLY) {
    if (recoverable > 0) console.log('Run with --apply to restore the recoverable secrets.');
    return;
  }
  if (toApply.length === 0) return;

  const writeDb = openSqliteDatabase(SYSTEM_DB);
  try {
    writeDb.exec('PRAGMA busy_timeout = 5000;');
    const stmt = writeDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?');
    for (const { ext, plain } of toApply) stmt.run(encryptSecret(plain), ext);
    console.log(`Restored ${toApply.length} SIP secret(s). Reload the admin UI and re-check the extensions.`);
  } finally {
    writeDb.close();
  }
})();
