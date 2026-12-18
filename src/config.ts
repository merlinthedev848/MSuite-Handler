import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import dotenv from 'dotenv';

// Support loading .env from app root regardless of PM2 working directory
dotenv.config({ path: path.resolve(__dirname, '../.env') });
dotenv.config();

export const PORT = parseInt(process.env.PORT || '3000', 10);
export const SERVER_DOMAIN = (process.env.SERVER_DOMAIN || '').trim();

// Base Data Directories (GDPR Segregation)
// Strictly anchor to app root data directory regardless of PM2 working directory
export const DATA_DIR = process.env.DATA_DIR || path.resolve(__dirname, '../data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

// Optional: the previous APP_SECRET_KEY / DATA_ENCRYPTION_KEY of an installation
// that rotated its key. It is only used to read rows encrypted with the old key;
// there is no built-in value and it is never used for new writes.
export const LEGACY_APP_SECRET_KEY = (process.env.LEGACY_APP_SECRET_KEY || '').trim();

function resolveAppSecretKey(): string {
  const fromEnv = (process.env.APP_SECRET_KEY || process.env.DATA_ENCRYPTION_KEY || '').trim();
  if (fromEnv) return fromEnv;

  const keyFile = path.join(DATA_DIR, '.app_secret_key');
  try {
    if (fs.existsSync(keyFile)) {
      const existing = fs.readFileSync(keyFile, 'utf8').trim();
      if (existing) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(keyFile, generated, { encoding: 'utf8', mode: 0o600 });
    console.warn(`[SECURITY] Generated a unique APP_SECRET_KEY at ${keyFile}. Back up this file alongside your database.`);
    return generated;
  } catch (err: unknown) {
    const generated = crypto.randomBytes(32).toString('hex');
    console.warn(`[SECURITY] Could not persist APP_SECRET_KEY to ${keyFile}; using an ephemeral key for this process.`, err);
    return generated;
  }
}

export const APP_SECRET_KEY = resolveAppSecretKey();

// MSuite SIP desktop/mobile clients ship with this shared client token built in
// (ChatConnectorService.DefaultToken). Installations now generate unique
// APP_SECRET_KEY values, so the handler must recognize the shipped client token
// explicitly to keep chat, media upload and socket presence working for stock
// MSuite SIP builds. It grants only client socket/chat/media access for active
// extensions; it is never used for at-rest encryption, admin auth or API keys.
export const MSUITE_CLIENT_TOKEN = (
  process.env.MSUITE_CLIENT_TOKEN ||
  'UClDFZpFu1gj7I8oGmKVsOvzGTqSFwq3jpcgLoC2ApmkyZTjpq1ftIZmJ5EMoshE'
).trim();

export const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
export const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');

function parseTrustProxy(value: string | undefined): boolean | number | string {
  const raw = String(value || '').trim();
  if (!raw || raw === '0' || raw.toLowerCase() === 'false' || raw.toLowerCase() === 'no') return false;
  if (raw.toLowerCase() === 'true' || raw.toLowerCase() === 'yes') return 1;
  if (/^\d+$/.test(raw)) return parseInt(raw, 10);
  return raw;
}
export const TRUST_PROXY = parseTrustProxy(process.env.TRUST_PROXY);

// Dynamic Application Version from package.json
let resolvedVersion = '2.0.0';
try {
  const pkgPath = path.resolve(__dirname, '../package.json');
  if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkg && pkg.version) resolvedVersion = String(pkg.version);
  }
} catch {}
export const APP_VERSION = resolvedVersion;

// Admin Authentication
export const ADMIN_USER = process.env.ADMIN_USER || 'admin';

function resolveAdminPass(): string {
  const fromEnv = (process.env.ADMIN_PASS || '').trim();
  if (fromEnv) return fromEnv;

  const passFile = path.join(DATA_DIR, '.admin_initial_pass');
  try {
    if (fs.existsSync(passFile)) {
      const existing = fs.readFileSync(passFile, 'utf8').trim();
      if (existing) return existing;
    }
    const generated = crypto.randomBytes(24).toString('base64url');
    fs.writeFileSync(passFile, generated, { encoding: 'utf8', mode: 0o600 });
    console.warn(`[SECURITY] Generated a unique initial ADMIN_PASS at ${passFile}. Change it after first login.`);
    return generated;
  } catch (err: unknown) {
    const generated = crypto.randomBytes(24).toString('base64url');
    console.warn('[SECURITY] Could not persist the generated ADMIN_PASS; using an ephemeral password for this process.', err);
    return generated;
  }
}

export const ADMIN_PASS = resolveAdminPass();
export const ADMIN_PASS_FILE = path.join(DATA_DIR, '.admin_initial_pass');

if (process.env.NODE_ENV === 'production') {
  const insecureDefaults: string[] = [];
  if (ALLOWED_ORIGINS.length === 0) insecureDefaults.push('ALLOWED_ORIGINS (CORS will reject cross-origin requests)');
  if (insecureDefaults.length > 0) {
    console.warn(`[SECURITY WARNING] Production startup detected: ${insecureDefaults.join(', ')}. Configure them in .env.`);
  }
}

export const VAULT_DIR = path.join(DATA_DIR, 'vault');
export const UPLOADS_DIR = path.join(VAULT_DIR, 'uploads');
export const FIRMWARE_DIR = process.env.FIRMWARE_DIR || path.join(DATA_DIR, 'firmware');
export const BACKUPS_DIR = path.join(DATA_DIR, 'backups');

// Ensure storage directories exist
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(VAULT_DIR)) fs.mkdirSync(VAULT_DIR, { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });
if (!fs.existsSync(FIRMWARE_DIR)) fs.mkdirSync(FIRMWARE_DIR, { recursive: true });
if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });

// Operational Database (Zero PII) & GDPR Communications Vault
export const SYSTEM_DB_PATH = path.join(DATA_DIR, 'system.db');
export const VAULT_DB_PATH = path.join(VAULT_DIR, 'comms_vault.db');

// Auto-detect and restore legacy system.db if target database is fresh/empty
try {
  const isFreshDb = !fs.existsSync(SYSTEM_DB_PATH) || fs.statSync(SYSTEM_DB_PATH).size < 16384;
  if (isFreshDb) {
    const candidateOldDbPaths = [
      path.resolve(process.cwd(), 'data/system.db'),
      '/root/data/system.db',
      '/var/www/merlinsip-backend/data/system.db',
      '/root/MSuite-SIP/ckm-handler/data/system.db',
      '/root/ckm-handler/data/system.db'
    ];
    for (const oldPath of candidateOldDbPaths) {
      if (oldPath !== SYSTEM_DB_PATH && fs.existsSync(oldPath)) {
        const oldSize = fs.statSync(oldPath).size;
        if (oldSize > 16384) {
          console.log(`[Auto-Recovery] Found populated database at ${oldPath} (${oldSize} bytes). Restoring to ${SYSTEM_DB_PATH}...`);
          // Remove stale WAL/SHM of the target first: replaying them against a
          // different database file can corrupt it.
          fs.rmSync(`${SYSTEM_DB_PATH}-wal`, { force: true });
          fs.rmSync(`${SYSTEM_DB_PATH}-shm`, { force: true });
          fs.copyFileSync(oldPath, SYSTEM_DB_PATH);
          if (fs.existsSync(`${oldPath}-wal`)) fs.copyFileSync(`${oldPath}-wal`, `${SYSTEM_DB_PATH}-wal`);
          if (fs.existsSync(`${oldPath}-shm`)) fs.copyFileSync(`${oldPath}-shm`, `${SYSTEM_DB_PATH}-shm`);
          break;
        }
      }
    }
  }

  const isFreshVault = !fs.existsSync(VAULT_DB_PATH) || fs.statSync(VAULT_DB_PATH).size < 16384;
  if (isFreshVault) {
    const candidateOldVaultPaths = [
      path.resolve(process.cwd(), 'data/vault/comms_vault.db'),
      '/root/data/vault/comms_vault.db',
      '/var/www/merlinsip-backend/data/vault/comms_vault.db'
    ];
    for (const oldPath of candidateOldVaultPaths) {
      if (oldPath !== VAULT_DB_PATH && fs.existsSync(oldPath)) {
        const oldSize = fs.statSync(oldPath).size;
        if (oldSize > 16384) {
          console.log(`[Auto-Recovery] Found populated vault at ${oldPath} (${oldSize} bytes). Restoring to ${VAULT_DB_PATH}...`);
          // Same precaution: never replay a stale WAL against a replaced database.
          fs.rmSync(`${VAULT_DB_PATH}-wal`, { force: true });
          fs.rmSync(`${VAULT_DB_PATH}-shm`, { force: true });
          fs.copyFileSync(oldPath, VAULT_DB_PATH);
          if (fs.existsSync(`${oldPath}-wal`)) fs.copyFileSync(`${oldPath}-wal`, `${VAULT_DB_PATH}-wal`);
          if (fs.existsSync(`${oldPath}-shm`)) fs.copyFileSync(`${oldPath}-shm`, `${VAULT_DB_PATH}-shm`);
          break;
        }
      }
    }
  }
} catch (err: unknown) {
  console.warn('[Auto-Recovery] Notice checking legacy DB locations:', err);
}

// PBX defaults. Only the neutral protocol defaults are built in; the host and
// license key must come from the environment or the admin UI.
export const DEFAULT_PBX_SERVER = (process.env.PBX_SERVER || '').trim();
export const DEFAULT_PBX_PORT = parseInt(process.env.PBX_PORT || '5060', 10);
export const DEFAULT_PBX_TRANSPORT = process.env.PBX_TRANSPORT || 'UDP';
export const LICENSE_KEY = (process.env.LICENSE_KEY || '').trim();
