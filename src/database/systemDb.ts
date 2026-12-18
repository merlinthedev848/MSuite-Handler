import { ServerConfigRow } from '../types/models';
import { openSqliteDatabase } from './sqliteAdapter';
import fs from 'fs';
import crypto from 'crypto';
import { SYSTEM_DB_PATH, DEFAULT_PBX_SERVER, DEFAULT_PBX_PORT, DEFAULT_PBX_TRANSPORT, SERVER_DOMAIN, PUBLIC_BASE_URL, LICENSE_KEY, ADMIN_USER, ADMIN_PASS } from '../config';
import { encryptSecret, decryptSecret, isEncryptedSecret } from '../services/credentialCrypto';
import { encryptPinCode, hashPinCode, isPinCode, normalizePinCode } from '../services/pinCrypto';

const systemDb = openSqliteDatabase(SYSTEM_DB_PATH);

// ==============================================================================
// Cryptographic Password Hashing & Timing-Safe Verification
// ==============================================================================
export function hashPassword(password: string, salt?: string): { hash: string; salt: string } {
  const generatedSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, generatedSalt, 100000, 64, 'sha512').toString('hex');
  return { hash, salt: generatedSalt };
}

const verifiedPasswordCache = new Map<string, number>();
const MAX_PW_CACHE = 64;
const PW_CACHE_TTL_MS = 30_000;

export function verifyPassword(password: string, hash: string, salt: string): boolean {
  try {
    const cacheKey = crypto.createHash('sha256').update(`${salt}:${hash}:${password}`).digest('hex');
    const now = Date.now();
    const cachedUntil = verifiedPasswordCache.get(cacheKey);
    if (cachedUntil && now < cachedUntil) return true;
    if (cachedUntil) verifiedPasswordCache.delete(cacheKey);

    const checkHash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
    const hashBuf = Buffer.from(hash, 'hex');
    const checkBuf = Buffer.from(checkHash, 'hex');
    if (hashBuf.length !== checkBuf.length) return false;
    const ok = crypto.timingSafeEqual(hashBuf, checkBuf);
    if (ok) {
      if (verifiedPasswordCache.size >= MAX_PW_CACHE) {
        const firstKey = verifiedPasswordCache.keys().next().value;
        if (firstKey) verifiedPasswordCache.delete(firstKey);
      }
      verifiedPasswordCache.set(cacheKey, now + PW_CACHE_TTL_MS);
    }
    return ok;
  } catch {
    return false;
  }
}

// ==============================================================================
// High-Speed Engine & Security Tuning
// ==============================================================================
// 1. WAL Mode: Non-blocking readers and writers running concurrently
systemDb.pragma('journal_mode = WAL');

// 2. Normal Synchronous: In WAL mode, fully crash-safe while eliminating fsync disk bottleneck (50x write throughput boost)
systemDb.pragma('synchronous = NORMAL');

// 3. Memory-Mapped I/O: 16MB mmap (bounded RSS, prevents 256MB+ virtual bloat on VPS)
systemDb.pragma('mmap_size = 16777216');

// 4. Bounded 8MB In-Memory Page Cache
systemDb.pragma('cache_size = -8000');

// 5. Periodic WAL auto-checkpoint (keeps WAL file & memory bounded)
systemDb.pragma('wal_autocheckpoint = 1000');

// 5. In-Memory Temp Tables & Query Sorters
systemDb.pragma('temp_store = MEMORY');

// 6. Lock Collision Resilience: 5-second automatic busy retry
systemDb.pragma('busy_timeout = 5000');

// 7. Enforce Relational Integrity at C-speed
systemDb.pragma('foreign_keys = ON');

// 8. Secure Zero-Fill Deletion (GDPR Security)
systemDb.pragma('secure_delete = ON');

// Restrict filesystem permissions (Read/Write owner only)
try {
  if (fs.existsSync(SYSTEM_DB_PATH)) {
    fs.chmodSync(SYSTEM_DB_PATH, 0o600);
  }
} catch {
  // ignore on non-POSIX / Windows dev
}

// ==============================================================================
// Operational Tables (Zero PII)
// ==============================================================================
systemDb.exec(`
  CREATE TABLE IF NOT EXISTS server_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    pbx_server TEXT NOT NULL,
    pbx_port INTEGER NOT NULL,
    pbx_transport TEXT NOT NULL,
    data_handler_url TEXT NOT NULL,
    license_key TEXT,
    api_key TEXT,
    brand_name TEXT DEFAULT 'MerlinSIP',
    primary_color TEXT DEFAULT '#2563EB',
    accent_color TEXT DEFAULT '#38BDF8',
    logo_url TEXT DEFAULT '',
    pbx_type TEXT DEFAULT 'yeastar_api',
    api_host TEXT DEFAULT '',
    api_port INTEGER DEFAULT 8260,
    api_protocol TEXT DEFAULT 'https',
    api_path TEXT DEFAULT 'api/v2.0.0',
    api_user TEXT DEFAULT '',
    api_secret TEXT DEFAULT '',
    verify_ssl INTEGER DEFAULT 0,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS extensions (
    extension TEXT PRIMARY KEY,
    sip_username TEXT NOT NULL,
    sip_password TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT DEFAULT '',
    pbx_id TEXT DEFAULT 'default',
    last_registered_at DATETIME,
    last_ip TEXT DEFAULT '',
    user_agent TEXT DEFAULT '',
    is_active INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS pbx_directory_contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pbx_id TEXT NOT NULL DEFAULT 'default',
    external_id TEXT DEFAULT '',
    name TEXT NOT NULL,
    number TEXT NOT NULL,
    extension TEXT DEFAULT '',
    mobile TEXT DEFAULT '',
    email TEXT DEFAULT '',
    company TEXT DEFAULT '',
    department TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    synced_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(pbx_id, number)
  );

  CREATE INDEX IF NOT EXISTS idx_pbx_directory_contacts_pbx
    ON pbx_directory_contacts (pbx_id, number);

  CREATE TABLE IF NOT EXISTS softphone_pins (
    code TEXT PRIMARY KEY,
    extension TEXT NOT NULL,
    claimed INTEGER DEFAULT 0,
    expires_at DATETIME,
    code_enc TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (extension) REFERENCES extensions (extension) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS physical_handsets (
    mac_address TEXT PRIMARY KEY,
    brand TEXT NOT NULL,
    model TEXT,
    extension TEXT NOT NULL,
    line_label TEXT,
    blf_keys_json TEXT,
    last_provisioned_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (extension) REFERENCES extensions (extension) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS routers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_name TEXT NOT NULL,
    brand TEXT NOT NULL,
    model TEXT,
    mac_address TEXT,
    lan_subnet TEXT DEFAULT '192.168.1.1/24',
    voice_vlan_id INTEGER DEFAULT 20,
    voice_subnet TEXT DEFAULT '10.20.0.1/24',
    disable_sip_alg INTEGER DEFAULT 1,
    enable_qos INTEGER DEFAULT 1,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'technician',
    permissions TEXT NOT NULL DEFAULT '[]',
    is_active INTEGER DEFAULT 1,
    last_login_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES admin_users (id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL,
    ip_address TEXT DEFAULT '127.0.0.1',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS discovered_devices (
    mac_address TEXT PRIMARY KEY,
    brand TEXT,
    model TEXT,
    ip_address TEXT,
    user_agent TEXT,
    status TEXT DEFAULT 'PENDING_ADOPTION',
    first_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS firmware_binaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL DEFAULT 'handset',
    brand TEXT NOT NULL,
    model TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    filepath TEXT NOT NULL,
    file_size INTEGER DEFAULT 0,
    sha256 TEXT,
    download_url TEXT,
    status TEXT DEFAULT 'NOT_DOWNLOADED',
    error_message TEXT,
    downloaded_at DATETIME,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(brand, model, filename)
  );

  CREATE TABLE IF NOT EXISTS pbx_instances (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    sip_port INTEGER NOT NULL DEFAULT 5060,
    sip_transport TEXT NOT NULL DEFAULT 'UDP',
    pbx_type TEXT NOT NULL DEFAULT 'yeastar_api',
    api_host TEXT DEFAULT '',
    api_port INTEGER DEFAULT 8260,
    api_protocol TEXT DEFAULT 'https',
    api_path TEXT DEFAULT 'api/v2.0.0',
    api_user TEXT DEFAULT '',
    api_secret TEXT DEFAULT '',
    verify_ssl INTEGER DEFAULT 0,
    is_active INTEGER DEFAULT 1,
    is_default INTEGER DEFAULT 0,
    auto_sync_enabled INTEGER DEFAULT 1,
    auto_sync_interval_mins INTEGER DEFAULT 5,
    last_sync_at DATETIME,
    last_sync_status TEXT DEFAULT 'IDLE',
    last_ping_status TEXT DEFAULT 'PENDING',
    last_ping_rtt TEXT DEFAULT '',
    last_ping_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS user_licenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key TEXT UNIQUE NOT NULL,
    extension TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    plan TEXT NOT NULL DEFAULT 'standard',
    max_devices INTEGER NOT NULL DEFAULT 3,
    active_devices INTEGER NOT NULL DEFAULT 0,
    expires_at DATETIME,
    assigned_by TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    last_verified_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (extension) REFERENCES extensions (extension) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_pins_extension ON softphone_pins (extension);
  CREATE INDEX IF NOT EXISTS idx_user_licenses_extension ON user_licenses (extension);
  CREATE INDEX IF NOT EXISTS idx_user_licenses_key ON user_licenses (license_key);
  CREATE INDEX IF NOT EXISTS idx_handsets_extension ON physical_handsets (extension);
  CREATE INDEX IF NOT EXISTS idx_routers_mac ON routers (mac_address);
  CREATE INDEX IF NOT EXISTS idx_admin_users_username ON admin_users (username);
  CREATE INDEX IF NOT EXISTS idx_admin_sessions_token ON admin_sessions (token);
  CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_activity_logs (id DESC);
  CREATE INDEX IF NOT EXISTS idx_firmware_lookup ON firmware_binaries (brand, model);
  CREATE INDEX IF NOT EXISTS idx_pins_claimed_expires ON softphone_pins (claimed, expires_at);
  CREATE INDEX IF NOT EXISTS idx_handsets_clean_mac ON physical_handsets (LOWER(REPLACE(mac_address, ':', '')));
  CREATE INDEX IF NOT EXISTS idx_routers_clean_mac ON routers (LOWER(REPLACE(mac_address, ':', '')));
  CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_activity_logs (created_at);
`);

export function logActivity(eventType: string, details: string, ipAddress: string = '127.0.0.1') {
  try {
    systemDb.prepare(`
      INSERT INTO audit_activity_logs (event_type, details, ip_address)
      VALUES (?, ?, ?)
    `).run(eventType, details, ipAddress);
  } catch {}
}

/** Deleted extensions are ignored by PBX syncs until they are created again. */
export function ignoreExtension(extension: string, reason: string = ''): void {
  const ext = String(extension || '').trim();
  if (!ext) return;
  try {
    systemDb.prepare('INSERT OR REPLACE INTO ignored_extensions (extension, reason) VALUES (?, ?)').run(ext, reason);
  } catch {}
}

export function clearIgnoredExtension(extension: string): void {
  const ext = String(extension || '').trim();
  if (!ext) return;
  try {
    systemDb.prepare('DELETE FROM ignored_extensions WHERE extension = ?').run(ext);
  } catch {}
}

// Seed default server config if missing (values come from the environment; no built-in host)
const checkConfig = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
if (!checkConfig) {
  systemDb.prepare(`
    INSERT INTO server_config (id, pbx_server, pbx_port, pbx_transport, data_handler_url, license_key)
    VALUES (1, ?, ?, ?, ?, ?)
  `).run(
    DEFAULT_PBX_SERVER,
    DEFAULT_PBX_PORT,
    DEFAULT_PBX_TRANSPORT,
    PUBLIC_BASE_URL || (SERVER_DOMAIN ? `https://${SERVER_DOMAIN}` : ''),
    LICENSE_KEY || null
  );
}

// Defensive, Idempotent Schema Migrations using PRAGMA table_info
function addColumnIfNotExists(table: string, column: string, columnDef: string): void {
  try {
    const cols = systemDb.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    if (!cols.some(c => c.name.toLowerCase() === column.toLowerCase())) {
      systemDb.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${columnDef};`);
    }
  } catch (err: unknown) {
    console.warn(`[SystemDB Migration] Notice adding ${column} to ${table}:`, err);
  }
}

// Server Config Migrations
addColumnIfNotExists('server_config', 'api_key', 'TEXT');
addColumnIfNotExists('server_config', 'brand_name', "TEXT DEFAULT 'MerlinSIP'");
addColumnIfNotExists('server_config', 'primary_color', "TEXT DEFAULT '#2563EB'");
addColumnIfNotExists('server_config', 'accent_color', "TEXT DEFAULT '#38BDF8'");
addColumnIfNotExists('server_config', 'logo_url', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'auto_adopt_enabled', 'INTEGER DEFAULT 0');
addColumnIfNotExists('server_config', 'auto_sync_enabled', 'INTEGER DEFAULT 1');
addColumnIfNotExists('server_config', 'auto_sync_interval_mins', 'INTEGER DEFAULT 5');
addColumnIfNotExists('server_config', 'last_sync_at', 'DATETIME');
addColumnIfNotExists('server_config', 'last_sync_status', "TEXT DEFAULT 'IDLE'");
addColumnIfNotExists('server_config', 'pbx_type', "TEXT DEFAULT 'yeastar_api'");
addColumnIfNotExists('server_config', 'api_host', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'api_port', 'INTEGER DEFAULT 8260');
addColumnIfNotExists('server_config', 'api_protocol', "TEXT DEFAULT 'https'");
addColumnIfNotExists('server_config', 'api_path', "TEXT DEFAULT 'api/v2.0.0'");
addColumnIfNotExists('server_config', 'api_user', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'api_secret', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'verify_ssl', 'INTEGER DEFAULT 0');
addColumnIfNotExists('server_config', 'smtp_host', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'smtp_port', "INTEGER DEFAULT 587");
addColumnIfNotExists('server_config', 'smtp_secure', "INTEGER DEFAULT 0");
addColumnIfNotExists('server_config', 'smtp_user', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'smtp_pass', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'smtp_from', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'alert_offline_enabled', 'INTEGER DEFAULT 0');
addColumnIfNotExists('server_config', 'alert_webhook_url', "TEXT DEFAULT ''");
addColumnIfNotExists('server_config', 'alert_email', "TEXT DEFAULT ''");

// Physical Handsets & Routers Migrations
addColumnIfNotExists('physical_handsets', 'custom_config', "TEXT DEFAULT ''");
addColumnIfNotExists('physical_handsets', 'ip_address', "TEXT DEFAULT ''");
addColumnIfNotExists('physical_handsets', 'user_agent', "TEXT DEFAULT ''");
addColumnIfNotExists('physical_handsets', 'firmware_version', "TEXT DEFAULT ''");
addColumnIfNotExists('physical_handsets', 'line_count', 'INTEGER');
addColumnIfNotExists('physical_handsets', 'provision_log', "TEXT DEFAULT '[]'");
addColumnIfNotExists('pbx_instances', 'timezone', "TEXT DEFAULT 'UTC'");
addColumnIfNotExists('pbx_instances', 'dial_plan', "TEXT DEFAULT '999|112|911|[0-9*#+].T'");
addColumnIfNotExists('discovered_devices', 'provision_log', "TEXT DEFAULT '[]'");
addColumnIfNotExists('routers', 'custom_script', "TEXT DEFAULT ''");
addColumnIfNotExists('routers', 'last_fetched_at', 'DATETIME');
addColumnIfNotExists('routers', 'last_ip', "TEXT DEFAULT ''");

// Provisioning PIN hardening: hashed lookup column + encrypted display value
addColumnIfNotExists('softphone_pins', 'code_enc', 'TEXT');

// Extensions Telemetry & Full PBX Metadata Migrations
addColumnIfNotExists('extensions', 'last_registered_at', 'DATETIME');
addColumnIfNotExists('extensions', 'last_ip', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'user_agent', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'email', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'pbx_id', "TEXT DEFAULT 'default'");
addColumnIfNotExists('extensions', 'caller_id', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'register_name', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'mobile', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'pbx_status', "TEXT DEFAULT ''");
addColumnIfNotExists('extensions', 'max_registrations', 'INTEGER DEFAULT 1');
addColumnIfNotExists('extensions', 'has_voicemail', 'INTEGER DEFAULT 0');
addColumnIfNotExists('extensions', 'customer_name', "TEXT DEFAULT ''");
addColumnIfNotExists('physical_handsets', 'customer_name', "TEXT DEFAULT ''");
addColumnIfNotExists('routers', 'customer_name', "TEXT DEFAULT ''");

try {
  systemDb.exec(`
    CREATE INDEX IF NOT EXISTS idx_extensions_email ON extensions (email);
    CREATE INDEX IF NOT EXISTS idx_extensions_pbx_id ON extensions (pbx_id);

    -- Extensions an administrator deleted on purpose. PBX syncs skip them so a
    -- deleted extension does not reappear; creating it again clears the entry.
    CREATE TABLE IF NOT EXISTS ignored_extensions (
      extension TEXT PRIMARY KEY,
      reason TEXT DEFAULT '',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS shared_address_books (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      customer_name TEXT DEFAULT '',
      include_assigned_extensions INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS address_book_extensions (
      address_book_id INTEGER NOT NULL,
      extension TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (address_book_id, extension),
      FOREIGN KEY (address_book_id) REFERENCES shared_address_books (id) ON DELETE CASCADE,
      FOREIGN KEY (extension) REFERENCES extensions (extension) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS address_book_contacts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      address_book_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      number TEXT NOT NULL,
      extension TEXT DEFAULT '',
      mobile TEXT DEFAULT '',
      email TEXT DEFAULT '',
      company TEXT DEFAULT '',
      department TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (address_book_id) REFERENCES shared_address_books (id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_ab_ext_extension ON address_book_extensions (extension);
    CREATE INDEX IF NOT EXISTS idx_ab_contacts_book ON address_book_contacts (address_book_id);
    CREATE INDEX IF NOT EXISTS idx_ab_contacts_number ON address_book_contacts (number);
    CREATE INDEX IF NOT EXISTS idx_ab_contacts_name ON address_book_contacts (name);
  `);
} catch {}

// One-time migrations, tracked so they never re-run and override an operator's choice.
try {
  systemDb.exec(`CREATE TABLE IF NOT EXISTS applied_migrations (name TEXT PRIMARY KEY, applied_at DATETIME DEFAULT CURRENT_TIMESTAMP);`);
  const runOnce = (name: string, fn: () => void) => {
    if (systemDb.prepare('SELECT 1 FROM applied_migrations WHERE name = ?').get(name)) return;
    fn();
    systemDb.prepare('INSERT OR IGNORE INTO applied_migrations (name) VALUES (?)').run(name);
  };
  // Defensive auto-healing: ensure port 5080 is migrated to active SIP standard 5060
  runOnce('5080-to-5060', () => {
    systemDb.prepare("UPDATE server_config SET pbx_port = 5060 WHERE pbx_port = 5080").run();
    systemDb.prepare("UPDATE pbx_instances SET sip_port = 5060 WHERE sip_port = 5080").run();
  });
} catch (err: unknown) {
  console.warn('[SystemDB Migration] Notice running one-time migrations:', err);
}

// Generated placeholder names ("Extension 500") are not real user names and used to
// leak into the global address book. Reduce them to the extension number; a real
// name from the PBX will replace it on the next sync.
try {
  systemDb.prepare("UPDATE extensions SET display_name = extension WHERE display_name = '' OR display_name = ('Extension ' || extension)").run();
} catch {}

// No PBX core is created automatically: an empty list means the Global Settings
// (server_config) values are used until an administrator connects a core.
// Older releases seeded an untouched "default" core; remove that fake default.
try {
  const seeded = systemDb.prepare(`
    SELECT id FROM pbx_instances
    WHERE id = 'default'
      AND name = 'Primary Asterisk / FreePBX Core'
      AND COALESCE(host, '') = ''
      AND COALESCE(api_host, '') = ''
      AND COALESCE(api_user, '') = ''
      AND COALESCE(api_secret, '') = ''
  `).get() as { id: string } | undefined;
  if (seeded) {
    systemDb.prepare('DELETE FROM pbx_instances WHERE id = ?').run(seeded.id);
    console.log('[SystemDB Migration] Removed the unconfigured auto-seeded default PBX core.');
  }
} catch (err: unknown) {
  console.warn('[SystemDB Migration] Notice cleaning up the default PBX instance:', err);
}

// Generate default secure API key if not set
const cfgRow = systemDb.prepare('SELECT api_key FROM server_config WHERE id = 1').get() as { api_key: string | null } | undefined;
if (!cfgRow?.api_key) {
  const newKey = `ckm_live_${crypto.randomBytes(16).toString('hex')}`;
  systemDb.prepare('UPDATE server_config SET api_key = ? WHERE id = 1').run(newKey);
}

// Seed default superadmin if admin_users is empty
const adminUserCount = (systemDb.prepare('SELECT COUNT(*) as count FROM admin_users').get() as { count: number }).count;
if (adminUserCount === 0) {
  const initialUser = (ADMIN_USER || 'admin').trim();
  // resolveAdminPass() always yields a value; keep a random fallback so no fixed password can ever be seeded.
  const initialPass = ADMIN_PASS || crypto.randomBytes(18).toString('base64url');
  const { hash, salt } = hashPassword(initialPass);
  const allPermissions = JSON.stringify(['*']);

  systemDb.prepare(`
    INSERT INTO admin_users (username, password_hash, salt, display_name, role, permissions, is_active)
    VALUES (?, ?, ?, ?, 'superadmin', ?, 1)
  `).run(initialUser, hash, salt, 'System Administrator', allPermissions);
}

// Migrate plaintext credentials to AES-256-GCM at rest. 64-character web
// hashes are not blindly wiped here; PBX sync and admin provisioning flows
// detect/replace them because MSuite SIP rejects such values.
try {
  const allExts = systemDb.prepare('SELECT extension, sip_password FROM extensions').all() as { extension: string; sip_password: string }[];
  let migratedExtCount = 0;
  const updExtStmt = systemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?');
  systemDb.transaction(() => {
    for (const row of allExts) {
      const raw = String(row.sip_password || '').trim();
      if (!raw) continue;
      const plain = decryptSecret(raw);
      // Preserve stored values here; usability checks happen in PBX sync and PIN/provisioning flows.
      if (!isEncryptedSecret(raw)) {
        updExtStmt.run(encryptSecret(plain), row.extension);
        migratedExtCount++;
      }
    }

    // Encrypt pbx_instances.api_secret at rest
    const pbxRows = systemDb.prepare('SELECT id, api_secret FROM pbx_instances').all() as { id: string; api_secret: string }[];
    const updPbxStmt = systemDb.prepare('UPDATE pbx_instances SET api_secret = ? WHERE id = ?');
    for (const p of pbxRows) {
      const raw = String(p.api_secret || '').trim();
      if (raw && !isEncryptedSecret(raw)) {
        updPbxStmt.run(encryptSecret(raw), p.id);
      }
    }

    // Encrypt server_config.api_secret and smtp_pass at rest
    const cfgRow = systemDb.prepare('SELECT api_secret, smtp_pass FROM server_config WHERE id = 1').get() as { api_secret?: string; smtp_pass?: string } | undefined;
    if (cfgRow) {
      const rawApi = String(cfgRow.api_secret || '').trim();
      const rawSmtp = String(cfgRow.smtp_pass || '').trim();
      if ((rawApi && !isEncryptedSecret(rawApi)) || (rawSmtp && !isEncryptedSecret(rawSmtp))) {
        systemDb.prepare('UPDATE server_config SET api_secret = ?, smtp_pass = ? WHERE id = 1').run(
          rawApi ? encryptSecret(rawApi) : '',
          rawSmtp ? encryptSecret(rawSmtp) : ''
        );
      }
    }
    // Self-heal server_config <-> default pbx_instance API credentials if one is populated and the other is blank
    const scRow = systemDb.prepare('SELECT pbx_type, api_host, api_port, api_protocol, api_path, api_user, api_secret, verify_ssl FROM server_config WHERE id = 1').get() as Record<string, any> | undefined;
    const defInst = systemDb.prepare("SELECT id, pbx_type, api_host, api_port, api_protocol, api_path, api_user, api_secret, verify_ssl FROM pbx_instances WHERE id = 'default'").get() as Record<string, any> | undefined;
    if (scRow && defInst && scRow.api_user && scRow.api_secret && (!defInst.api_user || !defInst.api_secret)) {
      systemDb.prepare(`
        UPDATE pbx_instances
        SET pbx_type = ?, api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?, api_secret = ?, verify_ssl = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = 'default'
      `).run(scRow.pbx_type, scRow.api_host, scRow.api_port, scRow.api_protocol, scRow.api_path, scRow.api_user, scRow.api_secret, scRow.verify_ssl);
    }
  })();

  if (migratedExtCount > 0) {
    console.log(`[SystemDB Security] At-rest AES-256-GCM migration complete: ${migratedExtCount} extension secret(s) encrypted.`);
  }
} catch (err: unknown) {
  console.warn('[SystemDB Migration] Notice during at-rest credential encryption migration:', err);
}

// Harden legacy provisioning PINs: replace plaintext primary keys with a
// deterministic HMAC lookup value and keep the displayable PIN encrypted.
try {
  const legacyPins = systemDb
    .prepare("SELECT code, extension, claimed, expires_at, created_at, code_enc FROM softphone_pins WHERE (code_enc IS NULL OR code_enc = '') AND code GLOB '[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]'")
    .all() as { code: string; extension: string; claimed: number; expires_at: string | null; created_at: string | null; code_enc: string | null }[];

  if (legacyPins.length > 0) {
    const delStmt = systemDb.prepare('DELETE FROM softphone_pins WHERE code = ?');
    const insStmt = systemDb.prepare(`
      INSERT INTO softphone_pins (code, extension, claimed, expires_at, code_enc, created_at)
      VALUES (?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))
    `);
    systemDb.transaction(() => {
      for (const row of legacyPins) {
        if (!isPinCode(row.code)) continue;
        delStmt.run(row.code);
        insStmt.run(
          hashPinCode(normalizePinCode(row.code)),
          row.extension,
          row.claimed,
          row.expires_at,
          encryptPinCode(row.code),
          row.created_at
        );
      }
    })();
    console.log(`[SystemDB Security] Migrated ${legacyPins.length} plaintext provisioning PIN(s) to hashed storage.`);
  }
} catch (err: unknown) {
  console.warn('[SystemDB Migration] Notice during provisioning PIN hardening migration:', err);
}

export default systemDb;
