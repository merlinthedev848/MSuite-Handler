import net from 'net';
import http from 'http';
import https from 'https';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import systemDb, { logActivity } from '../database/systemDb';
import { openSqliteDatabase } from '../database/sqliteAdapter';
import { BACKUPS_DIR } from '../config';
import { ServerConfigRow, PbxInstanceRow } from '../types/models';
import { broadcastDeviceLog } from './telemetryStream';
import { encryptSecret, decryptSecret, isUsableSipSecret, isUsableSipSecretForExtension, isWebSha256Hash } from './credentialCrypto';
import { evaluateOfflineTransitions } from './alertService';

export interface PbxSyncConfig {
  pbxId?: string;
  type?: 'yeastar_api' | 'yeastar_ami' | 'asterisk_ami' | 'freepbx_ami' | 'grandstream_api';
  host: string;
  port: number;
  username: string;
  secret: string;
  protocol?: 'http' | 'https';
  apiPath?: string;
  verifySsl?: boolean;
}

// Backwards-compatible alias for existing callers
export type AmiConfig = PbxSyncConfig;

export interface SyncedExtension {  extension: string;
  displayName: string;
  username: string;
  password?: string;
  email?: string;
  status?: string;
  callerId?: string;
  registerName?: string;
  mobile?: string;
  maxRegistrations?: number;
  hasVoicemail?: number;
}

// Standard Asterisk Manager Interface port and the timeout budget for one AMI sync.
export const DEFAULT_AMI_PORT = 5038;
export const DEFAULT_REST_API_PORT = 8260;

/**
 * Resolves the SIP endpoint for an extension consistently: exact active PBX
 * core first, then the active default PBX core, then legacy server_config.
 */
export function resolvePbxEndpoint(pbxId?: string | null): { id: string; name: string; server: string; port: number; transport: string } {
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const targetId = String(pbxId || '').trim();
  try {
    if (targetId) {
      const exact = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ? AND is_active = 1').get(targetId) as PbxInstanceRow | undefined;
      if (exact && String(exact.host || '').trim()) {
        return {
          id: exact.id,
          name: exact.name,
          server: String(exact.host).trim(),
          port: Number(exact.sip_port) > 0 ? Number(exact.sip_port) : 5060,
          transport: String(exact.sip_transport || 'UDP').trim() || 'UDP'
        };
      }
    }
    const active = systemDb.prepare(`
      SELECT * FROM pbx_instances
      WHERE is_active = 1 AND COALESCE(host, '') != ''
      ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC
      LIMIT 1
    `).get() as PbxInstanceRow | undefined;
    if (active) {
      return {
        id: active.id,
        name: active.name,
        server: String(active.host).trim(),
        port: Number(active.sip_port) > 0 ? Number(active.sip_port) : 5060,
        transport: String(active.sip_transport || 'UDP').trim() || 'UDP'
      };
    }
  } catch {}
  return {
    id: targetId || 'default',
    name: 'Primary PBX Core',
    server: String(config?.pbx_server || '').trim(),
    port: Number(config?.pbx_port) > 0 ? Number(config?.pbx_port) : 5060,
    transport: String(config?.pbx_transport || 'UDP').trim() || 'UDP'
  };
}

/**
 * Recovers missing/invalid SIP secrets from local system.db backups. This
 * never touches the PBX; it only restores previously valid plaintext values
 * that were overwritten by older sync bugs when the current PBX API does not
 * expose a plaintext secret.
 */
function recoverSecretsFromLocalBackups(extensionList: string[]): Map<string, string> {
  const recovered = new Map<string, string>();
  const needed = new Set(extensionList.map((ext) => String(ext || '').trim()).filter(Boolean));
  if (needed.size === 0 || !fs.existsSync(BACKUPS_DIR)) return recovered;

  const backups = fs.readdirSync(BACKUPS_DIR)
    .filter((name) => /^system-\d{8}-\d{6}\.db$/.test(name))
    .map((name) => {
      const full = path.join(BACKUPS_DIR, name);
      try {
        return { full, mtimeMs: fs.statSync(full).mtimeMs };
      } catch {
        return null;
      }
    })
    .filter((entry): entry is { full: string; mtimeMs: number } => Boolean(entry))
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  for (const backup of backups) {
    if (needed.size === 0) break;
    let db: ReturnType<typeof openSqliteDatabase> | null = null;
    try {
      db = openSqliteDatabase(backup.full, { readonly: true });
      const rows = db.prepare('SELECT extension, sip_password FROM extensions').all() as Array<{ extension?: string; sip_password?: string }>;
      for (const row of rows) {
        const ext = String(row.extension || '').trim();
        if (!needed.has(ext)) continue;
        const plain = decryptSecret(String(row.sip_password || '')).trim();
        if (!isUsableSipSecretForExtension(plain, ext)) continue;
        recovered.set(ext, plain);
        needed.delete(ext);
      }
    } catch {
      // Skip unreadable/incompatible backup and try the next one
    } finally {
      try { db?.close(); } catch {}
    }
  }
  return recovered;
}
const AMI_TIMEOUT_MS = 20000;
// Ports served by the Yeastar REST API / web stack. They never speak AMI, so an
// AMI engine pointed at one of them connects and then times out waiting for a banner.
const REST_API_PORTS = new Set([443, 8088, 8260]);

/** Every engine except the Yeastar REST API is spoken over the Asterisk Manager Interface. */
export function isAmiPbxType(type?: string | null): boolean {
  return String(type || '').trim() !== 'yeastar_api';
}

/**
 * Picks the port used to reach a PBX for the selected engine.
 * An explicit port wins, then the port saved for the same engine, then the
 * engine default. A port that belongs to the other engine (for example a REST
 * port saved for an AMI engine) is never used.
 */
export function resolvePbxSyncPort(
  type?: string | null,
  explicitPort?: number | string | null,
  saved?: { type?: string | null; port?: number | string | null }
): number {
  const ami = isAmiPbxType(type);
  const belongsToOtherEngine = (port: number): boolean =>
    ami ? REST_API_PORTS.has(port) : port === DEFAULT_AMI_PORT;

  const toPort = (value: unknown): number => {
    const parsed = parseInt(String(value ?? '').trim(), 10);
    return Number.isFinite(parsed) && parsed > 0 && parsed <= 65535 ? parsed : 0;
  };

  const candidates = [toPort(explicitPort)];
  if (saved && String(saved.type || '').trim() === String(type || '').trim()) {
    candidates.push(toPort(saved.port));
  }
  for (const port of candidates) {
    if (port && !belongsToOtherEngine(port)) return port;
  }
  return ami ? DEFAULT_AMI_PORT : DEFAULT_REST_API_PORT;
}

/** Extensions an administrator deleted on purpose; PBX syncs must not recreate them. */
export function filterIgnoredExtensions(exts: SyncedExtension[]): SyncedExtension[] {
  try {
    const rows = systemDb.prepare('SELECT extension FROM ignored_extensions').all() as { extension: string }[];
    if (rows.length === 0) return exts;
    const ignored = new Set(rows.map(r => String(r.extension).trim()));
    return exts.filter(ext => !ignored.has(ext.extension));
  } catch {
    return exts;
  }
}

/**
 * Universal PBX Extension Synchronization Dispatcher
 */
export async function syncExtensionsFromPbx(
  config: PbxSyncConfig
): Promise<{ success: boolean; count: number; message: string }> {
  const pbxType = config.type || (config.port === 5038 ? 'asterisk_ami' : 'yeastar_api');
  broadcastDeviceLog('PBX', 'INFO', `PBX extension sync triggered for ${config.host}:${config.port} (${pbxType})`, {
    deviceIdentifier: config.host,
    metadata: { pbxType, port: config.port }
  });

  if (pbxType === 'yeastar_api') {
    return syncExtensionsFromYeastarApi(config);
  }

  // Asterisk AMI / Yeastar AMI
  return syncExtensionsFromAsterisk(config);
}

/**
 * Helper to make HTTP/HTTPS JSON requests to PBX APIs (supports self-signed SSL)
 */
function pbxHttpRequest(
  protocol: string,
  host: string,
  port: number,
  path: string,
  method: string,
  payload?: unknown,
  token?: string,
  verifySsl: boolean = false,
  timeoutMs: number = 6000,
  tokenParam: string = 'token'
): Promise<Record<string, any>> {
  return new Promise((resolve, reject) => {
    const isHttps = protocol === 'https';
    const lib = isHttps ? https : http;
    const bodyStr = payload ? JSON.stringify(payload) : '';

    let urlPath = path;
    if (token) {
      urlPath += (urlPath.includes('?') ? '&' : '?') + `${encodeURIComponent(tokenParam)}=` + encodeURIComponent(token);
    }

    const options: https.RequestOptions = {
      hostname: host,
      port: port,
      path: urlPath,
      method: method,
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'OpenAPI',
        'Host': host,
        ...(token ? { 'token': token, 'Authorization': `Bearer ${token}`, ...(tokenParam !== 'token' ? { access_token: token } : {}) } : {}),
        ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {})
      },
      timeout: timeoutMs,
      rejectUnauthorized: verifySsl,
      ...(isHttps ? {
        ciphers: 'DEFAULT:@SECLEVEL=1:ALL',
        minVersion: 'TLSv1'
      } : {})
    };

    const req = lib.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const parsed = JSON.parse(data);
          resolve(parsed);
        } catch {
          resolve({ raw: data, status: 'Error', error: 'Invalid response from PBX: ' + data.substring(0, 160) });
        }
      });
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Connection to PBX at ${host}:${port} timed out after ${Math.round(timeoutMs / 1000)}s.`));
    });

    if (bodyStr) {
      req.write(bodyStr);
    }
    req.end();
  });
}

export interface PbxDirectoryContact {
  externalId?: string;
  name: string;
  number: string;
  extension?: string;
  mobile?: string;
  email?: string;
  company?: string;
  department?: string;
  notes?: string;
}

function firstNonEmptyString(...values: unknown[]): string {
  for (const value of values) {
    if (value === undefined || value === null) continue;
    const text = String(value).trim();
    if (text) return text;
  }
  return '';
}

function parsePbxDirectoryContacts(payload: unknown): PbxDirectoryContact[] {
  const collectItems = (value: unknown): unknown[] => {
    if (Array.isArray(value)) return value;
    if (!value || typeof value !== 'object') return [];
    const obj = value as Record<string, unknown>;
    for (const key of ['contacts', 'contact', 'companycontacts', 'company_contacts', 'phonebook', 'phonebooks', 'contactlist', 'contact_list', 'data', 'list', 'items', 'extinfos', 'result']) {
      const candidate = obj[key];
      if (Array.isArray(candidate)) return candidate;
      if (candidate && typeof candidate === 'object') {
        const nested = collectItems(candidate);
        if (nested.length > 0) return nested;
      }
    }
    return [];
  };

  const items = collectItems(payload);
  const contacts: PbxDirectoryContact[] = [];
  const seenNumbers = new Set<string>();
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const firstName = firstNonEmptyString(obj.firstname, obj.first_name, obj.givenname);
    const lastName = firstNonEmptyString(obj.lastname, obj.last_name, obj.surname);
    const name = firstNonEmptyString(
      obj.name,
      obj.fullname,
      obj.full_name,
      obj.displayname,
      obj.display_name,
      `${firstName} ${lastName}`.trim(),
      obj.username,
      obj.callerid,
      obj.title
    );
    const number = firstNonEmptyString(
      obj.number,
      obj.phone,
      obj.phonenumber,
      obj.phone_number,
      obj.telephone,
      obj.businessnum,
      obj.businessnum2,
      obj.business_num,
      obj.mobile,
      obj.mobile2,
      obj.cell,
      obj.homenum,
      obj.homenum2,
      obj.othernum,
      obj.office,
      obj.work,
      obj.extension,
      obj.extnumber,
      obj.ext
    );
    if (!name && !number) continue;
    const finalNumber = number || name;
    const dedupeKey = finalNumber.toLowerCase();
    if (seenNumbers.has(dedupeKey)) continue;
    seenNumbers.add(dedupeKey);
    const extension = firstNonEmptyString(
      obj.extension,
      obj.extnumber,
      /^\d{2,10}$/.test(finalNumber) ? finalNumber : ''
    );
    contacts.push({
      externalId: firstNonEmptyString(obj.id, obj.uid, obj.contactid, obj.contact_id, obj.uuid),
      name: name || finalNumber,
      number: finalNumber,
      extension,
      mobile: firstNonEmptyString(obj.mobile, obj.cell, obj.mobilephone, obj.mobile_phone),
      email: firstNonEmptyString(obj.email, obj.mail, obj.emailaddress, obj.email_address),
      company: firstNonEmptyString(obj.company, obj.companyname, obj.company_name, obj.organization),
      department: firstNonEmptyString(obj.department, obj.dept, obj.group, obj.groupname, obj.group_name),
      notes: firstNonEmptyString(obj.notes, obj.note, obj.memo, obj.remark, obj.description)
    });
  }
  return contacts;
}

/**
 * Read-only pull of PBX directory contacts. Tries the common Yeastar S-Series
 * and OpenAPI read endpoints and uses the first one that returns contacts.
 * Never writes to the PBX.
 */
async function pullYeastarDirectoryContacts(params: {
  basePath: string;
  host: string;
  port: number;
  protocol: string;
  verifySsl: boolean;
  token: string;
}): Promise<{ contacts: PbxDirectoryContact[]; source: string }> {
  const candidates: Array<{ method: 'POST' | 'GET'; path: string; body?: unknown }> = [
    { method: 'POST', path: `${params.basePath}/companycontacts/query`, body: { id: 'all' } },
    { method: 'POST', path: '/api/v1.1.0/companycontacts/query', body: {} },
    { method: 'POST', path: `${params.basePath}/phonebook/query`, body: {} },
    { method: 'POST', path: `${params.basePath}/phonebook/list`, body: {} },
    { method: 'POST', path: `${params.basePath}/contact/query`, body: {} },
    { method: 'POST', path: `${params.basePath}/contact/list`, body: {} },
    { method: 'GET', path: '/openapi/v1.0/phonebook/list' },
    { method: 'GET', path: '/openapi/v1.0/contacts' }
  ];
  for (const candidate of candidates) {
    try {
      const res = await pbxHttpRequest(
        params.protocol,
        params.host,
        params.port,
        candidate.path,
        candidate.method,
        candidate.body,
        params.token,
        params.verifySsl,
        2500
      );
      if (!res || res.status === 'Error' || res.error) continue;
      const contacts = parsePbxDirectoryContacts(res);
      if (contacts.length > 0) {
        return { contacts, source: candidate.path };
      }
    } catch {
      // Unsupported endpoint / firmware: try the next read-only endpoint
    }
  }
  return { contacts: [], source: '' };
}

function storePbxDirectoryContacts(pbxId: string, contacts: PbxDirectoryContact[]): void {
  if (contacts.length === 0) return;
  const storeTx = systemDb.transaction((rows: PbxDirectoryContact[]) => {
    systemDb.prepare('DELETE FROM pbx_directory_contacts WHERE pbx_id = ?').run(pbxId);
    const stmt = systemDb.prepare(`
      INSERT INTO pbx_directory_contacts (pbx_id, external_id, name, number, extension, mobile, email, company, department, notes, synced_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
      ON CONFLICT(pbx_id, number) DO UPDATE SET
        external_id = excluded.external_id,
        name = excluded.name,
        extension = excluded.extension,
        mobile = excluded.mobile,
        email = excluded.email,
        company = excluded.company,
        department = excluded.department,
        notes = excluded.notes,
        synced_at = CURRENT_TIMESTAMP
    `);
    for (const contact of rows) {
      stmt.run(
        pbxId,
        contact.externalId || '',
        contact.name,
        contact.number,
        contact.extension || '',
        contact.mobile || '',
        contact.email || '',
        contact.company || '',
        contact.department || '',
        contact.notes || ''
      );
    }
  });
  storeTx(contacts);
}

/**
 * Yeastar S-Series / P-Series REST API Sync (API v2.0.0 / OpenAPI)
 */
export async function syncExtensionsFromYeastarApi(
  config: PbxSyncConfig
): Promise<{ success: boolean; count: number; message: string }> {
  const syncStartedAt = Date.now();
  const host = config.host.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  const protocol = config.protocol || (config.port === 8088 ? 'http' : 'https');
  const port = config.port || 8088;
  const rawPath = config.apiPath ? config.apiPath.trim() : 'api/v2.0.0';
  const basePath = '/' + rawPath.replace(/^\/+|\/+$/g, '');
  const verifySsl = Boolean(config.verifySsl);

  // Yeastar requires MD5 of password (in lowercase); defensively decrypt if an enc:v1: blob was passed
  let pw = decryptSecret(config.secret || '').trim();
  if (!/^[a-f0-9]{32}$/i.test(pw)) {
    pw = crypto.createHash('md5').update(pw).digest('hex').toLowerCase();
  } else {
    pw = pw.toLowerCase();
  }

  // 1. Authenticate with Yeastar API with fast 4s probe timeout (eliminates 15-30s fallback stalls)
  let loginRes: Record<string, any> | undefined;
  let activeProto = protocol;
  let activePort = port;

  const candidatePorts = [port];
  if (port === 8260) candidatePorts.push(8088, 443);
  else if (port === 8088) candidatePorts.push(8260, 443);
  else if (port === 443) candidatePorts.push(8088, 8260);

  let lastErr: Error | unknown = null;
  for (const p of candidatePorts) {
    try {
      loginRes = await pbxHttpRequest(activeProto, host, p, `${basePath}/login`, 'POST', {
        username: config.username,
        password: pw,
        version: '2.0.0'
      }, undefined, verifySsl, 4000);
      activePort = p;
      lastErr = null;
      break;
    } catch (err: unknown) {
      lastErr = err;
      if (activeProto === 'https') {
        try {
          loginRes = await pbxHttpRequest('http', host, p, `${basePath}/login`, 'POST', {
            username: config.username,
            password: pw,
            version: '2.0.0'
          }, undefined, verifySsl, 4000);
          activeProto = 'http';
          activePort = p;
          lastErr = null;
          break;
        } catch {}
      }
    }
  }

  // Check login status
  if (!loginRes || (loginRes.status !== 'Success' && !loginRes.token)) {
    if (lastErr) {
      return { success: false, count: 0, message: `Failed to connect to Yeastar API at ${host}:${activePort}: ${lastErr instanceof Error ? lastErr.message : String(lastErr)}` };
    }
    const errMsg = loginRes?.error || loginRes?.message || loginRes?.errmsg || loginRes?.raw || 'Invalid username or password.';
    return { success: false, count: 0, message: `Yeastar API login failed on ${host}:${activePort}: ${errMsg}` };
  }

  const token = loginRes.token;
  const rawConfigSecret = decryptSecret(config.secret || '').trim();
  let openApiOAuthToken: string | null | undefined = undefined;
  let k2V1ExtensionMapPromise: Promise<Map<string, Record<string, any>>> | null = null;
  const getK2V1ExtensionMap = (): Promise<Map<string, Record<string, any>>> => {
    if (!k2V1ExtensionMapPromise) {
      k2V1ExtensionMapPromise = (async () => {
        const map = new Map<string, Record<string, any>>();
        if (basePath === '/api/v1.1.0') return map;
        const fetchAll = async (authToken: string): Promise<Record<string, any>[]> => {
          const res = await pbxHttpRequest(activeProto, host, activePort, '/api/v1.1.0/extension/query', 'POST', {}, authToken, verifySsl, 3500);
          const list = res?.extinfos || res?.extlist || res?.data;
          return Array.isArray(list) ? list : [];
        };
        let list: Record<string, any>[] = [];
        try { list = await fetchAll(token); } catch {}
        if (list.length === 0) {
          try {
            const v1Login = await pbxHttpRequest(activeProto, host, activePort, '/api/v1.1.0/login', 'POST', {
              username: String(config.username || '').trim(),
              password: pw,
              port: '8260',
              version: '2.0.0'
            }, undefined, verifySsl, 3500);
            if (v1Login?.token) list = await fetchAll(String(v1Login.token));
          } catch {}
        }
        for (const item of list) {
          const ext = String(item.extnumber || item.number || item.extid || item.extension || '').trim();
          if (ext) map.set(ext, item);
        }
        return map;
      })();
    }
    return k2V1ExtensionMapPromise;
  };
  const getOpenApiOAuthToken = async (): Promise<string> => {
    if (openApiOAuthToken !== undefined) return openApiOAuthToken || '';
    try {
      const res = await pbxHttpRequest(
        activeProto,
        host,
        activePort,
        '/openapi/v1.0/get_token',
        'POST',
        { username: String(config.username || '').trim(), password: rawConfigSecret },
        undefined,
        verifySsl,
        3500
      );
      if (res && (res.access_token || res.errcode === 0 || res.status === 'Success')) {
        openApiOAuthToken = String(res.access_token || res.token || '');
        return openApiOAuthToken;
      }
    } catch {}
    openApiOAuthToken = null;
    return '';
  };

  // 2. Fetch Extension List
  // Yeastar S-Series uses {} or { extid: '' } to return all extensions with full details.
  // Yeastar P-Series uses { number: 'all' } or OpenAPI v1.0.
  let extlist: Record<string, any>[] = [];
  // K2 API v2 documents `number` as required, and `all` returns every
  // extension's full settings, so ask for all first.
  try {
    const queryAll = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/query`, 'POST', { number: 'all' }, token, verifySsl);
    extlist = queryAll?.extinfos || queryAll?.extlist || queryAll?.data || [];
  } catch {
    // fallback
  }

  // Fallback 1: extension/query with an empty body (S-Series)
  if (extlist.length === 0) {
    try {
      const queryRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/query`, 'POST', {}, token, verifySsl);
      if (queryRes && Array.isArray(queryRes.extinfos) && queryRes.extinfos.length > 0) {
        extlist = queryRes.extinfos;
      } else if (queryRes && Array.isArray(queryRes.extlist) && queryRes.extlist.length > 0) {
        extlist = queryRes.extlist;
      } else if (queryRes && Array.isArray(queryRes.data) && queryRes.data.length > 0) {
        extlist = queryRes.data;
      }
    } catch {
      // fallback
    }
  }

  // Fallback 2: extension/list
  if (extlist.length === 0) {
    try {
      const listRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/list`, 'POST', {}, token, verifySsl);
      extlist = listRes?.extlist || listRes?.extinfos || listRes?.data || [];
    } catch {
      // fallback
    }
  }

  // Fallback 3: OpenAPI v1 extensions endpoint
  if (extlist.length === 0) {
    try {
      const v1Res = await pbxHttpRequest(activeProto, host, activePort, '/api/v1.0/extensions', 'GET', undefined, token, verifySsl);
      extlist = v1Res?.data || v1Res?.extensions || [];
    } catch {
      // ignore
    }
  }

  if (!Array.isArray(extlist) || extlist.length === 0) {
    return { success: true, count: 0, message: 'Connected to Yeastar PBX via REST API, but no extensions were returned.' };
  }

  // Helper to sanitize SIP secret: usable plaintext secrets only. 64-char
  // SHA-256 values are Yeastar web-portal hashes that MSuite SIP rejects.
  const cleanAndDecode = (val: string): string => {
    const trimmed = (val || '').trim();
    if (!trimmed) return '';
    // Only Base64-decode if explicitly padded with '=' and decodes cleanly to printable ASCII
    if (/^[A-Za-z0-9+/]+=+$/.test(trimmed) && trimmed.length % 4 === 0 && trimmed.length >= 8 && trimmed.length <= 64) {
      try {
        const dec = Buffer.from(trimmed, 'base64').toString('utf8');
        if (/^[\x20-\x7E]+$/.test(dec) && dec !== trimmed) {
          return dec;
        }
      } catch {}
    }
    return trimmed;
  };

  const extractSipPassword = (obj: Record<string, any> | null | undefined, disallowedValues: Set<string> = new Set(), depth = 0): string => {
    if (!obj || typeof obj !== 'object' || depth > 3) return '';
    if (Array.isArray(obj)) {
      for (const item of obj.slice(0, 5)) {
        const found = extractSipPassword(item, disallowedValues, depth + 1);
        if (found) return found;
      }
      return '';
    }
    // Prefer registration/SIP-specific keys over generic web `password` fields,
    // and scan case-insensitively so camelCase keys (regPassword, etc.) work too.
    const keyScore = (key: string): number => {
      const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (!normalized) return -1;
      if (normalized.includes('user') || normalized.includes('voicemail') || normalized.startsWith('vm') || normalized.includes('login') || normalized.includes('portal') || normalized.includes('account')) return -1;
      if (/((?:reg|register|registration|sip|auth).*(?:pass|pwd|secret))|((?:pass|pwd|secret).*(?:reg|register|registration|sip|auth))/.test(normalized)) return 3;
      if (normalized === 'secret' || normalized.endsWith('secret')) return 2;
      if (normalized === 'password' || normalized === 'passwd' || normalized === 'pass' || normalized === 'pwd') return 1;
      if (normalized.includes('password') || normalized.includes('passwd')) return 1;
      return -1;
    };
    const candidates = Object.entries(obj)
      .filter(([, value]) => typeof value === 'string' || typeof value === 'number')
      .map(([key, value]) => ({ key, value: String(value), score: keyScore(key) }))
      .filter((entry) => entry.score >= 0)
      .sort((a, b) => b.score - a.score);
    for (const candidate of candidates) {
      const cleaned = cleanAndDecode(candidate.value);
      if (!isUsableSipSecret(cleaned)) continue;
      if (disallowedValues.has(cleaned.toLowerCase())) continue;
      return cleaned;
    }
    for (const [key, value] of Object.entries(obj)) {
      if (!value || typeof value !== 'object') continue;
      if (!['data', 'extinfo', 'extension', 'result', 'info', 'credentials', 'record', 'details', 'rows', 'items', 'list'].includes(key.toLowerCase())) continue;
      const found = extractSipPassword(value, disallowedValues, depth + 1);
      if (found) return found;
    }
    return '';
  };

  // True when the PBX returned any password-shaped field for this object - even a
  // hash we cannot use. It means the extension already HAS a SIP password.
  const hasPbxPasswordField = (obj: Record<string, any> | null | undefined): boolean => {
    if (!obj || typeof obj !== 'object') return false;
    for (const [key, value] of Object.entries(obj)) {
      if (typeof value !== 'string' && typeof value !== 'number') continue;
      const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (!/(pass|pwd|secret)/.test(normalized)) continue;
      if (normalized.includes('user') || normalized.includes('portal') || normalized.includes('login')) continue;
      const text = String(value).trim();
      if (text && !/^<.*>$/.test(text)) return true;
    }
    return false;
  };

  if (extlist.length > 0) {
    const sample = extlist[0];
    const keySummary = Object.entries(sample).map(([k, v]) => {
      const s = String(v ?? '');
      const isHex64 = s.length === 64 && /^[a-f0-9]{64}$/i.test(s);
      return `${k}(${isHex64 ? '64-hex' : `len=${s.length}`})`;
    }).join(', ');
    broadcastDeviceLog('PBX', 'INFO', `[PBX Sync Schema] Bulk sample keys: ${keySummary}`, { deviceIdentifier: host });
  }

  // Load existing encrypted secrets from system.db in one fast query so we never waste HTTP calls
  // re-probing extensions that already have valid encrypted secrets stored locally.
  const existingSecretsMap = new Map<string, string>();
  const persistedHashExtensions = new Set<string>();
  const existingRows = systemDb.prepare('SELECT extension, sip_password FROM extensions').all() as { extension: string; sip_password: string }[];
  for (const r of existingRows) {
    const plain = decryptSecret(r.sip_password || '').trim();
    if (isUsableSipSecretForExtension(plain, r.extension)) {
      existingSecretsMap.set(r.extension, plain);
    } else if (isWebSha256Hash(plain) || (plain && plain.toLowerCase() === String(r.extension).trim().toLowerCase())) {
      // Invalid persisted value (web hash or extension-number placeholder) to clear/replace.
      persistedHashExtensions.add(r.extension);
    }
  }

  // Probe per-extension plaintext endpoints AT MOST ONCE (prevents 171 sequential HTTP calls / 45s delay!)
  let singleQueryChecked = false;
  let singleQuerySupportsPlaintext = false;
  let openApiGetPassChecked = false;
  let openApiGetPassSupported = false;

  // Extensions for which the PBX returned ANY password-shaped value (usable or hash).
  // Those already have a SIP password and must never be rotated.
  const pbxHasSecret = new Set<string>();

  let extensions: SyncedExtension[] = [];
  for (const item of extlist) {
    const extNumber = String(item.number || item.extnumber || item.extid || item.extension || '').trim();
    if (!extNumber || !/^\d{2,10}$/.test(extNumber)) continue;

    const disallowedSecretValues = new Set<string>();
    for (const value of [
      extNumber,
      item.number,
      item.extnumber,
      item.extid,
      item.extension,
      item.registername,
      item.register_name,
      item.auth_name,
      item.authname,
      item.callerid
    ]) {
      const normalized = String(value || '').trim().toLowerCase();
      if (normalized) disallowedSecretValues.add(normalized);
    }

    const displayName = String(item.displayname || item.display_name || item.fullname || item.full_name || item.username || item.name || item.callerid || extNumber).trim();

    // 1. K2 registerpassword is the SIP registration credential. Prefer that
    //    exact field, then fall back to other plaintext secret-shaped fields.
    let sipPassword = '';
    const explicitRegisterPassword = cleanAndDecode(String((item as Record<string, any>).registerpassword ?? (item as Record<string, any>).register_password ?? ''));
    if (isUsableSipSecretForExtension(explicitRegisterPassword, extNumber) && !disallowedSecretValues.has(explicitRegisterPassword.toLowerCase())) {
      sipPassword = explicitRegisterPassword;
    }
    if (!sipPassword) {
      sipPassword = extractSipPassword(item, disallowedSecretValues);
    }
    if (!sipPassword) {
      const v1Items = await getK2V1ExtensionMap();
      const v1Item = v1Items.get(extNumber);
      if (v1Item) {
        const v1RegisterPassword = cleanAndDecode(String((v1Item as Record<string, any>).registerpassword ?? (v1Item as Record<string, any>).register_password ?? ''));
        if (isUsableSipSecretForExtension(v1RegisterPassword, extNumber) && !disallowedSecretValues.has(v1RegisterPassword.toLowerCase())) {
          sipPassword = v1RegisterPassword;
        }
      }
    }

    // 2. If bulk response didn't include a usable plaintext password (or only
    //    a 64-hex web hash), probe single-extension endpoints for every
    //    extension consistently. Existing valid secrets are preserved if the
    //    PBX does not expose a replacement.
    if (!sipPassword) {
      if (!singleQueryChecked || singleQuerySupportsPlaintext) {
        singleQueryChecked = true;
        for (const payload of [{ number: extNumber }, { extid: extNumber }]) {
          try {
            const singleQuery = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/query`, 'POST', payload, token, verifySsl, 3500);
            const singleInfo = (singleQuery?.extinfos && singleQuery.extinfos[0]) || (singleQuery?.data && singleQuery.data[0]) || singleQuery?.extinfo || singleQuery?.extension || singleQuery;
            if (singleInfo && typeof singleInfo === 'object' && singleQuery?.status !== 'Error' && !singleQuery?.error) {
              // The endpoint answered with extension data; keep using it for
              // other extensions even if this one only returned a web hash.
              singleQuerySupportsPlaintext = true;
              if (hasPbxPasswordField(singleInfo)) pbxHasSecret.add(extNumber);
              const cand = extractSipPassword(singleInfo, disallowedSecretValues);
              if (isUsableSipSecretForExtension(cand, extNumber) && !disallowedSecretValues.has(cand.toLowerCase())) {
                sipPassword = cand;
              }
              break;
            }
          } catch {}
        }
      }

      if (!sipPassword && (!openApiGetPassChecked || openApiGetPassSupported)) {
        openApiGetPassChecked = true;
        const passwordRequests: Array<{ method: 'GET' | 'POST'; path: string; body?: unknown }> = [
          { method: 'GET', path: `/openapi/v1.0/extension/getpassword?id=${encodeURIComponent(extNumber)}&type=reg_password` },
          { method: 'GET', path: `/openapi/v1.0/extension/getpassword?id=${encodeURIComponent(extNumber)}&type=register_password` },
          { method: 'POST', path: '/openapi/v1.0/extension/getpassword', body: { id: extNumber, type: 'reg_password' } }
        ];
        const tryPasswordRequests = async (authToken: string, tokenParam: string): Promise<void> => {
          for (const pwReq of passwordRequests) {
            if (sipPassword) break;
            try {
              const pwRes = await pbxHttpRequest(activeProto, host, activePort, pwReq.path, pwReq.method, pwReq.body, authToken, verifySsl, 3500, tokenParam);
              if (pwRes && (pwRes.password !== undefined || pwRes.secret !== undefined || pwRes.status === 'Success' || pwRes.errcode === 0 || pwRes.access_token !== undefined)) {
                openApiGetPassSupported = true;
                if (hasPbxPasswordField(pwRes)) pbxHasSecret.add(extNumber);
                const cand = extractSipPassword(pwRes, disallowedSecretValues);
                if (isUsableSipSecretForExtension(cand, extNumber) && !disallowedSecretValues.has(cand.toLowerCase())) {
                  sipPassword = cand;
                  break;
                }
              }
            } catch {}
          }
        };
        // First try the legacy API v2 token, then the P-Series OpenAPI access token.
        await tryPasswordRequests(token, 'token');
        if (!sipPassword) {
          const oauth = await getOpenApiOAuthToken();
          if (oauth) await tryPasswordRequests(oauth, 'access_token');
        }
      }
    }

    const email = String(item.email || item.useremail || item.user_email || item.mail || item.mailbox || '').trim();
    const callerId = String(item.callerid || extNumber).trim();
    const registerName = String(item.registername || extNumber).trim();
    const mobile = String(item.mobile || item.moblie || '').trim();
    const pbxStatus = String(item.status || '').trim();
    const maxRegs = parseInt(String(item.maxregistrations || '1'), 10) || 1;
    const hasVm = String(item.hasvoicemail || '').toLowerCase() === 'on' || String(item.hasvoicemail || '') === '1' ? 1 : 0;

    if (sipPassword || hasPbxPasswordField(item)) pbxHasSecret.add(extNumber);

    extensions.push({
      extension: extNumber,
      username: registerName || extNumber,
      displayName: displayName,
      password: sipPassword,
      email: email,
      status: pbxStatus,
      callerId,
      registerName,
      mobile,
      maxRegistrations: maxRegs,
      hasVoicemail: hasVm
    });
  }

  // Extensions deleted by an administrator stay deleted until they are re-added.
  extensions = filterIgnoredExtensions(extensions);

  if (extensions.length === 0) {
    return { success: true, count: 0, message: 'Connected to Yeastar PBX, but 0 valid extension numbers could be parsed.' };
  }

  // 3. Automatic provisioning, safely: only extensions for which the PBX returned NO
  //    password field at all get a generated secret. If the PBX returned any password
  //    value for an extension (even a hash we cannot read), it HAS one and is never
  //    touched - rotating it would disconnect the registered phones.
  //    If the API returned no password fields for ANY extension, it simply does not
  //    expose passwords and nothing is written.
  let autoProvisionedCount = 0;
  const provablyPasswordless = pbxHasSecret.size > 0
    ? extensions.filter(ext => !ext.password && !existingSecretsMap.has(ext.extension) && !pbxHasSecret.has(ext.extension))
    : [];
  if (provablyPasswordless.length > 0) {
    const updStmt = systemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?');
    let consecutiveFailures = 0;
    for (const ext of provablyPasswordless) {
      if (consecutiveFailures >= 5) break;
      const generated = crypto.randomBytes(12).toString('base64url');
      let ok = false;
      try {
        const updRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/update`, 'POST', { number: ext.extension, registerpassword: generated }, token, verifySsl, 4000);
        if (updRes && (updRes.status === 'Success' || updRes.errcode === 0)) {
          ext.password = generated;
          autoProvisionedCount++;
          consecutiveFailures = 0;
          ok = true;
          try { updStmt.run(encryptSecret(generated), ext.extension); } catch {}
        }
      } catch {}
      if (!ok) consecutiveFailures++;
    }
    if (autoProvisionedCount > 0) {
      try { await pbxHttpRequest(activeProto, host, activePort, `${basePath}/system/apply`, 'POST', {}, token, verifySsl, 6000); } catch {}
      broadcastDeviceLog('PBX', 'SUCCESS', `[Auto-Secret] Set ${autoProvisionedCount} SIP secret(s) for extension(s) that had none on the PBX (all existing passwords untouched).`, { deviceIdentifier: host });
    }
  }

  // 4. Insert or update extension metadata in system.db, preserving existing encrypted secrets.
  const pbxId = config.pbxId || 'default';
  let repairedHashCount = 0;
  let clearedHashCount = 0;
  let recoveredBackupCount = 0;
  const backupRecovery = recoverSecretsFromLocalBackups(
    extensions
      .filter(ext => !isUsableSipSecretForExtension(ext.password || '', ext.extension) && !existingSecretsMap.has(ext.extension))
      .map(ext => ext.extension)
  );
  const syncTx = systemDb.transaction((exts: SyncedExtension[]) => {
    const getCurrentStmt = systemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?');
    const stmt = systemDb.prepare(`
      INSERT INTO extensions (
        extension, sip_username, sip_password, display_name, email, pbx_id,
        caller_id, register_name, mobile, pbx_status, max_registrations, has_voicemail
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(extension) DO UPDATE SET
        sip_username = excluded.sip_username,
        display_name = CASE
          WHEN excluded.display_name = '' OR excluded.display_name = excluded.extension OR excluded.display_name = ('Extension ' || excluded.extension)
          THEN extensions.display_name
          ELSE excluded.display_name END,
        email = CASE WHEN excluded.email != '' THEN excluded.email ELSE extensions.email END,
        sip_password = excluded.sip_password,
        pbx_id = excluded.pbx_id,
        caller_id = excluded.caller_id,
        register_name = excluded.register_name,
        mobile = CASE WHEN excluded.mobile != '' THEN excluded.mobile ELSE extensions.mobile END,
        pbx_status = excluded.pbx_status,
        max_registrations = excluded.max_registrations,
        has_voicemail = excluded.has_voicemail
    `);
    for (const ext of exts) {
      const existingPlain = existingSecretsMap.get(ext.extension) || '';
      const backupPlain = !existingPlain ? (backupRecovery.get(ext.extension) || '') : '';
      const incomingPlain = String(ext.password || '').trim();
      const hasValidIncoming = isUsableSipSecretForExtension(incomingPlain, ext.extension);
      // Never let an unusable PBX value (for example Yeastar's 64-hex API value)
      // shadow a valid secret already stored locally or recovered from backup.
      const recoveredPlain = hasValidIncoming ? incomingPlain : (existingPlain || backupPlain);

      let finalStoredSecret = isUsableSipSecretForExtension(recoveredPlain, ext.extension)
        ? encryptSecret(recoveredPlain)
        : '';

      // Never wipe a secret that is valid right now (for example one written by a
      // concurrent sync after this sync took its snapshot): decide from the current row.
      if (!finalStoredSecret) {
        const currentRow = getCurrentStmt.get(ext.extension) as { sip_password?: string } | undefined;
        const currentStored = String(currentRow?.sip_password || '');
        if (currentStored && isUsableSipSecretForExtension(decryptSecret(currentStored), ext.extension)) {
          finalStoredSecret = currentStored;
        }
      }

      if (!hasValidIncoming && !existingPlain && backupPlain && isUsableSipSecretForExtension(backupPlain, ext.extension)) {
        recoveredBackupCount++;
      }

      if (persistedHashExtensions.has(ext.extension)) {
        if (hasValidIncoming) repairedHashCount++;
        else if (finalStoredSecret === '') clearedHashCount++;
      }

      stmt.run(
        ext.extension,
        ext.username,
        finalStoredSecret,
        ext.displayName,
        ext.email || '',
        pbxId,
        ext.callerId || ext.extension,
        ext.registerName || ext.extension,
        ext.mobile || '',
        ext.status || '',
        ext.maxRegistrations ?? 1,
        ext.hasVoicemail ?? 0
      );
    }
  });

  syncTx(extensions);

  // Read-only PBX directory contacts pull (never writes to the PBX).
  let syncedContacts = 0;
  try {
    const pulledContacts = await pullYeastarDirectoryContacts({
      basePath,
      host,
      port: activePort,
      protocol: activeProto,
      verifySsl,
      token
    });
    if (pulledContacts.contacts.length > 0) {
      storePbxDirectoryContacts(pbxId, pulledContacts.contacts);
      syncedContacts = pulledContacts.contacts.length;
    }
  } catch {
    // Directory endpoint unsupported/unavailable: keep existing cached contacts
  }

  // Trigger non-blocking offline transition alerting for MSP monitoring
  try {
    const customerMap = new Map<string, string>();
    const custRows = systemDb.prepare('SELECT extension, customer_name FROM extensions').all() as { extension: string; customer_name?: string }[];
    for (const r of custRows) customerMap.set(r.extension, r.customer_name || '');
    evaluateOfflineTransitions(extensions.map(e => ({
      extension: e.extension,
      displayName: e.displayName,
      customerName: customerMap.get(e.extension) || '',
      pbxStatus: e.status || ''
    }))).catch(() => {});
  } catch {}

  const elapsedSec = ((Date.now() - syncStartedAt) / 1000).toFixed(2);
  const totalWithSecrets = extensions.filter(ext => isUsableSipSecretForExtension(ext.password || '', ext.extension) || existingSecretsMap.has(ext.extension) || backupRecovery.has(ext.extension)).length;
  const hashNote = (repairedHashCount || clearedHashCount)
    ? `; ${repairedHashCount} web-hash secret(s) replaced with real SIP secret(s), ${clearedHashCount} invalid web hash(es) cleared`
    : '';
  const contactNote = syncedContacts > 0 ? `; ${syncedContacts} PBX directory contact(s) synced` : '';
  const recoveryNote = recoveredBackupCount > 0 ? `; ${recoveredBackupCount} secret(s) recovered from local backup` : '';
  const provisionNote = autoProvisionedCount > 0 ? `; ${autoProvisionedCount} new secret(s) set on the PBX for passwordless extension(s)` : '';
  const summaryMsg = `Sync completed for ${extensions.length} extension(s) in ${elapsedSec}s (${totalWithSecrets}/${extensions.length} encrypted secrets stored; existing PBX passwords untouched${provisionNote}${hashNote}${contactNote}${recoveryNote}).`;

  broadcastDeviceLog('PBX', 'SUCCESS', `[Fast Sync] ${summaryMsg}`, {
    deviceIdentifier: host,
    metadata: { count: extensions.length, totalWithSecrets, elapsedSec, repairedHashCount, clearedHashCount, syncedContacts, recoveredBackupCount, autoProvisionedCount }
  });

  return {
    success: true,
    count: extensions.length,
    message: summaryMsg
  };
}

/**
 * Connects to Asterisk Manager Interface (AMI) on port 5038 and fetches all configured SIP extensions.
 * Includes support for Yeastar Asterisk AMI with CLI and ExtensionState fallbacks.
 */
export async function syncExtensionsFromAsterisk(
  ami: PbxSyncConfig
): Promise<{ success: boolean; count: number; message: string }> {
  const host = String(ami.host || '').trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  const port = Number(ami.port) > 0 ? Number(ami.port) : DEFAULT_AMI_PORT;
  const username = String(ami.username || '').replace(/[\r\n]/g, '');
  const secret = String(ami.secret || '').replace(/[\r\n]/g, '');

  if (!host || !username || !secret) {
    return {
      success: false,
      count: 0,
      message: 'AMI host, username and secret are not all configured. Set them in Global Settings (PBX Integration & API / AMI Credentials) and sync again.'
    };
  }

  const target = `${host}:${port}`;
  let connected = false;
  let bannerReceived = false;
  // The timeout means something different depending on how far the handshake got.
  const timeoutMessage = (): string => {
    if (!connected) {
      return `AMI connection to ${target} timed out after 10 seconds. The TCP connection could not be established: check the PBX host and the AMI port (Asterisk manager.conf, usually ${DEFAULT_AMI_PORT}), any firewall or NAT rules between this server and the PBX, and that the PBX is online.`;
    }
    if (!bannerReceived) {
      return `Connected to ${target}, but it did not identify itself as an Asterisk Manager Interface within 10 seconds. ${port === DEFAULT_AMI_PORT ? '' : `Port ${port} is not the standard AMI port. `}Verify the AMI port (usually ${DEFAULT_AMI_PORT}) in Global Settings, or switch the integration engine to Yeastar REST API if this is the PBX web/API port.`;
    }
    return `Connected to the AMI at ${target}, but the login for user "${username}" was not answered within 10 seconds. Check the AMI user in Asterisk manager.conf (secret and permit=) and try again.`;
  };

  return new Promise((resolve) => {
    const socket = new net.Socket();
    let buffer = '';
    let loggedIn = false;
    let collectTimer: NodeJS.Timeout | null = null;
    let completed = false;
    let phase: 'login' | 'list' | 'secrets' = 'login';
    let listedExtensions: SyncedExtension[] = [];

    const fail = (message: string) => {
      if (completed) return;
      completed = true;
      cleanup();
      resolve({ success: false, count: 0, message });
    };

    const cleanup = () => {
      clearTimeout(timeoutTimer);
      if (collectTimer) clearTimeout(collectTimer);
      socket.removeAllListeners();
      socket.destroy();
    };

    // Store whatever the PBX returned (secrets are encrypted at rest with AES-256-GCM)
    const complete = (foundAll: SyncedExtension[]) => {
      if (completed) return;
      completed = true;
      // Extensions deleted by an administrator stay deleted until they are re-added.
      const found = filterIgnoredExtensions(foundAll);
      cleanup();

      if (found.length === 0) {
        resolve({ success: true, count: 0, message: 'Connected to PBX via AMI, but no SIP extensions were returned. Check AMI user permissions or switch to Yeastar REST API.' });
        return;
      }

      const pbxId = ami.pbxId || 'default';
      let clearedHashCount = 0;
      let recoveredBackupCount = 0;
      const backupRecovery = recoverSecretsFromLocalBackups(
        found.filter(ext => !isUsableSipSecretForExtension(ext.password || '', ext.extension)).map(ext => ext.extension)
      );
      const syncTx = systemDb.transaction((exts: SyncedExtension[]) => {
        const getExistingStmt = systemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?');
        const stmt = systemDb.prepare(`
          INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, pbx_id)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(extension) DO UPDATE SET
            display_name = CASE
              WHEN excluded.display_name = '' OR excluded.display_name = excluded.extension OR excluded.display_name = ('Extension ' || excluded.extension)
              THEN extensions.display_name
              ELSE excluded.display_name END,
            email = CASE WHEN excluded.email != '' THEN excluded.email ELSE extensions.email END,
            sip_password = excluded.sip_password,
            pbx_id = excluded.pbx_id
        `);
        for (const ext of exts) {
          const existingRow = getExistingStmt.get(ext.extension) as { sip_password?: string } | undefined;
          const existingPlain = decryptSecret(existingRow?.sip_password || '').trim();
          const incomingPlain = String(ext.password || '').trim();
          const backupPlain = !isUsableSipSecretForExtension(existingPlain, ext.extension)
            ? (backupRecovery.get(ext.extension) || '')
            : '';
          // Only store real plaintext secrets. A 64-char hex web hash or an
          // extension-number placeholder is not a usable SIP password; keep a
          // valid stored secret or recover one from local backups if the PBX
          // gave none.
          const finalPlain = isUsableSipSecretForExtension(incomingPlain, ext.extension)
            ? incomingPlain
            : (isUsableSipSecretForExtension(existingPlain, ext.extension) ? existingPlain : backupPlain);
          let finalStoredSecret = isUsableSipSecretForExtension(finalPlain, ext.extension)
            ? encryptSecret(finalPlain)
            : '';
          // Never wipe a secret that is valid right now (e.g. written by a concurrent sync).
          if (!finalStoredSecret) {
            const currentRow = getExistingStmt.get(ext.extension) as { sip_password?: string } | undefined;
            const currentStored = String(currentRow?.sip_password || '');
            if (currentStored && isUsableSipSecretForExtension(decryptSecret(currentStored), ext.extension)) {
              finalStoredSecret = currentStored;
            }
          }
          if (!isUsableSipSecretForExtension(incomingPlain, ext.extension) && !isUsableSipSecretForExtension(existingPlain, ext.extension) && backupPlain && finalStoredSecret !== '') {
            recoveredBackupCount++;
          }
          if ((isWebSha256Hash(existingPlain) || (existingPlain && existingPlain.toLowerCase() === ext.extension.toLowerCase())) && finalStoredSecret === '') clearedHashCount++;
          stmt.run(ext.extension, ext.username, finalStoredSecret, ext.displayName, ext.email || '', pbxId);
        }
      });

      syncTx(found);
      const added = found.length;
      const withSecrets = found.filter(ext => isUsableSipSecretForExtension(ext.password || '', ext.extension) || backupRecovery.has(ext.extension)).length;
      const hashNote = clearedHashCount ? `; ${clearedHashCount} invalid secret(s) cleared` : '';
      const recoveryNote = recoveredBackupCount > 0 ? `; ${recoveredBackupCount} secret(s) recovered from local backup` : '';

      resolve({
        success: true,
        count: added,
        message: `Successfully synced ${added} extension(s) from Asterisk/PBX AMI (${withSecrets} with SIP secrets${hashNote}${recoveryNote}).`
      });
    };

    // Secret phase: parse the per-peer and full-config replies, then store.
    const finalizeSecrets = () => {
      if (completed) return;
      const secrets = parsePeerSecrets(buffer);
      for (const ext of listedExtensions) {
        if (!ext.password && secrets.has(ext.extension)) ext.password = secrets.get(ext.extension);
      }
      complete(listedExtensions);
    };

    // End of the listing phase. If the PBX did not include secrets in the listing,
    // ask it for every extension (same standard for all) before storing.
    const finishList = () => {
      if (completed || phase !== 'list') return;
      const listingRaw = buffer;
      listedExtensions = parseAmiOutput(listingRaw);
      buffer = '';
      const missing = listedExtensions.filter(ext => !ext.password);
      if (missing.length === 0) {
        complete(listedExtensions);
        return;
      }

      // PJSIP auth objects are usually named <ext>-auth (from 'Auths:'/'InAuth:'),
      // so query the real object name instead of only the bare extension.
      const authNames = parseAuthObjectNames(listingRaw);

      phase = 'secrets';
      for (const ext of missing) {
        const authName = authNames.get(ext.extension);
        // chan_sip structured peer + CLI
        socket.write(`Action: SIPshowpeer\r\nPeer: ${ext.extension}\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: sip show peer ${ext.extension}\r\n\r\n`);
        // PJSIP auth object (real name first, bare extension as fallback)
        if (authName) socket.write(`Action: Command\r\nCommand: pjsip show auth ${authName}\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: pjsip show auth ${ext.extension}\r\n\r\n`);
      }
      // Whole-config pull: covers PJSIP auths and FreePBX chan_sip regardless of naming
      socket.write(`Action: GetConfig\r\nFilename: pjsip.auth.conf\r\n\r\n`);
      socket.write(`Action: GetConfig\r\nFilename: pjsip.conf\r\n\r\n`);
      socket.write(`Action: GetConfig\r\nFilename: sip_additional.conf\r\n\r\n`);
      socket.write(`Action: GetConfig\r\nFilename: sip.conf\r\n\r\n`);

      if (collectTimer) clearTimeout(collectTimer);
      collectTimer = setTimeout(finalizeSecrets, 2500);
    };

    const timeoutTimer = setTimeout(() => {
      if (completed) return;
      // The extension listing is already in hand: store it rather than losing it.
      if (phase === 'secrets') {
        finalizeSecrets();
        return;
      }
      completed = true;
      cleanup();
      resolve({ success: false, count: 0, message: timeoutMessage() });
    }, AMI_TIMEOUT_MS);

    socket.connect(port, host, () => {
      connected = true;
      console.log(`[PBX Sync] Connected to Asterisk AMI at ${target}`);
    });

    socket.on('data', (data) => {
      buffer += data.toString('utf-8');

      // 0. Fail fast when the port speaks something else (typically the PBX web/API port)
      if (!loggedIn && !bannerReceived && !/Asterisk Call Manager/i.test(buffer) && /^(HTTP\/|<!DOCTYPE|<html)/i.test(buffer.trimStart())) {
        fail(`Port ${port} on ${host} answered with a non-AMI response (it looks like the PBX web/API port). The Asterisk Manager Interface listens on TCP ${DEFAULT_AMI_PORT}: correct the AMI port in Global Settings, or switch the integration engine to Yeastar REST API.`);
        return;
      }

      // 1. Initial Greeting: Send Login WITH Events: on
      if (buffer.includes('Asterisk Call Manager') && !loggedIn) {
        loggedIn = true;
        bannerReceived = true;
        socket.write(`Action: Login\r\nUsername: ${username}\r\nSecret: ${secret}\r\nEvents: on\r\n\r\n`);
        buffer = '';
        return;
      }

      // 2. Login Response
      if (buffer.includes('Response: Success') && buffer.includes('Message: Authentication accepted')) {
        buffer = '';
        phase = 'list';
        // Send queries for ExtensionState, PJSIP, SIP peers, Status, and CLI command fallbacks
        socket.write(`Action: ExtensionStateList\r\n\r\n`);
        socket.write(`Action: SIPpeers\r\n\r\n`);
        socket.write(`Action: PJSIPShowEndpoints\r\n\r\n`);
        socket.write(`Action: Status\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: sip show peers\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: pjsip show endpoints\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: core show hints\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: voicemail show users\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: database show AMPUSER\r\n\r\n`);

        // Debounce timer: wait 1.8s to collect all incoming event chunks
        if (collectTimer) clearTimeout(collectTimer);
        collectTimer = setTimeout(finishList, 1800);
        return;
      }

      // If login error received
      if (phase === 'login' && buffer.includes('Response: Error')) {
        const errorLine = buffer.split(/\r?\n/).find(l => l.startsWith('Message:')) || 'AMI authentication failed';
        const rawMsg = errorLine.replace('Message:', '').trim();
        fail(rawMsg.toLowerCase().includes('authentication failed')
          ? `AMI Authentication failed for user "${username}" at ${target}. Verify this user exists in Asterisk /etc/asterisk/manager.conf (or FreePBX 'Asterisk Manager Users') with the correct secret and permit IP.`
          : `AMI request to ${target} was rejected: ${rawMsg}`);
        return;
      }

      // Listing phase: extend collection timer slightly on new packets
      if (phase === 'list') {
        if (collectTimer) clearTimeout(collectTimer);
        collectTimer = setTimeout(finishList, 1400);

        // Immediate complete if peerlist or endpoint list complete
        if (buffer.includes('Event: PeerlistComplete') || buffer.includes('Event: EndpointDetailComplete') || buffer.includes('Event: ExtensionStatusComplete')) {
          finishList();
        }
      }

      // Secret phase: keep collecting while the PBX is still answering
      if (phase === 'secrets') {
        if (collectTimer) clearTimeout(collectTimer);
        collectTimer = setTimeout(finalizeSecrets, 1500);
      }
    });

    socket.on('error', (err) => {
      fail(`AMI connection to ${target} failed: ${err.message}. Check the PBX host, the AMI port (usually ${DEFAULT_AMI_PORT}) and any firewall rules between this server and the PBX.`);
    });

    socket.on('close', () => {
      fail(`The PBX closed the AMI connection to ${target} before the sync completed. ${bannerReceived ? 'Check that nothing between this server and the PBX interrupts long-lived TCP sessions, then try again.' : `The port did not present an Asterisk Manager Interface banner; verify the AMI port (usually ${DEFAULT_AMI_PORT}).`}`);
    });
  });
}

/**
 * Maps extensions to their PJSIP auth object names from endpoint listings:
 *  - 'ObjectName: 807' + 'Auths: 807-auth'   (PJSIPShowEndpoints events)
 *  - 'Endpoint: 807/...' + 'InAuth: 807-auth/807'  (pjsip show endpoints CLI)
 */
function parseAuthObjectNames(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  let current = '';
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const owner = trimmed.match(/^ObjectName\s*:\s*(\d{2,10})\b/i) || trimmed.match(/^Endpoint\s*:\s*(\d{2,10})\b/i);
    if (owner) {
      current = owner[1];
      continue;
    }

    const auths = trimmed.match(/^(?:In)?Auths?\s*:\s*([^\s,]+)/i);
    if (auths && current) {
      const authName = auths[1].split('/')[0].trim();
      if (authName) map.set(current, authName);
    }
  }
  return map;
}

/**
 * Extracts SIP secrets from per-extension and full-config AMI replies:
 *  - SIPshowpeer / "sip show peer": "Peer: 807" or "* Name : 807" followed by "Secret : ..."
 *  - PJSIP auth listings: "Auth: 807/..." followed by "password: ..."
 *  - GetConfig replies: "Line-000000-1: [6001]" followed by "Line-000000-4: password=..."
 */
function parsePeerSecrets(raw: string): Map<string, string> {
  const secrets = new Map<string, string>();
  let current = '';

  for (const line of raw.split(/\r?\n/)) {
    // GetConfig responses are prefixed with a line marker
    const cfgLine = line.match(/^Line-\d+-\d+:\s?(.*)$/);
    if (cfgLine) {
      const content = cfgLine[1].trim();
      const header = content.match(/^\[(.+)\]$/);
      if (header) {
        const digits = header[1].match(/\d{2,10}/);
        current = digits ? digits[0] : '';
        continue;
      }
      const kv = content.match(/^(?:password|secret)\s*=\s*(.+)$/i);
      if (kv && current) {
        const value = kv[1].trim();
        if (isUsableSipSecretForExtension(value, current)) secrets.set(current, value);
      }
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed || trimmed === '--END COMMAND--' || /^(?:Response|Event|ActionID|Message|Privilege):/i.test(trimmed)) {
      current = '';
      continue;
    }

    const owner = trimmed.match(/^\*?\s*(?:Peer|Name|ObjectName)\s*:\s*(\d{2,10})\b/i)
      || trimmed.match(/^Auth\s*:\s*(\d{2,10})\b/i)
      || trimmed.match(/^auth_id\s*:\s*(\d{2,10})\b/i)
      || trimmed.match(/^username\s*:\s*(\d{2,10})\b/i);
    if (owner) {
      current = owner[1];
      continue;
    }

    const secret = trimmed.match(/^Secret\s*:\s*(\S+)/i) || trimmed.match(/^password\s*:\s*(\S+)/i);
    if (secret && current && secret[1] && !/^<.*>$/.test(secret[1])) {
      secrets.set(current, secret[1]);
    }
  }
  return secrets;
}

function parseAmiOutput(raw: string): SyncedExtension[] {
  const extMap = new Map<string, SyncedExtension>();
  const lines = raw.split(/\r?\n/);
  let currentExt = '';
  let currentName = '';
  let currentEmail = '';
  let currentSecret = '';

  const cleanExtDigits = (value: string): string => {
    const cleaned = String(value || '').trim().replace(/^(?:SIP|PJSIP)\//i, '');
    const match = cleaned.match(/^(\d{2,10})(?:\D|$)/);
    return match ? match[1] : '';
  };

  const addOrUpdateExt = (ext: string, name?: string, email?: string, password?: string) => {
    const cleanExt = cleanExtDigits(ext);
    if (!cleanExt) return;
    const cleanPassword = isUsableSipSecretForExtension(password, cleanExt) ? String(password).trim() : '';
    // Never invent a name: placeholders ("Extension 500" or the bare number) are
    // treated as "no name" and replaced as soon as the PBX provides a real one.
    const isPlaceholderName = (value: string | undefined): boolean =>
      !value || value === cleanExt || value === `Extension ${cleanExt}`;
    const cleanName = !isPlaceholderName(name) ? name : undefined;

    let existing = extMap.get(cleanExt);
    if (!existing) {
      existing = {
        extension: cleanExt,
        username: cleanExt,
        displayName: cleanName || cleanExt,
        password: cleanPassword,
        email: email || ''
      };
      extMap.set(cleanExt, existing);
    } else {
      if (cleanName && isPlaceholderName(existing.displayName)) {
        existing.displayName = cleanName;
      }
      if (email && !existing.email) {
        existing.email = email;
      }
      if (cleanPassword && !existing.password) {
        existing.password = cleanPassword;
      }
    }
  };

  const flushStructured = () => {
    if (currentExt) {
      addOrUpdateExt(currentExt, currentName, currentEmail, currentSecret);
    }
    currentExt = '';
    currentName = '';
    currentEmail = '';
    currentSecret = '';
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed === '--END COMMAND--') {
      flushStructured();
      continue;
    }

    // 1. FreePBX / Asterisk AstDB: /AMPUSER/709/secret : <SIP password>
    const ampSecretMatch = trimmed.match(/^\/AMPUSER\/(\d{2,10})\/secret\s*:\s*(.+)/i);
    if (ampSecretMatch) {
      addOrUpdateExt(ampSecretMatch[1], undefined, undefined, ampSecretMatch[2].trim());
      continue;
    }

    // NOTE: /AMPUSER/<ext>/password is NOT the SIP registration secret (it is
    // the portal/voicemail password and is commonly the extension number).
    // Only /AMPUSER/<ext>/secret is the FreePBX SIP credential.

    // 2. FreePBX / Asterisk AstDB: /AMPUSER/709/email : user@example.com
    const ampEmailMatch = trimmed.match(/^\/AMPUSER\/(\d{2,10})\/email\s*:\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
    if (ampEmailMatch) {
      addOrUpdateExt(ampEmailMatch[1], undefined, ampEmailMatch[2].trim());
      continue;
    }

    const ampNameMatch = trimmed.match(/^\/AMPUSER\/(\d{2,10})\/cidname\s*:\s*(.+)/i);
    if (ampNameMatch) {
      addOrUpdateExt(ampNameMatch[1], ampNameMatch[2].trim());
      continue;
    }

    // 3. Asterisk Voicemail Users table: default 709 Danny Myers danny@example.com
    const vmMatch = trimmed.match(/^\s*\S+\s+(\d{2,10})\s+(.+?)\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/);
    if (vmMatch) {
      addOrUpdateExt(vmMatch[1], vmMatch[2].trim(), vmMatch[3].trim());
      continue;
    }

    // 4. Structured AMI header fields: accumulate one block until a blank
    //    line/command boundary so field order never matters between extensions.
    if (/^(?:ObjectName|Peer)\s*:/i.test(trimmed)) {
      const nextExt = cleanExtDigits(trimmed.slice(trimmed.indexOf(':') + 1));
      if (nextExt) {
        if (currentExt && currentExt !== nextExt) flushStructured();
        currentExt = nextExt;
      }
      continue;
    }
    if (/^(?:Callerid|Description)\s*:/i.test(trimmed)) {
      const raw = trimmed.slice(trimmed.indexOf(':') + 1).trim();
      // '"Chris Kendall" <500>' means the name is Chris Kendall, not 'Chris Kendall 500'.
      const quoted = raw.match(/^"([^"]+)"/);
      const candidate = (quoted ? quoted[1] : raw.replace(/<[^>]*>/g, '').replace(/["]/g, '')).trim();
      if (candidate && !/^\d{2,10}$/.test(candidate)) currentName = candidate;
      continue;
    }
    if (/^(?:Email|UserEmail)\s*:/i.test(trimmed)) {
      currentEmail = trimmed.slice(trimmed.indexOf(':') + 1).trim();
      continue;
    }
    if (/^Secret\s*:/i.test(trimmed)) {
      currentSecret = trimmed.slice(trimmed.indexOf(':') + 1).trim();
      continue;
    }
    if (/^Exten\s*:/i.test(trimmed)) {
      const ext = cleanExtDigits(trimmed.slice(trimmed.indexOf(':') + 1));
      if (ext) addOrUpdateExt(ext, `Extension ${ext}`);
      continue;
    }
    if (/^CallerIDNum\s*:/i.test(trimmed)) {
      const ext = cleanExtDigits(trimmed.slice(trimmed.indexOf(':') + 1));
      if (ext) addOrUpdateExt(ext, `Extension ${ext}`);
      continue;
    }

    // 5. Asterisk CLI "sip show peers" table parsing fallback
    const cliPeerMatch = trimmed.match(/^(\d{2,10})(?:\/\d+)?\s+/);
    if (cliPeerMatch) {
      const ext = cliPeerMatch[1];
      const tokens = trimmed.split(/\s+/);
      const possibleName = tokens.length > 5 ? tokens.slice(6).join(' ') : '';
      addOrUpdateExt(ext, possibleName || `Extension ${ext}`);
      continue;
    }

    // 6. Asterisk CLI "pjsip show endpoints" table parsing fallback
    const cliEndpointMatch = trimmed.match(/^Endpoint:\s*(\d{2,10})(?:\/\d+)?/i);
    if (cliEndpointMatch) {
      addOrUpdateExt(cliEndpointMatch[1], `Extension ${cliEndpointMatch[1]}`);
      continue;
    }

    // 7. Asterisk CLI "core show hints" parsing
    const hintMatch = trimmed.match(/^(\d{2,10})@/);
    if (hintMatch) {
      addOrUpdateExt(hintMatch[1], `Extension ${hintMatch[1]}`);
    }
  }

  flushStructured();
  return Array.from(extMap.values());
}

// ==============================================================================
// Autonomous Background PBX Synchronization Daemon (Omada / GenieACS style)
// ==============================================================================
let pbxSyncTimer: NodeJS.Timeout | null = null;

export function startPbxSyncDaemon(): void {
  if (pbxSyncTimer) return;
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const mins = config?.auto_sync_interval_mins || 5;
  const isEnabled = config?.auto_sync_enabled !== 0;

  setTimeout(runAutoPbxSync, 15000);
  if (isEnabled) {
    pbxSyncTimer = setInterval(runAutoPbxSync, mins * 60 * 1000);
    pbxSyncTimer.unref();
    console.log(`[PBX Sync Engine] Autonomous background synchronization daemon active (${mins}m interval)`);
  }
}

export function updatePbxSyncSchedule(intervalMins?: number, enabled?: boolean): void {
  if (pbxSyncTimer) {
    clearInterval(pbxSyncTimer);
    pbxSyncTimer = null;
  }
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const isEnabled = enabled !== undefined ? enabled : (config?.auto_sync_enabled === 1);
  const mins = intervalMins && intervalMins > 0 ? intervalMins : (config?.auto_sync_interval_mins || 5);

  if (isEnabled) {
    const ms = Math.max(1, Math.min(1440, mins)) * 60 * 1000;
    pbxSyncTimer = setInterval(runAutoPbxSync, ms);
    pbxSyncTimer.unref();
    console.log(`[PBX Sync Engine] Autonomous background sync rescheduled to ${mins}m interval.`);
  } else {
    console.log('[PBX Sync Engine] Autonomous background sync paused.');
  }
}

export async function runAutoPbxSync(): Promise<void> {
  try {
    const activeInstances = systemDb.prepare(`
      SELECT * FROM pbx_instances WHERE is_active = 1 AND auto_sync_enabled = 1
    `).all() as PbxInstanceRow[];

    if (activeInstances && activeInstances.length > 0) {
      for (const inst of activeInstances) {
        const targetHost = inst.api_host || inst.host;
        if (!targetHost || targetHost === '127.0.0.1' || targetHost === 'localhost') continue;

        const syncType = (inst.pbx_type || 'yeastar_api') as any;
        const syncConfig: PbxSyncConfig = {
          pbxId: inst.id,
          type: syncType,
          host: targetHost,
          port: resolvePbxSyncPort(syncType, inst.api_port),
          username: inst.api_user || '',
          secret: decryptSecret(inst.api_secret || ''),
          protocol: (inst.api_protocol || 'https') as any,
          apiPath: inst.api_path || 'api/v2.0.0',
          verifySsl: Boolean(inst.verify_ssl)
        };

        const res = await syncExtensionsFromPbx(syncConfig);
        const now = new Date().toISOString();
        systemDb.prepare(`
          UPDATE pbx_instances 
          SET last_sync_at = ?, last_sync_status = ?, updated_at = CURRENT_TIMESTAMP
          WHERE id = ?
        `).run(now, res.success ? 'SUCCESS' : 'FAILED', inst.id);

        if (inst.is_default || inst.id === 'default') {
          systemDb.prepare(`
            UPDATE server_config 
            SET last_sync_at = ?, last_sync_status = ? 
            WHERE id = 1
          `).run(now, res.success ? 'SUCCESS' : 'FAILED');
        }

        if (res.success) {
          broadcastDeviceLog('PBX', 'SUCCESS', `Autonomous PBX sync completed for [${inst.name}]: ${res.count} extension(s) synchronized.`, {
            deviceIdentifier: inst.host,
            metadata: { pbxId: inst.id, count: res.count }
          });
          if (res.count > 0) {
            logActivity('PBX_AUTO_SYNC', `Autonomous PBX sync completed for [${inst.name}]: ${res.count} extension(s) synchronized.`, '127.0.0.1');
          }
        } else {
          broadcastDeviceLog('PBX', 'WARN', `Autonomous PBX sync check for [${inst.name}]: ${res.message || 'No new extensions discovered'}`, {
            deviceIdentifier: inst.host,
            metadata: { pbxId: inst.id }
          });
        }
      }
      return;
    }

    // Fallback: Legacy server_config sync
    const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
    if (!config || config.auto_sync_enabled === 0) return;
    const targetHost = config.api_host || config.pbx_server;
    if (!targetHost || targetHost === '127.0.0.1' || targetHost === 'localhost') return;

    const syncType = (config.pbx_type || 'yeastar_api') as any;
    const syncConfig: PbxSyncConfig = {
      pbxId: 'default',
      type: syncType,
      host: targetHost,
      port: resolvePbxSyncPort(syncType, config.api_port),
      username: config.api_user || '',
      secret: decryptSecret(config.api_secret || ''),
      protocol: (config.api_protocol || 'https') as any,
      apiPath: config.api_path || 'api/v2.0.0',
      verifySsl: Boolean(config.verify_ssl)
    };

    const res = await syncExtensionsFromPbx(syncConfig);
    const now = new Date().toISOString();
    systemDb.prepare(`
      UPDATE server_config 
      SET last_sync_at = ?, last_sync_status = ? 
      WHERE id = 1
    `).run(now, res.success ? 'SUCCESS' : 'FAILED');

    if (res.success) {
      broadcastDeviceLog('PBX', 'SUCCESS', `Autonomous PBX sync completed: ${res.count} extension(s) synchronized.`, {
        deviceIdentifier: targetHost,
        metadata: { count: res.count }
      });
      if (res.count > 0) {
        logActivity('PBX_AUTO_SYNC', `Autonomous PBX sync completed: ${res.count} extension(s) synchronized.`, '127.0.0.1');
      }
    } else {
      broadcastDeviceLog('PBX', 'WARN', `Autonomous PBX sync check: ${res.message || 'No new extensions discovered'}`, {
        deviceIdentifier: targetHost
      });
    }
  } catch (err: unknown) {
    broadcastDeviceLog('PBX', 'ERROR', `Autonomous PBX sync failed: ${err instanceof Error ? err.message : 'Connection error'}`, {
      deviceIdentifier: 'PBX Core'
    });
  }
}

export async function syncPbxInstance(pbxId: string): Promise<{ success: boolean; count: number; message: string }> {
  const inst = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(pbxId) as PbxInstanceRow | undefined;
  if (!inst) {
    return { success: false, count: 0, message: `PBX instance [${pbxId}] not found.` };
  }

  const targetHost = inst.api_host || inst.host;
  const syncType = (inst.pbx_type || 'yeastar_api') as any;
  const syncConfig: PbxSyncConfig = {
    pbxId: inst.id,
    type: syncType,
    host: targetHost,
    port: resolvePbxSyncPort(syncType, inst.api_port),
    username: inst.api_user || '',
    secret: decryptSecret(inst.api_secret || ''),
    protocol: (inst.api_protocol || 'https') as any,
    apiPath: inst.api_path || 'api/v2.0.0',
    verifySsl: Boolean(inst.verify_ssl)
  };

  const res = await syncExtensionsFromPbx(syncConfig);
  const now = new Date().toISOString();
  systemDb.prepare(`
    UPDATE pbx_instances 
    SET last_sync_at = ?, last_sync_status = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(now, res.success ? 'SUCCESS' : 'FAILED', inst.id);

  if (inst.is_default || inst.id === 'default') {
    systemDb.prepare(`
      UPDATE server_config 
      SET last_sync_at = ?, last_sync_status = ? 
      WHERE id = 1
    `).run(now, res.success ? 'SUCCESS' : 'FAILED');
  }

  logActivity('PBX_MANUAL_SYNC', `Manual PBX sync triggered for [${inst.name}]: ${res.count} extension(s) synchronized.`, '127.0.0.1');
  return res;
}

export function stopPbxSyncDaemon(): void {
  if (pbxSyncTimer) {
    clearInterval(pbxSyncTimer);
    pbxSyncTimer = null;
  }
}


