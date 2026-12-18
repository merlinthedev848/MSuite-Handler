import net from 'net';
import http from 'http';
import https from 'https';
import crypto from 'crypto';
import systemDb, { logActivity } from '../database/systemDb';
import { ServerConfigRow, PbxInstanceRow } from '../types/models';
import { broadcastDeviceLog } from './telemetryStream';
import { encryptSecret, decryptSecret, isUsableSipSecret, isWebSha256Hash } from './credentialCrypto';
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

export interface SyncedExtension {
  extension: string;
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
const AMI_TIMEOUT_MS = 10000;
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
  timeoutMs: number = 6000
): Promise<Record<string, any>> {
  return new Promise((resolve, reject) => {
    const isHttps = protocol === 'https';
    const lib = isHttps ? https : http;
    const bodyStr = payload ? JSON.stringify(payload) : '';

    let urlPath = path;
    if (token) {
      urlPath += (urlPath.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(token);
    }

    const options: https.RequestOptions = {
      hostname: host,
      port: port,
      path: urlPath,
      method: method,
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Host': host,
        ...(token ? { 'token': token, 'Authorization': `Bearer ${token}` } : {}),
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

  // 2. Fetch Extension List
  // Yeastar S-Series uses {} or { extid: '' } to return all extensions with full details.
  // Yeastar P-Series uses { number: 'all' } or OpenAPI v1.0.
  let extlist: Record<string, any>[] = [];
  try {
    // Attempt standard S-Series query with omitted / empty extid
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

  // Fallback 1: extension/query with { number: 'all' } (P-Series)
  if (extlist.length === 0) {
    try {
      const queryRes2 = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/query`, 'POST', { number: 'all' }, token, verifySsl);
      extlist = queryRes2?.extinfos || queryRes2?.extlist || queryRes2?.data || [];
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

  const extractSipPassword = (obj: Record<string, any> | null | undefined): string => {
    if (!obj || typeof obj !== 'object') return '';
    const candidates = [
      obj.regpassword,
      obj.reg_password,
      obj.registerpassword,
      obj.registration_password,
      obj.register_password,
      obj.sip_password,
      obj.sippassword,
      obj.secret,
      obj.password,
    ];
    for (const raw of candidates) {
      if (raw === undefined || raw === null) continue;
      const cleaned = cleanAndDecode(String(raw));
      if (isUsableSipSecret(cleaned)) return cleaned;
    }
    return '';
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
    if (isUsableSipSecret(plain)) {
      existingSecretsMap.set(r.extension, plain);
    } else if (isWebSha256Hash(plain)) {
      persistedHashExtensions.add(r.extension);
    }
  }

  // Probe per-extension plaintext endpoints AT MOST ONCE (prevents 171 sequential HTTP calls / 45s delay!)
  let singleQueryChecked = false;
  let singleQuerySupportsPlaintext = false;
  let openApiGetPassChecked = false;
  let openApiGetPassSupported = false;

  const extensions: SyncedExtension[] = [];
  for (const item of extlist) {
    const extNumber = String(item.number || item.extnumber || item.extid || item.extension || '').trim();
    if (!extNumber || !/^\d{2,8}$/.test(extNumber)) continue;

    const displayName = String(item.username || item.displayname || item.name || item.callerid || `Extension ${extNumber}`).trim();

    // 1. Check direct SIP registration secret properties from bulk response
    let sipPassword = extractSipPassword(item);

    // 2. If bulk response didn't include plaintext password (or only a 64-hex
    //    web hash) and we don't already have a real secret stored, probe
    //    single-extension endpoints to see if this firmware exposes plaintext
    //    passwords.
    if (!sipPassword && !existingSecretsMap.has(extNumber)) {
      if (!singleQueryChecked || singleQuerySupportsPlaintext) {
        singleQueryChecked = true;
        for (const payload of [{ number: extNumber }, { extid: extNumber }]) {
          try {
            const singleQuery = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/query`, 'POST', payload, token, verifySsl, 3500);
            const singleInfo = (singleQuery?.extinfos && singleQuery.extinfos[0]) || (singleQuery?.data && singleQuery.data[0]) || singleQuery;
            if (singleInfo && typeof singleInfo === 'object' && singleQuery?.status !== 'Error' && !singleQuery?.error) {
              // The endpoint answered with extension data; keep using it for
              // other extensions even if this one only returned a web hash.
              singleQuerySupportsPlaintext = true;
              const cand = extractSipPassword(singleInfo);
              if (isUsableSipSecret(cand)) {
                sipPassword = cand;
              }
              break;
            }
          } catch {}
        }
      }

      if (!sipPassword && (!openApiGetPassChecked || openApiGetPassSupported)) {
        openApiGetPassChecked = true;
        try {
          const pwRes = await pbxHttpRequest(activeProto, host, activePort, `/openapi/v1.0/extension/getpassword?id=${extNumber}&type=reg_password`, 'GET', undefined, token, verifySsl, 3500);
          if (pwRes && (pwRes.password !== undefined || pwRes.status === 'Success' || pwRes.errcode === 0)) {
            openApiGetPassSupported = true;
            const cand = cleanAndDecode(String(pwRes.password || ''));
            if (isUsableSipSecret(cand)) {
              sipPassword = cand;
            }
          }
        } catch {}
      }
    }

    const email = String(item.email || item.useremail || item.user_email || item.mail || item.mailbox || '').trim();
    const callerId = String(item.callerid || extNumber).trim();
    const registerName = String(item.registername || extNumber).trim();
    const mobile = String(item.mobile || item.moblie || '').trim();
    const pbxStatus = String(item.status || '').trim();
    const maxRegs = parseInt(String(item.maxregistrations || '1'), 10) || 1;
    const hasVm = String(item.hasvoicemail || '').toLowerCase() === 'on' || String(item.hasvoicemail || '') === '1' ? 1 : 0;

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

  if (extensions.length === 0) {
    return { success: true, count: 0, message: 'Connected to Yeastar PBX, but 0 valid extension numbers could be parsed.' };
  }

  // 3. STRICT READ-ONLY SYNC: Never modify or rotate extension passwords on the live PBX during sync.
  //    Insert or update extension metadata in system.db while preserving any existing encrypted secrets.
  const pbxId = config.pbxId || 'default';
  let repairedHashCount = 0;
  let clearedHashCount = 0;
  const syncTx = systemDb.transaction((exts: SyncedExtension[]) => {
    const stmt = systemDb.prepare(`
      INSERT INTO extensions (
        extension, sip_username, sip_password, display_name, email, pbx_id,
        caller_id, register_name, mobile, pbx_status, max_registrations, has_voicemail
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(extension) DO UPDATE SET
        sip_username = excluded.sip_username,
        display_name = excluded.display_name,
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
      const incomingPlain = String(ext.password || '').trim();
      const hasValidIncoming = isUsableSipSecret(incomingPlain);

      const finalStoredSecret = hasValidIncoming
        ? encryptSecret(incomingPlain)
        : (isUsableSipSecret(existingPlain) ? encryptSecret(existingPlain) : '');

      if (persistedHashExtensions.has(ext.extension)) {
        if (hasValidIncoming) repairedHashCount++;
        else clearedHashCount++;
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
  const totalWithSecrets = extensions.filter(ext => isUsableSipSecret(ext.password || '') || existingSecretsMap.has(ext.extension)).length;
  const hashNote = (repairedHashCount || clearedHashCount)
    ? `; ${repairedHashCount} web-hash secret(s) replaced with real SIP secret(s), ${clearedHashCount} invalid web hash(es) cleared`
    : '';
  const summaryMsg = `Read-only sync completed for ${extensions.length} extension(s) in ${elapsedSec}s (${totalWithSecrets}/${extensions.length} encrypted secrets stored; PBX passwords untouched${hashNote}).`;

  broadcastDeviceLog('PBX', 'SUCCESS', `[Fast Sync] ${summaryMsg}`, {
    deviceIdentifier: host,
    metadata: { count: extensions.length, totalWithSecrets, elapsedSec, repairedHashCount, clearedHashCount }
  });

  return {
    success: true,
    count: extensions.length,
    message: summaryMsg
  };
}

/**
 * Generates a Yeastar-compliant, XML/SIP-safe 16-character strong SIP registration secret
 * containing uppercase, lowercase, and numeric characters.
 */
export function generateStrongSipSecret(): string {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const all = upper + lower + digits;
  const chars: string[] = [
    upper[crypto.randomInt(0, upper.length)],
    upper[crypto.randomInt(0, upper.length)],
    lower[crypto.randomInt(0, lower.length)],
    lower[crypto.randomInt(0, lower.length)],
    digits[crypto.randomInt(0, digits.length)],
    digits[crypto.randomInt(0, digits.length)],
  ];
  for (let i = chars.length; i < 16; i++) {
    chars.push(all[crypto.randomInt(0, all.length)]);
  }
  // Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/**
 * Pushes a new plaintext SIP registration password (`registerpassword`) to a Yeastar S-Series / P-Series
 * extension via REST API (`extension/update` + `system/apply`) so CKM Handler and the PBX share the exact secret.
 */
export async function pushExtensionSecretToYeastar(
  config: PbxSyncConfig,
  extNumber: string,
  newSecret: string
): Promise<{ ok: boolean; error?: string }> {
  const host = (config.host || '').replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  if (!host || !config.username || !config.secret) {
    return { ok: false, error: 'Yeastar API host, username, or secret is not configured.' };
  }
  const protocol = config.protocol || (config.port === 8088 ? 'http' : 'https');
  const port = config.port || 8260;
  const rawPath = config.apiPath ? config.apiPath.trim() : 'api/v2.0.0';
  const basePath = '/' + rawPath.replace(/^\/+|\/+$/g, '');
  const verifySsl = Boolean(config.verifySsl);

  let pw = decryptSecret(config.secret || '').trim();
  if (!/^[a-f0-9]{32}$/i.test(pw)) {
    pw = crypto.createHash('md5').update(pw).digest('hex').toLowerCase();
  } else {
    pw = pw.toLowerCase();
  }

  let loginRes: Record<string, any> | null = null;
  let activeProto = protocol;
  let activePort = port;
  try {
    loginRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/login`, 'POST', { username: config.username, password: pw }, undefined, verifySsl);
  } catch {
    activeProto = activeProto === 'https' ? 'http' : 'https';
    try {
      loginRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/login`, 'POST', { username: config.username, password: pw }, undefined, verifySsl);
    } catch (err: unknown) {
      return { ok: false, error: `Failed to connect to Yeastar API at ${host}:${activePort}: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  if (!loginRes || (loginRes.status !== 'Success' && !loginRes.token)) {
    return { ok: false, error: `Yeastar API login failed: ${loginRes?.errmsg || loginRes?.error || loginRes?.message || 'Invalid credentials'}` };
  }

  const token = loginRes.token;
  let updated = false;
  let lastError = 'Yeastar extension/update did not return Success.';

  for (const payload of [
    { number: extNumber, registerpassword: newSecret },
    { extid: extNumber, registerpassword: newSecret },
    { number: extNumber, regpassword: newSecret },
  ]) {
    try {
      const updRes = await pbxHttpRequest(activeProto, host, activePort, `${basePath}/extension/update`, 'POST', payload, token, verifySsl);
      if (updRes && (updRes.status === 'Success' || updRes.errcode === 0)) {
        updated = true;
        break;
      }
      if (updRes?.errmsg || updRes?.error || updRes?.message) {
        lastError = String(updRes.errmsg || updRes.error || updRes.message);
      }
    } catch (err: unknown) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }

  if (!updated) {
    return { ok: false, error: lastError };
  }

  // Apply configuration changes on Yeastar PBX so SIP registration accepts the new secret immediately
  try {
    await pbxHttpRequest(activeProto, host, activePort, `${basePath}/system/apply`, 'POST', {}, token, verifySsl);
  } catch {
    // Non-fatal: some P-Series firmwares auto-apply on update
  }

  return { ok: true };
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
    let timeoutTimer: NodeJS.Timeout;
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
    const complete = (found: SyncedExtension[]) => {
      if (completed) return;
      completed = true;
      cleanup();

      if (found.length === 0) {
        resolve({ success: true, count: 0, message: 'Connected to PBX via AMI, but no SIP extensions were returned. Check AMI user permissions or switch to Yeastar REST API.' });
        return;
      }

      const pbxId = ami.pbxId || 'default';
      let clearedHashCount = 0;
      const syncTx = systemDb.transaction((exts: SyncedExtension[]) => {
        const getExistingStmt = systemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?');
        const stmt = systemDb.prepare(`
          INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, pbx_id)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(extension) DO UPDATE SET
            display_name = excluded.display_name,
            email = CASE WHEN excluded.email != '' THEN excluded.email ELSE extensions.email END,
            sip_password = excluded.sip_password,
            pbx_id = excluded.pbx_id
        `);
        for (const ext of exts) {
          const existingRow = getExistingStmt.get(ext.extension) as { sip_password?: string } | undefined;
          const existingPlain = decryptSecret(existingRow?.sip_password || '').trim();
          const incomingPlain = String(ext.password || '').trim();
          // Only store real plaintext secrets. A 64-char hex web hash is not a
          // usable SIP password for MSuite SIP; keep a valid stored secret if
          // the PBX gave none.
          const finalStoredSecret = isUsableSipSecret(incomingPlain)
            ? encryptSecret(incomingPlain)
            : (isUsableSipSecret(existingPlain) ? encryptSecret(existingPlain) : '');
          if (isWebSha256Hash(existingPlain) && finalStoredSecret === '') clearedHashCount++;
          stmt.run(ext.extension, ext.username, finalStoredSecret, ext.displayName, ext.email || '', pbxId);
        }
      });

      syncTx(found);
      const added = found.length;
      const withSecrets = found.filter(ext => isUsableSipSecret(ext.password || '')).length;
      const hashNote = clearedHashCount ? `; ${clearedHashCount} invalid web hash(es) cleared` : '';

      resolve({
        success: true,
        count: added,
        message: `Successfully synced ${added} extension(s) from Asterisk/PBX AMI (${withSecrets} with SIP secrets${hashNote}).`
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
      listedExtensions = parseAmiOutput(buffer);
      buffer = '';
      const missing = listedExtensions.filter(ext => !ext.password).slice(0, 150);
      if (missing.length === 0) {
        complete(listedExtensions);
        return;
      }

      phase = 'secrets';
      for (const ext of missing) {
        // chan_sip structured peer + CLI, and PJSIP auth objects
        socket.write(`Action: SIPshowpeer\r\nPeer: ${ext.extension}\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: sip show peer ${ext.extension}\r\n\r\n`);
        socket.write(`Action: Command\r\nCommand: pjsip show auth ${ext.extension}\r\n\r\n`);
      }
      // Whole-config pull: covers PJSIP auths and FreePBX chan_sip regardless of naming
      socket.write(`Action: GetConfig\r\nFilename: pjsip.auth.conf\r\n\r\n`);
      socket.write(`Action: GetConfig\r\nFilename: sip_additional.conf\r\n\r\n`);
      socket.write(`Action: GetConfig\r\nFilename: sip.conf\r\n\r\n`);

      if (collectTimer) clearTimeout(collectTimer);
      collectTimer = setTimeout(finalizeSecrets, 2500);
    };

    timeoutTimer = setTimeout(() => {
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
        const digits = header[1].match(/\d{2,8}/);
        current = digits ? digits[0] : '';
        continue;
      }
      const kv = content.match(/^(?:password|secret)\s*=\s*(.+)$/i);
      if (kv && current) {
        const value = kv[1].trim();
        if (isUsableSipSecret(value)) secrets.set(current, value);
      }
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) continue;

    const owner = trimmed.match(/^\*?\s*(?:Peer|Name|ObjectName)\s*:\s*(\d{2,8})\b/i)
      || trimmed.match(/^Auth\s*:\s*(\d{2,8})\b/i);
    if (owner) {
      current = owner[1];
      continue;
    }

    const secret = trimmed.match(/^Secret\s*:\s*(\S+)/i) || trimmed.match(/^password\s*:\s*(\S+)/i);
    if (secret && current && isUsableSipSecret(secret[1])) {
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

  const addOrUpdateExt = (ext: string, name?: string, email?: string, password?: string) => {
    const cleanExt = ext.trim().replace(/^SIP\//i, '').replace(/^PJSIP\//i, '');
    if (!/^\d{2,8}$/.test(cleanExt)) return;
    const cleanPassword = isUsableSipSecret(password) ? String(password).trim() : '';

    let existing = extMap.get(cleanExt);
    if (!existing) {
      existing = {
        extension: cleanExt,
        username: cleanExt,
        displayName: name || `Extension ${cleanExt}`,
        password: cleanPassword,
        email: email || ''
      };
      extMap.set(cleanExt, existing);
    } else {
      if (name && name !== `Extension ${cleanExt}` && (!existing.displayName || existing.displayName.startsWith('Extension '))) {
        existing.displayName = name;
      }
      if (email && !existing.email) {
        existing.email = email;
      }
      if (cleanPassword && !existing.password) {
        existing.password = cleanPassword;
      }
    }
  };

  for (const line of lines) {
    const trimmed = line.trim();

    // 1. FreePBX / Asterisk AstDB: /AMPUSER/709/secret : <password>
    const ampSecretMatch = trimmed.match(/^\/AMPUSER\/(\d{2,8})\/secret\s*:\s*(.+)/i);
    if (ampSecretMatch) {
      addOrUpdateExt(ampSecretMatch[1], undefined, undefined, ampSecretMatch[2].trim());
      continue;
    }

    const ampPasswordMatch = trimmed.match(/^\/AMPUSER\/(\d{2,8})\/password\s*:\s*(.+)/i);
    if (ampPasswordMatch) {
      addOrUpdateExt(ampPasswordMatch[1], undefined, undefined, ampPasswordMatch[2].trim());
      continue;
    }

    // 2. FreePBX / Asterisk AstDB: /AMPUSER/709/email : user@example.com
    const ampEmailMatch = trimmed.match(/^\/AMPUSER\/(\d{2,8})\/email\s*:\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
    if (ampEmailMatch) {
      addOrUpdateExt(ampEmailMatch[1], undefined, ampEmailMatch[2].trim());
      continue;
    }

    const ampNameMatch = trimmed.match(/^\/AMPUSER\/(\d{2,8})\/cidname\s*:\s*(.+)/i);
    if (ampNameMatch) {
      addOrUpdateExt(ampNameMatch[1], ampNameMatch[2].trim());
      continue;
    }

    // 3. Asterisk Voicemail Users table: default 709 Danny Myers danny@example.com
    const vmMatch = trimmed.match(/^\s*\S+\s+(\d{2,8})\s+(.+?)\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/);
    if (vmMatch) {
      addOrUpdateExt(vmMatch[1], vmMatch[2].trim(), vmMatch[3].trim());
      continue;
    }

    // 4. Structured AMI Header Fields
    if (trimmed.startsWith('ObjectName:') || trimmed.startsWith('Peer:')) {
      const parts = trimmed.split(':');
      currentExt = parts[1]?.trim().replace(/^SIP\//i, '').replace(/^PJSIP\//i, '') || '';
    } else if (trimmed.startsWith('Callerid:') || trimmed.startsWith('Description:')) {
      const parts = trimmed.split(':');
      currentName = parts.slice(1).join(':').trim().replace(/["<>]/g, '') || '';
    } else if (trimmed.startsWith('Email:') || trimmed.startsWith('UserEmail:')) {
      const parts = trimmed.split(':');
      currentEmail = parts.slice(1).join(':').trim() || '';
    } else if (trimmed.startsWith('Secret:') || trimmed.startsWith('MD5Secret:')) {
      const parts = trimmed.split(':');
      currentSecret = parts.slice(1).join(':').trim() || '';
    } else if (trimmed.startsWith('Exten:')) {
      const parts = trimmed.split(':');
      const ext = parts[1]?.trim() || '';
      addOrUpdateExt(ext, `Extension ${ext}`);
    } else if (trimmed.startsWith('CallerIDNum:')) {
      const parts = trimmed.split(':');
      const ext = parts[1]?.trim() || '';
      addOrUpdateExt(ext, `Extension ${ext}`);
    }

    if (currentExt && /^\d{2,8}$/.test(currentExt)) {
      addOrUpdateExt(currentExt, currentName, currentEmail, currentSecret);
      currentExt = '';
      currentName = '';
      currentEmail = '';
      currentSecret = '';
    }

    // 4. Asterisk CLI "sip show peers" table parsing fallback
    const cliPeerMatch = trimmed.match(/^(\d{2,8})(?:\/\d+)?\s+/);
    if (cliPeerMatch) {
      const ext = cliPeerMatch[1];
      const tokens = trimmed.split(/\s+/);
      const possibleName = tokens.length > 5 ? tokens.slice(6).join(' ') : '';
      addOrUpdateExt(ext, possibleName || `Extension ${ext}`);
    }

    // 5. Asterisk CLI "pjsip show endpoints" table parsing fallback
    const cliEndpointMatch = trimmed.match(/^Endpoint:\s*(\d{2,8})(?:\/\d+)?/i);
    if (cliEndpointMatch) {
      addOrUpdateExt(cliEndpointMatch[1], `Extension ${cliEndpointMatch[1]}`);
    }

    // 6. Asterisk CLI "core show hints" parsing
    const hintMatch = trimmed.match(/^(\d{2,8})@/);
    if (hintMatch) {
      addOrUpdateExt(hintMatch[1], `Extension ${hintMatch[1]}`);
    }
  }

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

/**
 * Bulk-provisions strong 16-character SIP secrets onto Yeastar PBX for EVERY extension
 * on the target PBX core that currently lacks a stored secret, storing all secrets
 * encrypted at rest (AES-256-GCM) in system.db with a single login + single system/apply.
 */
export async function bulkProvisionMissingYeastarSecrets(
  pbxId: string = 'default'
): Promise<{ ok: boolean; provisioned: number; skipped: number; failed: number; errors: string[]; message: string }> {
  const inst = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(pbxId) as PbxInstanceRow | undefined;
  const cfg = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;

  const pbxType = (inst?.pbx_type || cfg?.pbx_type || 'yeastar_api') as PbxSyncConfig['type'];
  const apiHost = (inst?.api_host || inst?.host || cfg?.api_host || cfg?.pbx_server || '').trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  const apiPort = Number(inst?.api_port || cfg?.api_port || 8260);
  const apiUser = (inst?.api_user || cfg?.api_user || '').trim();
  const apiSecret = decryptSecret(inst?.api_secret || cfg?.api_secret || '').trim();
  const protocol = ((inst?.api_protocol || cfg?.api_protocol || (apiPort === 8088 ? 'http' : 'https')) as 'http' | 'https');
  const rawPath = (inst?.api_path || cfg?.api_path || 'api/v2.0.0').trim();
  const basePath = '/' + rawPath.replace(/^\/+|\/+$/g, '');
  const verifySsl = Boolean(inst?.verify_ssl ?? cfg?.verify_ssl ?? 0);

  if (pbxType !== 'yeastar_api' || !apiHost || !apiUser || !apiSecret) {
    return {
      ok: false,
      provisioned: 0,
      skipped: 0,
      failed: 0,
      errors: ['Yeastar REST API host, username, or secret is not configured.'],
      message: 'Yeastar REST API credentials must be configured to bulk-provision extension secrets.'
    };
  }

  const allExts = systemDb.prepare('SELECT extension, sip_password FROM extensions WHERE COALESCE(pbx_id, \'default\') = ? ORDER BY extension ASC').all(pbxId) as { extension: string; sip_password: string }[];
  const missingExts: string[] = [];
  let skipped = 0;

  for (const row of allExts) {
    const plain = decryptSecret(row.sip_password || '').trim();
    if (!isUsableSipSecret(plain)) {
      missingExts.push(row.extension);
    } else {
      skipped++;
    }
  }

  if (missingExts.length === 0) {
    return {
      ok: true,
      provisioned: 0,
      skipped,
      failed: 0,
      errors: [],
      message: `All ${skipped} extension(s) already have encrypted SIP secrets stored.`
    };
  }

  // Single login to Yeastar API
  let pw = apiSecret;
  if (!/^[a-f0-9]{32}$/i.test(pw)) {
    pw = crypto.createHash('md5').update(pw).digest('hex').toLowerCase();
  } else {
    pw = pw.toLowerCase();
  }

  let activeProto = protocol;
  let loginRes: Record<string, any> | null = null;
  try {
    loginRes = await pbxHttpRequest(activeProto, apiHost, apiPort, `${basePath}/login`, 'POST', { username: apiUser, password: pw }, undefined, verifySsl);
  } catch {
    activeProto = activeProto === 'https' ? 'http' : 'https';
    try {
      loginRes = await pbxHttpRequest(activeProto, apiHost, apiPort, `${basePath}/login`, 'POST', { username: apiUser, password: pw }, undefined, verifySsl);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, provisioned: 0, skipped, failed: missingExts.length, errors: [msg], message: `Failed to connect to Yeastar API: ${msg}` };
    }
  }

  if (!loginRes || (loginRes.status !== 'Success' && !loginRes.token)) {
    const errMsg = String(loginRes?.errmsg || loginRes?.error || loginRes?.message || 'Invalid API credentials');
    return { ok: false, provisioned: 0, skipped, failed: missingExts.length, errors: [errMsg], message: `Yeastar API login failed: ${errMsg}` };
  }

  const token = loginRes.token;
  const updStmt = systemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?');
  let provisioned = 0;
  let failed = 0;
  const errors: string[] = [];

  for (const extNumber of missingExts) {
    const generatedSecret = generateStrongSipSecret();
    let updated = false;
    let lastErr = 'extension/update rejected';

    for (const payload of [
      { number: extNumber, registerpassword: generatedSecret },
      { extid: extNumber, registerpassword: generatedSecret },
    ]) {
      try {
        const updRes = await pbxHttpRequest(activeProto, apiHost, apiPort, `${basePath}/extension/update`, 'POST', payload, token, verifySsl);
        if (updRes && (updRes.status === 'Success' || updRes.errcode === 0)) {
          updated = true;
          break;
        }
        if (updRes?.errmsg || updRes?.error || updRes?.message) {
          lastErr = String(updRes.errmsg || updRes.error || updRes.message);
        }
      } catch (err: unknown) {
        lastErr = err instanceof Error ? err.message : String(err);
      }
    }

    if (updated) {
      updStmt.run(encryptSecret(generatedSecret), extNumber);
      provisioned++;
    } else {
      failed++;
      if (errors.length < 10) errors.push(`Ext ${extNumber}: ${lastErr}`);
    }
  }

  // Single system/apply at end of batch
  if (provisioned > 0) {
    try {
      await pbxHttpRequest(activeProto, apiHost, apiPort, `${basePath}/system/apply`, 'POST', {}, token, verifySsl);
    } catch {
      // non-fatal
    }
    broadcastDeviceLog('PBX', 'SUCCESS', `[Bulk Auto-Secret] Provisioned & encrypted ${provisioned} extension SIP secret(s) on Yeastar PBX (${skipped} already stored, ${failed} failed).`, {
      deviceIdentifier: apiHost,
      metadata: { pbxId, provisioned, skipped, failed }
    });
    logActivity('PBX_BULK_SECRETS', `Provisioned & encrypted ${provisioned} extension SIP secret(s) on [${pbxId}] (${skipped} skipped, ${failed} failed).`, '127.0.0.1');
  }

  return {
    ok: failed === 0 || provisioned > 0,
    provisioned,
    skipped,
    failed,
    errors,
    message: `Provisioned & encrypted ${provisioned} extension secret(s) on Yeastar PBX (${skipped} already had secrets${failed > 0 ? `, ${failed} failed` : ''}).`
  };
}
