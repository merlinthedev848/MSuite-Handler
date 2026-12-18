import crypto from 'crypto';
import http from 'http';
import https from 'https';
import systemDb from '../database/systemDb';
import { UserLicenseRow, UserLicenseStatus } from '../types/models';
import { assertSafeDownloadUrl, resolvePublicDownloadHost } from './urlSafety';

export interface LicenseAuthorizationResult {
  authorized: boolean;
  code: 'OK' | 'LICENSE_REQUIRED' | 'LICENSE_SUSPENDED' | 'LICENSE_REVOKED' | 'LICENSE_EXPIRED';
  message: string;
  license?: UserLicenseRow;
}

const VALID_STATUSES = new Set<UserLicenseStatus>(['active', 'suspended', 'revoked', 'expired']);

/**
 * Generates a unique, human-readable per-user license key tied to an extension.
 */
export function generateUserLicenseKey(extension: string): string {
  const extClean = String(extension).replace(/[^a-zA-Z0-9]/g, '').slice(0, 10) || 'EXT';
  const seg1 = crypto.randomBytes(3).toString('hex').toUpperCase();
  const seg2 = crypto.randomBytes(3).toString('hex').toUpperCase();
  const seg3 = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `MSUITE-${extClean}-${seg1}-${seg2}-${seg3}`;
}

export function normalizeLicenseStatus(status: unknown): UserLicenseStatus {
  const s = String(status || 'active').trim().toLowerCase() as UserLicenseStatus;
  return VALID_STATUSES.has(s) ? s : 'active';
}

export function isLicenseExpired(expiresAt: string | null | undefined): boolean {
  if (!expiresAt) return false;
  const ts = new Date(expiresAt).getTime();
  return Number.isFinite(ts) && ts <= Date.now();
}

/**
 * Returns the most relevant license row for an extension (preferring active licenses).
 */
export function getLicenseForExtension(extension: string): UserLicenseRow | undefined {
  const rows = systemDb.prepare(`
    SELECT * FROM user_licenses
    WHERE extension = ?
    ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, id DESC
  `).all(String(extension).trim()) as UserLicenseRow[];
  return rows[0];
}

/**
 * Authorizes whether an extension is licensed for provisioning & softphone activation.
 */
export function authorizeExtensionLicense(extension: string): LicenseAuthorizationResult {
  const lic = getLicenseForExtension(extension);
  if (!lic) {
    return {
      authorized: false,
      code: 'LICENSE_REQUIRED',
      message: `Extension ${extension} does not have an assigned user license. An administrator must assign an active license before provisioning.`
    };
  }

  if (lic.status === 'revoked') {
    return {
      authorized: false,
      code: 'LICENSE_REVOKED',
      message: `The license for Extension ${extension} has been revoked.`,
      license: lic
    };
  }

  if (lic.status === 'suspended') {
    return {
      authorized: false,
      code: 'LICENSE_SUSPENDED',
      message: `The license for Extension ${extension} is currently suspended.`,
      license: lic
    };
  }

  if (lic.status === 'expired' || isLicenseExpired(lic.expires_at)) {
    if (lic.status !== 'expired') {
      systemDb.prepare("UPDATE user_licenses SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(lic.id);
      lic.status = 'expired';
    }
    return {
      authorized: false,
      code: 'LICENSE_EXPIRED',
      message: `The license for Extension ${extension} has expired.`,
      license: lic
    };
  }

  return {
    authorized: true,
    code: 'OK',
    message: 'User license is active.',
    license: lic
  };
}

/**
 * Increments active device count and updates verification timestamp on successful provisioning.
 */
export function recordLicenseActivation(licenseId: number): void {
  systemDb.prepare(`
    UPDATE user_licenses
    SET active_devices = active_devices + 1,
        last_verified_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(licenseId);
}

/**
 * Assigns or updates a per-user license for an extension.
 */
export function assignUserLicense(params: {
  extension: string;
  licenseKey?: string;
  plan?: string;
  maxDevices?: number;
  expiresAt?: string | null;
  status?: UserLicenseStatus;
  assignedBy?: string;
  notes?: string;
}): UserLicenseRow {
  const ext = String(params.extension).trim();
  const key = (params.licenseKey || '').trim() || generateUserLicenseKey(ext);
  const plan = String(params.plan || 'standard').trim() || 'standard';
  const maxDevices = params.maxDevices !== undefined ? Math.max(0, Math.min(1000, Number(params.maxDevices) || 0)) : 0;
  const status = normalizeLicenseStatus(params.status || 'active');
  const expiresAt = params.expiresAt ? String(params.expiresAt).trim() : null;
  const assignedBy = String(params.assignedBy || 'admin').trim();
  const notes = String(params.notes || '').trim();

  const existing = getLicenseForExtension(ext);
  if (existing && !params.licenseKey) {
    systemDb.prepare(`
      UPDATE user_licenses
      SET status = ?, plan = ?, max_devices = ?, expires_at = ?, assigned_by = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(status, plan, maxDevices, expiresAt, assignedBy, notes, existing.id);
    return systemDb.prepare('SELECT * FROM user_licenses WHERE id = ?').get(existing.id) as UserLicenseRow;
  }

  const res = systemDb.prepare(`
    INSERT INTO user_licenses (license_key, extension, status, plan, max_devices, expires_at, assigned_by, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(key, ext, status, plan, maxDevices, expiresAt, assignedBy, notes);

  return systemDb.prepare('SELECT * FROM user_licenses WHERE id = ?').get(res.lastInsertRowid) as UserLicenseRow;
}

/**
 * Looks up a license key in user_licenses and validates its status and expiry.
 */
export function verifyUserLicenseKey(licenseKey: string): LicenseAuthorizationResult {
  const key = String(licenseKey || '').trim();
  if (!key) {
    return {
      authorized: false,
      code: 'LICENSE_REQUIRED',
      message: 'A license key is required.'
    };
  }

  const lic = systemDb.prepare('SELECT * FROM user_licenses WHERE LOWER(license_key) = LOWER(?)').get(key) as UserLicenseRow | undefined;
  if (!lic) {
    return {
      authorized: false,
      code: 'LICENSE_REQUIRED',
      message: 'License key not found.'
    };
  }

  if (lic.status === 'revoked') {
    return { authorized: false, code: 'LICENSE_REVOKED', message: 'The license key has been revoked.', license: lic };
  }
  if (lic.status === 'suspended') {
    return { authorized: false, code: 'LICENSE_SUSPENDED', message: 'The license key is currently suspended.', license: lic };
  }
  if (lic.status === 'expired' || isLicenseExpired(lic.expires_at)) {
    if (lic.status !== 'expired') {
      systemDb.prepare("UPDATE user_licenses SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE id = ?").run(lic.id);
      lic.status = 'expired';
    }
    return { authorized: false, code: 'LICENSE_EXPIRED', message: 'The license key has expired.', license: lic };
  }

  systemDb.prepare('UPDATE user_licenses SET last_verified_at = CURRENT_TIMESTAMP WHERE id = ?').run(lic.id);
  return { authorized: true, code: 'OK', message: 'License verified successfully.', license: lic };
}

/**
 * Issues active per-user licenses for all extensions that currently have no license row.
 */
export function bulkIssueLicensesForUnlicensed(params?: {
  plan?: string;
  maxDevices?: number;
  assignedBy?: string;
}): { issued: number; extensions: string[] } {
  const rows = systemDb.prepare(`
    SELECT e.extension
    FROM extensions e
    WHERE NOT EXISTS (SELECT 1 FROM user_licenses ul WHERE ul.extension = e.extension)
    ORDER BY e.extension ASC
  `).all() as Array<{ extension: string }>;

  const issuedExts: string[] = [];
  for (const r of rows) {
    assignUserLicense({
      extension: r.extension,
      plan: params?.plan || 'standard',
      maxDevices: params?.maxDevices || 3,
      status: 'active',
      assignedBy: params?.assignedBy || 'bulk-issue'
    });
    issuedExts.push(r.extension);
  }
  return { issued: issuedExts.length, extensions: issuedExts };
}

/**
 * Pulls per-user license records from a configured Accounts/Billing endpoint
 * (ACCOUNTS_LICENSE_SYNC_URL + ACCOUNTS_API_KEY) and syncs them into user_licenses.
 */
export async function syncLicensesFromAccountsServer(
  customUrl?: string,
  customApiKey?: string
): Promise<{ ok: boolean; synced: number; skipped: number; message: string }> {
  const syncUrl = String(customUrl || process.env.ACCOUNTS_LICENSE_SYNC_URL || '').trim();
  const apiKey = String(customApiKey || process.env.ACCOUNTS_API_KEY || '').trim();
  if (!syncUrl) {
    return { ok: false, synced: 0, skipped: 0, message: 'ACCOUNTS_LICENSE_SYNC_URL is not configured.' };
  }

  const parsed = assertSafeDownloadUrl(syncUrl);
  const resolved = await resolvePublicDownloadHost(parsed.hostname);
  const pinned = resolved[0];
  const lib = parsed.protocol === 'https:' ? https : http;

  const rawJson = await new Promise<string>((resolve, reject) => {
    const req = lib.request({
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: 'GET',
      timeout: 10000,
      lookup: (_h, opts, cb) => {
        if (opts && (opts as { all?: boolean }).all) {
          (cb as unknown as (err: Error | null, addresses: Array<{ address: string; family: number }>) => void)(null, [{ address: pinned.address, family: pinned.family }]);
        } else {
          cb(null, pinned.address, pinned.family);
        }
      },
      headers: {
        'Accept': 'application/json',
        ...(apiKey ? { 'Authorization': `Bearer ${apiKey}`, 'X-API-Key': apiKey } : {})
      }
    }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => {
        if ((res.statusCode || 500) >= 400) {
          return reject(new Error(`Accounts server returned HTTP ${res.statusCode}`));
        }
        resolve(body);
      });
    });
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(); reject(new Error('Accounts server request timed out.')); });
    req.end();
  });

  const payload = JSON.parse(rawJson) as { licenses?: Array<Record<string, unknown>> } | Array<Record<string, unknown>>;
  const items = Array.isArray(payload) ? payload : (Array.isArray(payload?.licenses) ? payload.licenses : []);

  let synced = 0;
  let skipped = 0;
  const extExistsStmt = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?');
  for (const item of items) {
    const ext = String(item.extension || '').trim();
    const key = String(item.license_key || item.licenseKey || '').trim();
    if (!ext || !extExistsStmt.get(ext)) {
      skipped++;
      continue;
    }
    assignUserLicense({
      extension: ext,
      licenseKey: key || undefined,
      status: normalizeLicenseStatus(item.status || 'active'),
      plan: String(item.plan || 'standard'),
      maxDevices: Number(item.max_devices || item.maxDevices || 3),
      expiresAt: item.expires_at ? String(item.expires_at) : (item.expiresAt ? String(item.expiresAt) : null),
      assignedBy: 'accounts-sync',
      notes: String(item.notes || 'Synced from Accounts server')
    });
    synced++;
  }

  return { ok: true, synced, skipped, message: `Synced ${synced} license(s) from Accounts server (${skipped} skipped).` };
}
