import crypto from 'crypto';
import { Request, Response, NextFunction } from 'express';
import systemDb, { logActivity } from '../database/systemDb';
import { ServerConfigRow } from '../types/models';

export interface ScopedApiKeyRecord {
  id: number;
  name: string;
  key_prefix: string;
  key_hash: string;
  scopes: string;
  rate_limit_rpm: number;
  is_active: number;
  last_used_at: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface ApiKeyContext {
  id: number | 'master';
  name: string;
  scopes: string[];
  rateLimitRpm: number;
}

export interface ApiKeyRequest extends Request {
  apiKeyContext?: ApiKeyContext;
}

// Ensure scoped API key table exists (idempotent)
systemDb.exec(`
  CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT UNIQUE NOT NULL,
    scopes TEXT NOT NULL DEFAULT '["*"]',
    rate_limit_rpm INTEGER NOT NULL DEFAULT 120,
    is_active INTEGER NOT NULL DEFAULT 1,
    last_used_at DATETIME,
    expires_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys (key_hash);
`);

export const VALID_API_SCOPES = [
  '*',
  'read:extensions',
  'write:extensions',
  'read:credentials',
  'provision:pins',
  'read:handsets',
  'write:handsets',
  'read:pbx',
  'sync:pbx',
  'read:directory',
  'read:routers',
  'read:telemetry',
  'webhooks:manage',
  'internal:bus'
] as const;

// In-memory sliding-window rate limiter per key
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of rateBuckets.entries()) {
    if (now >= b.resetAt) rateBuckets.delete(k);
  }
}, 5 * 60 * 1000).unref();

function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

function safeEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export function createScopedApiKey(
  name: string,
  scopes: string[] = ['*'],
  rateLimitRpm: number = 120,
  expiresInDays?: number
): { id: number; name: string; rawKey: string; keyPrefix: string; scopes: string[]; rateLimitRpm: number; expiresAt: string | null } {
  const cleanName = String(name || '').trim().substring(0, 80);
  if (!cleanName) throw new Error('API key name is required.');

  const cleanScopes = Array.isArray(scopes) && scopes.length > 0
    ? [...new Set(scopes.map(s => String(s).trim()).filter(Boolean))]
    : ['*'];

  const rawKey = `msk_${crypto.randomBytes(24).toString('hex')}`;
  const keyPrefix = rawKey.slice(0, 12);
  const keyHash = hashApiKey(rawKey);
  const rpm = Math.max(10, Math.min(5000, Number(rateLimitRpm) || 120));
  const expiresAt = expiresInDays && expiresInDays > 0
    ? new Date(Date.now() + expiresInDays * 24 * 3600 * 1000).toISOString()
    : null;

  const info = systemDb.prepare(`
    INSERT INTO api_keys (name, key_prefix, key_hash, scopes, rate_limit_rpm, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(cleanName, keyPrefix, keyHash, JSON.stringify(cleanScopes), rpm, expiresAt);

  logActivity('API_KEY_CREATED', `Created scoped API key "${cleanName}" (${keyPrefix}...) with scopes [${cleanScopes.join(', ')}]`, '127.0.0.1');

  return {
    id: Number(info.lastInsertRowid),
    name: cleanName,
    rawKey,
    keyPrefix,
    scopes: cleanScopes,
    rateLimitRpm: rpm,
    expiresAt
  };
}

export function listScopedApiKeys(): Array<Omit<ScopedApiKeyRecord, 'key_hash'> & { scopes_list: string[] }> {
  const rows = systemDb.prepare(`
    SELECT id, name, key_prefix, scopes, rate_limit_rpm, is_active, last_used_at, expires_at, created_at
    FROM api_keys
    ORDER BY id DESC
  `).all() as Array<Omit<ScopedApiKeyRecord, 'key_hash'>>;

  return rows.map(r => {
    let parsed: string[] = [];
    try { parsed = JSON.parse(r.scopes || '[]'); } catch {}
    return { ...r, scopes_list: parsed };
  });
}

export function revokeScopedApiKey(id: number): boolean {
  const res = systemDb.prepare('DELETE FROM api_keys WHERE id = ?').run(id);
  if (res.changes > 0) {
    logActivity('API_KEY_REVOKED', `Revoked scoped API key #${id}`, '127.0.0.1');
    return true;
  }
  return false;
}

export function verifyApiKey(rawKey: string): ApiKeyContext | null {
  const clean = String(rawKey || '').trim();
  if (!clean) return null;

  // 1. Check scoped API keys table first
  const keyHash = hashApiKey(clean);
  const row = systemDb.prepare('SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1').get(keyHash) as ScopedApiKeyRecord | undefined;
  if (row) {
    if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) {
      return null;
    }
    try {
      systemDb.prepare('UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?').run(row.id);
    } catch {}
    let scopes: string[] = [];
    try { scopes = JSON.parse(row.scopes || '[]'); } catch {}
    return {
      id: row.id,
      name: row.name,
      scopes,
      rateLimitRpm: row.rate_limit_rpm || 120
    };
  }

  // 2. Backwards-compatible fallback: master server_config.api_key
  const cfg = systemDb.prepare('SELECT api_key FROM server_config WHERE id = 1').get() as Pick<ServerConfigRow, 'api_key'> | undefined;
  if (cfg?.api_key && safeEqual(clean, cfg.api_key)) {
    return {
      id: 'master',
      name: 'Master Server API Key',
      scopes: ['*'],
      rateLimitRpm: 600
    };
  }

  return null;
}

export function hasApiScope(ctx: ApiKeyContext | undefined, requiredScope: string): boolean {
  if (!ctx) return false;
  return ctx.scopes.includes('*') || ctx.scopes.includes(requiredScope);
}

/**
 * Express middleware authenticating X-API-Key / Bearer token, enforcing required scope,
 * and applying per-key sliding-window rate limits with standard X-RateLimit-* headers.
 */
export function requireApiScope(requiredScope: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const authHeader = String(req.headers['authorization'] || '');
    const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const headerKey = String(req.headers['x-api-key'] || bearer || '').trim();

    if (!headerKey) {
      return res.status(401).json({
        ok: false,
        error: 'API key required. Supply via X-API-Key header or Authorization: Bearer <key>.'
      });
    }

    const ctx = verifyApiKey(headerKey);
    if (!ctx) {
      return res.status(403).json({ ok: false, error: 'Invalid, revoked, or expired API key.' });
    }

    if (!hasApiScope(ctx, requiredScope)) {
      return res.status(403).json({
        ok: false,
        error: `Insufficient API key scope. Required scope: "${requiredScope}".`
      });
    }

    // Per-key rate limit (1-minute window)
    const bucketKey = `${ctx.id}`;
    const now = Date.now();
    let bucket = rateBuckets.get(bucketKey);
    if (!bucket || now >= bucket.resetAt) {
      bucket = { count: 0, resetAt: now + 60_000 };
      rateBuckets.set(bucketKey, bucket);
    }
    bucket.count++;

    const remaining = Math.max(0, ctx.rateLimitRpm - bucket.count);
    res.setHeader('X-RateLimit-Limit', String(ctx.rateLimitRpm));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));

    if (bucket.count > ctx.rateLimitRpm) {
      return res.status(429).json({
        ok: false,
        error: `API rate limit exceeded (${ctx.rateLimitRpm} req/min). Retry after ${Math.ceil((bucket.resetAt - now) / 1000)}s.`
      });
    }

    (req as ApiKeyRequest).apiKeyContext = ctx;
    return next();
  };
}
