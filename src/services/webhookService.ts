import crypto from 'crypto';
import http from 'http';
import https from 'https';
import systemDb, { logActivity } from '../database/systemDb';
import { encryptSecret, decryptSecret } from './credentialCrypto';
import { broadcastDeviceLog } from './telemetryStream';
import { assertSafeDownloadUrl, resolvePublicDownloadHost } from './urlSafety';

export interface WebhookSubscription {
  id: number;
  name: string;
  url: string;
  events: string;
  signing_secret: string;
  is_active: number;
  created_at: string;
}

export interface WebhookDeliveryRecord {
  id: number;
  webhook_id: number;
  event_type: string;
  delivery_id: string;
  status_code: number;
  success: number;
  response_excerpt: string;
  attempt_count: number;
  created_at: string;
}

systemDb.exec(`
  CREATE TABLE IF NOT EXISTS api_webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    events TEXT NOT NULL DEFAULT '["*"]',
    signing_secret TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    status_code INTEGER DEFAULT 0,
    success INTEGER DEFAULT 0,
    response_excerpt TEXT DEFAULT '',
    attempt_count INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (webhook_id) REFERENCES api_webhooks (id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_wh ON webhook_deliveries (webhook_id, id DESC);
`);

/**
 * Generates an HMAC-SHA256 webhook signature over `${timestamp}.${rawBody}`.
 */
export function signWebhookPayload(secret: string, timestamp: string, rawBody: string): string {
  const hmac = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex');
  return `sha256=${hmac}`;
}

export function verifyWebhookSignature(secret: string, timestamp: string, rawBody: string, providedSig: string): boolean {
  const expected = signWebhookPayload(secret, timestamp, rawBody);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(String(providedSig || ''), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function createWebhook(
  name: string,
  url: string,
  events: string[] = ['*']
): { id: number; name: string; url: string; events: string[]; signingSecret: string } {
  const cleanName = String(name || '').trim().substring(0, 80);
  const cleanUrl = String(url || '').trim();
  if (!cleanName || !cleanUrl) {
    throw new Error('Webhook name and valid http(s):// URL are required.');
  }
  assertSafeDownloadUrl(cleanUrl);
  const cleanEvents = Array.isArray(events) && events.length > 0
    ? [...new Set(events.map(e => String(e).trim()).filter(Boolean))]
    : ['*'];
  const rawSecret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
  const info = systemDb.prepare(`
    INSERT INTO api_webhooks (name, url, events, signing_secret)
    VALUES (?, ?, ?, ?)
  `).run(cleanName, cleanUrl, JSON.stringify(cleanEvents), encryptSecret(rawSecret));

  logActivity('WEBHOOK_CREATED', `Registered outbound webhook "${cleanName}" -> ${cleanUrl}`, '127.0.0.1');
  return {
    id: Number(info.lastInsertRowid),
    name: cleanName,
    url: cleanUrl,
    events: cleanEvents,
    signingSecret: rawSecret
  };
}

export function listWebhooks() {
  const rows = systemDb.prepare('SELECT id, name, url, events, is_active, created_at FROM api_webhooks ORDER BY id DESC').all() as Array<Omit<WebhookSubscription, 'signing_secret'>>;
  return rows.map(r => {
    let eventsList: string[] = [];
    try { eventsList = JSON.parse(r.events || '[]'); } catch {}
    return { ...r, events_list: eventsList };
  });
}

export function deleteWebhook(id: number): boolean {
  const res = systemDb.prepare('DELETE FROM api_webhooks WHERE id = ?').run(id);
  return res.changes > 0;
}

export function listWebhookDeliveries(webhookId: number, limit: number = 25): WebhookDeliveryRecord[] {
  return systemDb.prepare(`
    SELECT * FROM webhook_deliveries
    WHERE webhook_id = ?
    ORDER BY id DESC
    LIMIT ?
  `).all(webhookId, Math.min(Math.max(1, limit), 100)) as WebhookDeliveryRecord[];
}

async function sendSingleDelivery(
  url: string,
  eventType: string,
  deliveryId: string,
  timestamp: string,
  signature: string,
  rawBody: string
): Promise<{ ok: boolean; statusCode: number; excerpt: string }> {
  try {
    const parsed = assertSafeDownloadUrl(url);
    const resolved = await resolvePublicDownloadHost(parsed.hostname);
    const pinned = resolved[0];

    return await new Promise((resolve) => {
      const lib = parsed.protocol === 'https:' ? https : http;
      const req = lib.request({
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'POST',
        timeout: 6000,
        lookup: (_hostname, opts, cb) => {
          if (opts && (opts as { all?: boolean }).all) {
            (cb as unknown as (err: Error | null, addresses: Array<{ address: string; family: number }>) => void)(null, [{ address: pinned.address, family: pinned.family }]);
          } else {
            cb(null, pinned.address, pinned.family);
          }
        },
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(rawBody),
          'User-Agent': 'MSuite-Handler-Webhook/2.2',
          'X-MSuite-Event': eventType,
          'X-MSuite-Delivery-Id': deliveryId,
          'X-MSuite-Timestamp': timestamp,
          'X-MSuite-Signature': signature
        }
      }, (res) => {
        let data = '';
        res.on('data', c => { if (data.length < 512) data += c; });
        res.on('end', () => {
          const code = res.statusCode || 0;
          resolve({ ok: code >= 200 && code < 300, statusCode: code, excerpt: data.slice(0, 240) });
        });
      });
      req.on('error', (err) => resolve({ ok: false, statusCode: 0, excerpt: err.message.slice(0, 240) }));
      req.on('timeout', () => { req.destroy(); resolve({ ok: false, statusCode: 0, excerpt: 'Request timed out (6s)' }); });
      req.write(rawBody);
      req.end();
    });
  } catch (err: unknown) {
    return { ok: false, statusCode: 0, excerpt: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Dispatches an event to all matching active outbound webhooks with HMAC-SHA256 signing
 * and up to 3 delivery attempts with exponential backoff.
 */
export async function dispatchWebhookEvent(
  eventType: string,
  data: Record<string, unknown>,
  specificWebhookId?: number
): Promise<{ delivered: number; failed: number }> {
  const subs = (specificWebhookId
    ? systemDb.prepare('SELECT * FROM api_webhooks WHERE id = ?').all(specificWebhookId)
    : systemDb.prepare('SELECT * FROM api_webhooks WHERE is_active = 1').all()
  ) as WebhookSubscription[];

  let delivered = 0;
  let failed = 0;
  const insertDelivery = systemDb.prepare(`
    INSERT INTO webhook_deliveries (webhook_id, event_type, delivery_id, status_code, success, response_excerpt, attempt_count)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  for (const sub of subs) {
    let subscribedEvents: string[] = [];
    try { subscribedEvents = JSON.parse(sub.events || '[]'); } catch {}
    if (!specificWebhookId && !subscribedEvents.includes('*') && !subscribedEvents.includes(eventType)) {
      continue;
    }

    const deliveryId = `dlv_${crypto.randomBytes(8).toString('hex')}`;
    const timestamp = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({
      event: eventType,
      delivery_id: deliveryId,
      timestamp: new Date().toISOString(),
      data
    });
    const secret = decryptSecret(sub.signing_secret);
    const signature = signWebhookPayload(secret, timestamp, rawBody);

    let result = { ok: false, statusCode: 0, excerpt: '' };
    let attempts = 0;
    for (let attempt = 1; attempt <= 3; attempt++) {
      attempts = attempt;
      result = await sendSingleDelivery(sub.url, eventType, deliveryId, timestamp, signature, rawBody);
      if (result.ok) break;
      if (attempt < 3) {
        await new Promise(r => setTimeout(r, attempt * 600));
      }
    }

    try {
      insertDelivery.run(sub.id, eventType, deliveryId, result.statusCode, result.ok ? 1 : 0, result.excerpt, attempts);
    } catch {}

    if (result.ok) {
      delivered++;
    } else {
      failed++;
      broadcastDeviceLog('SYSTEM', 'WARN', `[Webhook] Delivery failed for "${sub.name}" (${eventType}) after ${attempts} attempt(s): HTTP ${result.statusCode} ${result.excerpt}`, {
        deviceIdentifier: `Webhook #${sub.id}`
      });
    }
  }

  return { delivered, failed };
}
