import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import systemDb, { logActivity } from '../database/systemDb';
import { APP_SECRET_KEY, APP_VERSION, SERVER_DOMAIN } from '../config';
import { verifyApiKey, hasApiScope } from '../services/apiKeyService';
import { decryptSecret, encryptTransportEnvelope, isUsableSipSecretForExtension } from '../services/credentialCrypto';
import { getActiveSoftphones, getSocketStats, broadcastToSoftphones } from '../services/socketService';
import { broadcastDeviceLog } from '../services/telemetryStream';
import { dispatchWebhookEvent } from '../services/webhookService';
import { resolvePublicBaseUrl } from '../services/publicUrl';
import { runAutoPbxSync, resolvePbxEndpoint } from '../services/pbxSyncService';
import { runDatabaseBackup } from '../services/backupService';
import { ServerConfigRow } from '../types/models';

const router = Router();

const INTERNAL_SECRET = (process.env.INTERNAL_API_SECRET || '').trim() || APP_SECRET_KEY;

function safeEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

/**
 * Internal Service-to-Service Authentication Middleware
 * Accepts X-MSuite-Internal-Secret (matching INTERNAL_API_SECRET or APP_SECRET_KEY)
 * OR a scoped API key with "internal:bus" or "*" scope.
 */
function internalServiceAuth(req: Request, res: Response, next: NextFunction) {
  const internalHeader = String(req.headers['x-msuite-internal-secret'] || '').trim();
  if (internalHeader && (safeEqual(internalHeader, INTERNAL_SECRET) || safeEqual(internalHeader, APP_SECRET_KEY))) {
    return next();
  }

  const authHeader = String(req.headers['authorization'] || '');
  const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const apiKey = String(req.headers['x-api-key'] || bearer || '').trim();
  if (apiKey) {
    const ctx = verifyApiKey(apiKey);
    if (ctx && hasApiScope(ctx, 'internal:bus')) {
      return next();
    }
  }

  return res.status(401).json({
    ok: false,
    error: 'Internal service authentication required (X-MSuite-Internal-Secret or scoped API key with internal:bus).'
  });
}

// 1. Deep Internal Telemetry & Health
router.get('/api/internal/health', internalServiceAuth, (req: Request, res: Response) => {
  const mem = process.memoryUsage();
  const extCount = (systemDb.prepare('SELECT COUNT(*) as c FROM extensions').get() as { c: number }).c;
  const pbxCores = systemDb.prepare('SELECT id, name, host, sip_port, last_ping_status, last_ping_rtt, last_sync_status, last_sync_at FROM pbx_instances WHERE is_active = 1').all();
  return res.json({
    ok: true,
    service: 'msuite-handler',
    version: APP_VERSION,
    domain: SERVER_DOMAIN,
    uptimeSeconds: Math.round(process.uptime()),
    memoryMb: {
      rss: Math.round(mem.rss / 1024 / 1024),
      heapUsed: Math.round(mem.heapUsed / 1024 / 1024)
    },
    sockets: getSocketStats(),
    extensions: extCount,
    pbxCores,
    timestamp: new Date().toISOString()
  });
});

// 2. Encrypted Internal Credential Resolution (CKM-ENC-V1 AES-256-GCM ONLY — never plaintext on wire)
router.post('/api/internal/credentials/resolve', internalServiceAuth, (req: Request, res: Response) => {
  const rawList: string[] = Array.isArray(req.body?.extensions)
    ? req.body.extensions.map((e: unknown) => String(e).trim())
    : (req.body?.extension ? [String(req.body.extension).trim()] : []);

  if (rawList.length === 0 || rawList.length > 100) {
    return res.status(400).json({ ok: false, error: 'Provide 1 to 100 extension numbers in "extension" or "extensions".' });
  }

  const cfg = systemDb.prepare('SELECT data_handler_url, pbx_server, pbx_port, pbx_transport FROM server_config WHERE id = 1').get() as Partial<ServerConfigRow> | undefined;
  const stmt = systemDb.prepare(`
    SELECT e.extension, e.sip_username, e.sip_password, e.display_name, e.email, e.customer_name, e.is_active, e.pbx_id
    FROM extensions e
    WHERE e.extension = ?
  `);

  const resolved: Array<Record<string, unknown>> = [];
  const missing: string[] = [];

  for (const extNum of rawList) {
    const row = stmt.get(extNum) as Record<string, any> | undefined;
    if (!row) {
      missing.push(extNum);
      continue;
    }
    const plainPass = decryptSecret(String(row.sip_password || '')).trim();
    if (!isUsableSipSecretForExtension(plainPass, String(row.extension))) {
      missing.push(extNum);
      continue;
    }
    const endpoint = resolvePbxEndpoint(row.pbx_id);
    const port = endpoint.port === 5080 ? 5060 : endpoint.port;
    resolved.push({
      extension: row.extension,
      username: row.sip_username,
      auth_name: row.sip_username,
      password: plainPass,
      display_name: row.display_name,
      email: row.email || '',
      customer_name: row.customer_name || '',
      server: endpoint.server || cfg?.pbx_server || '',
      port: port || cfg?.pbx_port || 5060,
      domain: endpoint.server || cfg?.pbx_server || '',
      transport: endpoint.transport || cfg?.pbx_transport || 'UDP',
      data_handler_url: resolvePublicBaseUrl(cfg?.data_handler_url)
    });
  }

  const transportSecret = String(req.headers['x-msuite-internal-secret'] || '').trim() || INTERNAL_SECRET;
  const envelope = encryptTransportEnvelope({ credentials: resolved, missing }, transportSecret, 'app_secret');

  return res.json({
    ok: true,
    count: resolved.length,
    missing,
    encryption: 'CKM-ENC-V1',
    envelope
  });
});

// 3. Internal Event Bus Publisher (Telemetry Stream + Socket.IO + Signed Outbound Webhooks)
router.post('/api/internal/events/publish', internalServiceAuth, async (req: Request, res: Response) => {
  const eventType = String(req.body?.event || 'internal.event').trim().substring(0, 80);
  const source = String(req.body?.source || 'msuite-internal').trim().substring(0, 64);
  const level = (['INFO', 'SUCCESS', 'WARN', 'ERROR'].includes(String(req.body?.level || '').toUpperCase())
    ? String(req.body.level).toUpperCase()
    : 'INFO') as 'INFO' | 'SUCCESS' | 'WARN' | 'ERROR';
  const message = String(req.body?.message || `Internal event [${eventType}] from ${source}`).trim();
  const data = (req.body?.data && typeof req.body.data === 'object') ? req.body.data : {};
  const fanoutWebhooks = req.body?.fanoutWebhooks !== false;
  const emitSockets = req.body?.emitSockets !== false;

  broadcastDeviceLog('SYSTEM', level, `[Internal Bus · ${source}] ${message}`, {
    deviceIdentifier: source,
    metadata: { eventType, ...data }
  });

  let socketRecipients = 0;
  if (emitSockets) {
    socketRecipients = broadcastToSoftphones('internal_event', {
      event: eventType,
      source,
      message,
      data,
      timestamp: new Date().toISOString()
    }, req.body?.targetExtension ? String(req.body.targetExtension).trim() : undefined);
  }

  let webhookStats = { delivered: 0, failed: 0 };
  if (fanoutWebhooks) {
    webhookStats = await dispatchWebhookEvent(eventType, { source, message, ...data });
  }

  return res.json({
    ok: true,
    event: eventType,
    socketRecipients,
    webhooks: webhookStats
  });
});

// 4. Push Real-Time Commands / Notifications to Connected Softphone Fleet
router.post('/api/internal/broadcast/softphones', internalServiceAuth, (req: Request, res: Response) => {
  const command = String(req.body?.command || 'system_notice').trim();
  const payload = (req.body?.payload && typeof req.body.payload === 'object') ? req.body.payload : {};
  const targetExtension = req.body?.extension ? String(req.body.extension).trim() : undefined;

  const recipients = broadcastToSoftphones(command, {
    ...payload,
    timestamp: new Date().toISOString()
  }, targetExtension);

  logActivity('INTERNAL_BROADCAST', `Broadcast "${command}" to ${recipients} softphone client(s)${targetExtension ? ` (Ext ${targetExtension})` : ''}`, req.ip);
  return res.json({ ok: true, command, targetExtension: targetExtension || 'all', recipients });
});

// 5. Live Connected Softphone Fleet
router.get('/api/internal/fleet/softphones', internalServiceAuth, (req: Request, res: Response) => {
  return res.json({ ok: true, stats: getSocketStats(), clients: getActiveSoftphones() });
});

// 6. Trigger Read-Only PBX Sync Across Active Cores
router.post('/api/internal/pbx/sync', internalServiceAuth, async (req: Request, res: Response) => {
  await runAutoPbxSync();
  return res.json({ ok: true, message: 'Read-only PBX sync completed across active cores.' });
});

// 7. Trigger Immediate WAL-Safe SQLite Backup
router.post('/api/internal/backups/trigger', internalServiceAuth, async (req: Request, res: Response) => {
  const result = await runDatabaseBackup('internal-api');
  if (result.ok) {
    dispatchWebhookEvent('backup.completed', { files: result.files }).catch(() => {});
  }
  return res.status(result.ok ? 200 : 500).json(result);
});

export default router;
