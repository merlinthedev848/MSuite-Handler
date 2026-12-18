import { Router, Request, Response } from 'express';
import systemDb, { clearIgnoredExtension } from '../database/systemDb';
import { APP_VERSION, APP_SECRET_KEY } from '../config';
import { requireApiScope, ApiKeyRequest } from '../services/apiKeyService';
import { encryptSecret, decryptSecret, encryptTransportEnvelope, isUsableSipSecretForExtension } from '../services/credentialCrypto';
import { syncPbxInstance } from '../services/pbxSyncService';
import { createWebhook, listWebhooks, deleteWebhook, listWebhookDeliveries, dispatchWebhookEvent } from '../services/webhookService';
import { getSocketStats } from '../services/socketService';
import { broadcastDeviceLog } from '../services/telemetryStream';
import { listAllPresences } from '../services/presenceService';
import { assignUserLicense, authorizeExtensionLicense } from '../services/licenseService';
import { replacePinForExtension } from '../services/pinService';
import { pinLogReference } from '../services/pinCrypto';
import { resolvePublicBaseUrl, resolvePublicHostname } from '../services/publicUrl';
import { ExtensionRow } from '../types/models';

const router = Router();
const EXTENSION_RE = /^\d{2,10}$/;

// ==============================================================================
// 1. Public Discovery, Status & OpenAPI 3.0.3 Specification
// ==============================================================================
router.get('/api/v2/status', (req: Request, res: Response) => {
  const extCount = (systemDb.prepare('SELECT COUNT(*) as c FROM extensions').get() as { c: number }).c;
  const pbxCount = (systemDb.prepare('SELECT COUNT(*) as c FROM pbx_instances WHERE is_active = 1').get() as { c: number }).c;
  return res.json({
    ok: true,
    service: 'msuite-handler',
    version: APP_VERSION,
    domain: resolvePublicHostname(),
    encryption: 'CKM-ENC-V1 (AES-256-GCM)',
    capabilities: {
      external_rest_v2: true,
      internal_service_bus: true,
      scoped_api_keys: true,
      signed_webhooks: true,
      encrypted_transport: 'CKM-ENC-V1',
      read_only_pbx_sync: true
    },
    stats: {
      extensions: extCount,
      activePbxCores: pbxCount,
      connectedSoftphones: getSocketStats().activeSoftphones
    },
    docs: `${resolvePublicBaseUrl() || ''}/api/v2/docs`,
    openapi: `${resolvePublicBaseUrl() || ''}/api/v2/openapi.json`,
    timestamp: new Date().toISOString()
  });
});

router.get('/api/v2/openapi.json', (req: Request, res: Response) => {
  const baseUrl = resolvePublicBaseUrl();
  return res.json({
    openapi: '3.0.3',
    info: {
      title: 'MSuite Handler External & Internal API',
      version: APP_VERSION,
      description: 'Full-featured REST API v2 with scoped API keys, per-key rate limiting, HMAC-SHA256 outbound webhooks, CKM-ENC-V1 AES-256-GCM encrypted credential transport, and internal service-to-service endpoints.'
    },
    servers: [{ url: baseUrl }],
    components: {
      securitySchemes: {
        ApiKeyAuth: { type: 'apiKey', in: 'header', name: 'X-API-Key' },
        BearerAuth: { type: 'http', scheme: 'bearer' },
        InternalSecretAuth: { type: 'apiKey', in: 'header', name: 'X-MSuite-Internal-Secret' }
      }
    },
    security: [{ ApiKeyAuth: [] }, { BearerAuth: [] }],
    paths: {
      '/api/v2/status': { get: { summary: 'Public API status & capabilities', security: [] } },
      '/api/v2/extensions': {
        get: { summary: 'List extensions (filterable by customer, pbx_id, status, search)' },
        post: { summary: 'Create a local extension (password encrypted AES-256-GCM at rest)' }
      },
      '/api/v2/extensions/{ext}': {
        get: { summary: 'Get extension details (supports X-CKM-Encryption: CKM-ENC-V1 for encrypted credentials)' },
        patch: { summary: 'Update extension metadata or stored SIP secret' },
        delete: { summary: 'Delete extension from local handler database' }
      },
      '/api/v2/extensions/{ext}/pin': { post: { summary: 'Issue an 8-digit softphone provisioning PIN' } },
      '/api/v2/handsets': { get: { summary: 'List adopted hardware handsets' }, post: { summary: 'Register/adopt a hardware handset' } },
      '/api/v2/handsets/{mac}': { delete: { summary: 'Remove a hardware handset' } },
      '/api/v2/discovered-devices': { get: { summary: 'List unadopted Option 66 / TR-069 discovered devices' } },
      '/api/v2/pbx-cores': { get: { summary: 'List configured PBX cluster cores' } },
      '/api/v2/pbx-cores/{id}/sync': { post: { summary: 'Trigger strictly read-only extension sync for a PBX core' } },
      '/api/v2/address-books': { get: { summary: 'List shared corporate address books' } },
      '/api/v2/routers': { get: { summary: 'List configured site routers & VoIP gateways' } },
      '/api/v2/webhooks': { get: { summary: 'List outbound webhook subscriptions' }, post: { summary: 'Create an HMAC-SHA256 signed outbound webhook' } },
      '/api/v2/webhooks/{id}': { delete: { summary: 'Delete an outbound webhook' } },
      '/api/v2/webhooks/{id}/test': { post: { summary: 'Dispatch a signed test webhook event' } },
      '/api/v2/webhooks/{id}/deliveries': { get: { summary: 'View recent webhook delivery logs' } },
      '/api/internal/health': { get: { summary: 'Internal deep host/DB/socket/PBX telemetry', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/credentials/resolve': { post: { summary: 'Resolve CKM-ENC-V1 encrypted SIP credentials for internal MSuite services', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/events/publish': { post: { summary: 'Publish an event to the internal bus, Socket.IO, and outbound webhooks', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/broadcast/softphones': { post: { summary: 'Push real-time commands/notices to connected MSuite SIP clients', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/fleet/softphones': { get: { summary: 'List live connected MSuite SIP softphone clients', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/pbx/sync': { post: { summary: 'Trigger read-only PBX sync across active cores', security: [{ InternalSecretAuth: [] }] } },
      '/api/internal/backups/trigger': { post: { summary: 'Trigger an immediate WAL-safe SQLite backup', security: [{ InternalSecretAuth: [] }] } }
    }
  });
});

router.get('/api/v2/docs', (_req: Request, res: Response) => {
  const baseUrl = resolvePublicBaseUrl();
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  return res.send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>MSuite Handler API v2 Reference</title>
<style>body{font-family:Inter,system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 20px;color:#0f172a;background:#f8fafc}
h1{font-size:26px;margin-bottom:6px}h2{margin-top:28px;font-size:18px;border-bottom:1px solid #e2e8f0;padding-bottom:6px}
code{background:#e2e8f0;padding:2px 6px;border-radius:4px;font-size:12.5px}pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:12.5px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px;margin-top:14px}</style></head>
<body>
<h1>MSuite Handler — External &amp; Internal API v2 (<code>v${APP_VERSION}</code>)</h1>
<p>OpenAPI 3.0.3 JSON Spec: <a href="${baseUrl}/api/v2/openapi.json"><code>${baseUrl}/api/v2/openapi.json</code></a></p>
<div class="card">
<h2>Authentication</h2>
<ul>
<li><strong>External API (<code>/api/v2/*</code>)</strong>: Pass a scoped API key (<code>msk_...</code>) or master API key via <code>X-API-Key</code> or <code>Authorization: Bearer &lt;key&gt;</code>.</li>
<li><strong>Internal Service API (<code>/api/internal/*</code>)</strong>: Pass <code>X-MSuite-Internal-Secret: &lt;INTERNAL_API_SECRET or APP_SECRET_KEY&gt;</code> (or a scoped API key with <code>internal:bus</code>).</li>
<li><strong>Encrypted Credential Transport</strong>: Pass <code>X-CKM-Encryption: CKM-ENC-V1</code> to receive AES-256-GCM encrypted credential envelopes.</li>
</ul>
</div>
<div class="card">
<h2>Quick External Example</h2>
<pre>curl -H "X-API-Key: msk_your_key" "${baseUrl}/api/v2/extensions?limit=25"</pre>
<h2>Quick Internal Credential Resolve (CKM-ENC-V1)</h2>
<pre>curl -X POST "${baseUrl}/api/internal/credentials/resolve" \\
  -H "X-MSuite-Internal-Secret: YOUR_SECRET" \\
  -H "Content-Type: application/json" \\
  -d '{"extensions":["500","503"]}'</pre>
</div>
</body></html>`);
});

// ==============================================================================
// 2. Extensions & Provisioning (External REST v2)
// ==============================================================================
router.get('/api/v2/extensions', requireApiScope('read:extensions'), (req: Request, res: Response) => {
  const customer = String(req.query.customer || '').trim();
  const pbxId = String(req.query.pbx_id || '').trim();
  const status = String(req.query.status || '').trim().toLowerCase();
  const search = String(req.query.search || '').trim().toLowerCase();
  const limit = Math.min(Math.max(1, parseInt(String(req.query.limit || '100'), 10) || 100), 500);
  const offset = Math.max(0, parseInt(String(req.query.offset || '0'), 10) || 0);

  const clauses: string[] = [];
  const params: Array<string> = [];
  if (customer) {
    clauses.push('LOWER(COALESCE(e.customer_name, \'\')) = LOWER(?)');
    params.push(customer);
  }
  if (pbxId) {
    clauses.push('e.pbx_id = ?');
    params.push(pbxId);
  }
  if (status) {
    clauses.push('LOWER(COALESCE(e.pbx_status, \'\')) = ?');
    params.push(status);
  }
  if (search) {
    const pattern = `%${search.replace(/[\\%_]/g, '\\$&')}%`;
    clauses.push(`(
      LOWER(e.extension) LIKE LOWER(?) ESCAPE '\\' OR
      LOWER(COALESCE(e.display_name, '')) LIKE LOWER(?) ESCAPE '\\' OR
      LOWER(COALESCE(e.email, '')) LIKE LOWER(?) ESCAPE '\\' OR
      LOWER(COALESCE(e.customer_name, '')) LIKE LOWER(?) ESCAPE '\\'
    )`);
    params.push(pattern, pattern, pattern, pattern);
  }
  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const total = (systemDb.prepare(`SELECT COUNT(*) AS count FROM extensions e ${whereSql}`).get(...params) as { count: number }).count;

  const rows = systemDb.prepare(`
    SELECT e.extension, e.sip_username, e.display_name, e.email, e.customer_name, e.pbx_id,
           e.caller_id, e.mobile, e.pbx_status, e.is_active, e.last_registered_at, e.created_at,
           CASE WHEN e.sip_password IS NOT NULL AND e.sip_password != '' THEN 1 ELSE 0 END as has_secret,
           COALESCE(p.name, 'Primary PBX Core') as pbx_name,
           COALESCE(p.host, (SELECT pbx_server FROM server_config WHERE id = 1), '') as pbx_host,
           COALESCE(p.sip_port, 5060) as pbx_port,
           COALESCE(p.sip_transport, 'UDP') as pbx_transport
    FROM extensions e
    LEFT JOIN pbx_instances p ON e.pbx_id = p.id
    ${whereSql}
    ORDER BY CAST(e.extension AS INTEGER) ASC, e.extension ASC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset) as Array<Record<string, any>>;

  return res.json({
    ok: true,
    total,
    limit,
    offset,
    extensions: rows
  });
});

// Live Extension Presence Snapshot (API v2)
router.get('/api/v2/presence', requireApiScope('read:extensions'), (req: Request, res: Response) => {
  const onlyActive = String(req.query.active || '').toLowerCase() === 'true';
  const presences = listAllPresences(onlyActive);
  return res.json({ ok: true, count: presences.length, presences });
});

router.get('/api/v2/extensions/:ext', requireApiScope('read:extensions'), (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) return res.status(400).json({ ok: false, error: 'Invalid extension number.' });

  const row = systemDb.prepare(`
    SELECT e.*, COALESCE(p.host, (SELECT pbx_server FROM server_config WHERE id = 1), '') as pbx_host,
           COALESCE(p.sip_port, 5060) as pbx_port, COALESCE(p.sip_transport, 'UDP') as pbx_transport
    FROM extensions e
    LEFT JOIN pbx_instances p ON e.pbx_id = p.id
    WHERE e.extension = ?
  `).get(cleanExt) as Record<string, any> | undefined;

  if (!row) return res.status(404).json({ ok: false, error: `Extension ${cleanExt} not found.` });

  const { sip_password, ...safeMeta } = row;
  const ctx = (req as ApiKeyRequest).apiKeyContext;
  const wantsEncrypted = String(req.headers['x-ckm-encryption'] || '').trim().toUpperCase() === 'CKM-ENC-V1';
  const plainPass = decryptSecret(String(sip_password || '')).trim();
  const hasUsableSecret = isUsableSipSecretForExtension(plainPass, String(row.extension));

  let encryptedCredentials: unknown = undefined;
  if (wantsEncrypted && hasUsableSecret && ctx && (ctx.scopes.includes('*') || ctx.scopes.includes('read:credentials'))) {
    const secretForTransport = String(req.headers['x-ckm-app-secret'] || '').trim() || APP_SECRET_KEY;
    encryptedCredentials = encryptTransportEnvelope({
      server: row.pbx_host,
      port: row.pbx_port,
      domain: row.pbx_host,
      transport: row.pbx_transport,
      extension: row.extension,
      username: row.sip_username,
      auth_name: row.sip_username,
      password: plainPass,
      display_name: row.display_name
    }, secretForTransport, 'app_secret');
  }

  return res.json({
    ok: true,
    extension: { ...safeMeta, has_secret: hasUsableSecret },
    ...(encryptedCredentials ? { encrypted_credentials: encryptedCredentials } : {})
  });
});

router.post('/api/v2/extensions', requireApiScope('write:extensions'), (req: Request, res: Response) => {
  const { extension, username, password, displayName, email, customerName, pbxId } = req.body || {};
  const cleanExt = String(extension || '').trim();
  const cleanPass = String(password || '').trim();
  if (!EXTENSION_RE.test(cleanExt) || !isUsableSipSecretForExtension(cleanPass, cleanExt)) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'Valid extension (2-10 digits) and real plaintext SIP password are required (64-char web hashes/extension placeholders are rejected by MSuite SIP).' });
  }
  const existing = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?').get(cleanExt);
  if (existing) return res.status(409).json({ ok: false, error: `Extension ${cleanExt} already exists.` });

  const cleanUser = String(username || cleanExt).trim();
  const cleanName = String(displayName || `Extension ${cleanExt}`).trim();
  const cleanEmail = String(email || '').trim();
  const cleanCust = String(customerName || '').trim();
  const cleanPbx = String(pbxId || 'default').trim() || 'default';

  systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, customer_name, pbx_id)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(cleanExt, cleanUser, encryptSecret(cleanPass), cleanName, cleanEmail, cleanCust, cleanPbx);
  clearIgnoredExtension(cleanExt);

  let issuedLicense = null;
  if (req.body?.issueLicense !== false) {
    issuedLicense = assignUserLicense({
      extension: cleanExt,
      plan: req.body?.licensePlan ? String(req.body.licensePlan) : 'standard',
      maxDevices: req.body?.licenseMaxDevices ? Number(req.body.licenseMaxDevices) : 3,
      assignedBy: 'api-v2'
    });
  }

  dispatchWebhookEvent('extension.created', { extension: cleanExt, display_name: cleanName, customer_name: cleanCust }).catch(() => {});
  return res.status(201).json({ ok: true, extension: cleanExt, license: issuedLicense, message: `Extension ${cleanExt} created.` });
});

router.patch('/api/v2/extensions/:ext', requireApiScope('write:extensions'), (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  const existing = systemDb.prepare('SELECT * FROM extensions WHERE extension = ?').get(cleanExt) as (ExtensionRow & { customer_name?: string }) | undefined;
  if (!existing) return res.status(404).json({ ok: false, error: `Extension ${cleanExt} not found.` });

  const { displayName, username, password, email, customerName, isActive } = req.body || {};
  if (password !== undefined && String(password).trim() && !isUsableSipSecretForExtension(String(password), cleanExt)) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'SIP password must be a real plaintext PBX secret (64-char web hashes/extension placeholders are rejected by MSuite SIP).' });
  }
  const nextPass = password !== undefined && String(password).trim() ? encryptSecret(String(password).trim()) : existing.sip_password;

  systemDb.prepare(`
    UPDATE extensions
    SET display_name = ?, sip_username = ?, sip_password = ?, email = ?, customer_name = ?, is_active = ?
    WHERE extension = ?
  `).run(
    displayName !== undefined ? String(displayName).trim() : existing.display_name,
    username !== undefined ? String(username).trim() : existing.sip_username,
    nextPass,
    email !== undefined ? String(email).trim() : (existing.email || ''),
    customerName !== undefined ? String(customerName).trim() : (existing.customer_name || ''),
    isActive !== undefined ? (isActive ? 1 : 0) : existing.is_active,
    cleanExt
  );

  dispatchWebhookEvent('extension.updated', { extension: cleanExt }).catch(() => {});
  return res.json({ ok: true, extension: cleanExt, message: `Extension ${cleanExt} updated.` });
});

router.delete('/api/v2/extensions/:ext', requireApiScope('write:extensions'), (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  const resDel = systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(cleanExt);
  if (resDel.changes === 0) return res.status(404).json({ ok: false, error: `Extension ${cleanExt} not found.` });
  dispatchWebhookEvent('extension.deleted', { extension: cleanExt }).catch(() => {});
  return res.json({ ok: true, message: `Extension ${cleanExt} deleted.` });
});

router.post('/api/v2/extensions/:ext/pin', requireApiScope('provision:pins'), (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  const ext = systemDb.prepare('SELECT extension, sip_password, display_name FROM extensions WHERE extension = ? AND is_active = 1').get(cleanExt) as ExtensionRow | undefined;
  if (!ext) return res.status(404).json({ ok: false, error: `Active extension ${cleanExt} not found.` });

  const licenseAuth = authorizeExtensionLicense(cleanExt);
  if (!licenseAuth.authorized) {
    return res.status(403).json({ ok: false, code: licenseAuth.code, error: licenseAuth.message });
  }

  const plainPass = decryptSecret(ext.sip_password || '').trim();
  if (!isUsableSipSecretForExtension(plainPass, cleanExt)) {
    return res.status(422).json({ ok: false, code: 'SIP_SECRET_INVALID', error: `Extension ${cleanExt} has no valid plaintext SIP secret stored.` });
  }

  const hours = Math.min(Math.max(1, parseInt(String(req.body?.expiryHours || '72'), 10) || 72), 8760);
  const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const pin = replacePinForExtension(cleanExt, expiresAt);
  const pinRef = pinLogReference(pin);

  broadcastDeviceLog('SOFTPHONE', 'SUCCESS', `[API v2] Setup PIN ref ${pinRef} issued for Ext ${cleanExt}`, {
    deviceIdentifier: `Ext ${cleanExt}`,
    ipAddress: req.ip,
    metadata: { pinRef, expiresAt }
  });

  dispatchWebhookEvent('pin.issued', { extension: cleanExt, expiresAt }).catch(() => {});
  return res.json({ ok: true, extension: cleanExt, code: pin, expiresAt });
});

// ==============================================================================
// 3. Handsets, Discovery, PBX Cores, Directory & Routers (External REST v2)
// ==============================================================================
router.get('/api/v2/handsets', requireApiScope('read:handsets'), (req: Request, res: Response) => {
  const handsets = systemDb.prepare('SELECT * FROM physical_handsets ORDER BY created_at DESC').all();
  return res.json({ ok: true, count: handsets.length, handsets });
});

router.post('/api/v2/handsets', requireApiScope('write:handsets'), (req: Request, res: Response) => {
  const { mac_address, brand, model, extension, line_label, customer_name } = req.body || {};
  const cleanMac = String(mac_address || '').toUpperCase().replace(/[^0-9A-F]/g, '');
  const cleanExt = String(extension || '').trim();
  if (cleanMac.length !== 12 || !EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Valid 12-hex MAC address and extension are required.' });
  }
  const formattedMac = cleanMac.match(/.{1,2}/g)!.join(':');
  systemDb.prepare(`
    INSERT INTO physical_handsets (mac_address, brand, model, extension, line_label, customer_name)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(mac_address) DO UPDATE SET
      brand = excluded.brand, model = excluded.model, extension = excluded.extension,
      line_label = excluded.line_label, customer_name = excluded.customer_name
  `).run(formattedMac, String(brand || 'yealink').toLowerCase(), String(model || ''), cleanExt, String(line_label || ''), String(customer_name || ''));

  dispatchWebhookEvent('handset.provisioned', { mac_address: formattedMac, extension: cleanExt, brand }).catch(() => {});
  return res.status(201).json({ ok: true, mac_address: formattedMac, extension: cleanExt });
});

router.delete('/api/v2/handsets/:mac', requireApiScope('write:handsets'), (req: Request, res: Response) => {
  const cleanMac = String(req.params.mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const r = systemDb.prepare("DELETE FROM physical_handsets WHERE LOWER(REPLACE(mac_address, ':', '')) = ?").run(cleanMac);
  if (r.changes === 0) return res.status(404).json({ ok: false, error: 'Handset not found.' });
  return res.json({ ok: true, message: 'Handset deleted.' });
});

router.get('/api/v2/discovered-devices', requireApiScope('read:handsets'), (req: Request, res: Response) => {
  const devices = systemDb.prepare("SELECT * FROM discovered_devices WHERE status = 'PENDING_ADOPTION' ORDER BY last_seen_at DESC").all();
  return res.json({ ok: true, count: devices.length, devices });
});

router.get('/api/v2/pbx-cores', requireApiScope('read:pbx'), (req: Request, res: Response) => {
  const rows = systemDb.prepare(`
    SELECT id, name, host, sip_port, sip_transport, pbx_type, is_active, is_default,
           auto_sync_enabled, auto_sync_interval_mins, last_sync_at, last_sync_status,
           last_ping_status, last_ping_rtt, last_ping_at
    FROM pbx_instances
    ORDER BY is_default DESC, name ASC
  `).all();
  return res.json({ ok: true, count: rows.length, pbxCores: rows });
});

router.post('/api/v2/pbx-cores/:id/sync', requireApiScope('sync:pbx'), async (req: Request, res: Response) => {
  const id = String(req.params.id || 'default').trim();
  const result = await syncPbxInstance(id);
  dispatchWebhookEvent('pbx.synced', { pbxId: id, success: result.success, count: result.count }).catch(() => {});
  return res.status(result.success ? 200 : 502).json({ ok: result.success, ...result });
});

router.get('/api/v2/address-books', requireApiScope('read:directory'), (req: Request, res: Response) => {
  const books = systemDb.prepare('SELECT * FROM shared_address_books ORDER BY name ASC').all();
  return res.json({ ok: true, count: books.length, addressBooks: books });
});

router.get('/api/v2/routers', requireApiScope('read:routers'), (req: Request, res: Response) => {
  const routers = systemDb.prepare('SELECT * FROM routers ORDER BY created_at DESC').all();
  return res.json({ ok: true, count: routers.length, routers });
});

// ==============================================================================
// 4. Outbound Signed Webhooks Management (External REST v2)
// ==============================================================================
router.get('/api/v2/webhooks', requireApiScope('webhooks:manage'), (req: Request, res: Response) => {
  return res.json({ ok: true, webhooks: listWebhooks() });
});

router.post('/api/v2/webhooks', requireApiScope('webhooks:manage'), (req: Request, res: Response) => {
  try {
    const created = createWebhook(req.body?.name, req.body?.url, req.body?.events);
    return res.status(201).json({
      ok: true,
      webhook: created,
      note: 'Store signingSecret securely now; it will not be shown again. Verify deliveries via X-MSuite-Signature: sha256=HMAC_SHA256(secret, timestamp + "." + body).'
    });
  } catch (err: unknown) {
    return res.status(400).json({ ok: false, error: err instanceof Error ? err.message : 'Invalid webhook payload' });
  }
});

router.delete('/api/v2/webhooks/:id', requireApiScope('webhooks:manage'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  if (!id || !deleteWebhook(id)) return res.status(404).json({ ok: false, error: 'Webhook not found.' });
  return res.json({ ok: true, message: `Webhook #${id} deleted.` });
});

router.post('/api/v2/webhooks/:id/test', requireApiScope('webhooks:manage'), async (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  const result = await dispatchWebhookEvent('webhook.test', { message: 'MSuite Handler signed webhook test', domain: resolvePublicHostname() }, id);
  return res.json({ ok: result.delivered > 0, ...result });
});

router.get('/api/v2/webhooks/:id/deliveries', requireApiScope('webhooks:manage'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  return res.json({ ok: true, deliveries: listWebhookDeliveries(id) });
});

export default router;
