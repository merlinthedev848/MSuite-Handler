import { Router, Request, Response } from 'express';
import systemDb, { logActivity } from '../database/systemDb';
import { ServerConfigRow, SoftphonePinRow, ExtensionRow, defaultServerConfig } from '../types/models';
import { APP_SECRET_KEY, APP_VERSION } from '../config';
import { decryptSecret, encryptTransportEnvelope, isUsableSipSecretForExtension } from '../services/credentialCrypto';
import { authorizeExtensionLicense, recordLicenseActivation } from '../services/licenseService';
import { hashPinCode, isPinCode, normalizePinCode, pinLogReference } from '../services/pinCrypto';
import { resolvePublicBaseUrl } from '../services/publicUrl';
import { resolvePbxEndpoint } from '../services/pbxSyncService';

type PinWithExtensionRow = SoftphonePinRow & Pick<ExtensionRow, 'sip_username' | 'sip_password' | 'display_name' | 'is_active' | 'pbx_id' | 'email'>
  & { mobile?: string; caller_id?: string; register_name?: string };
import { broadcastDeviceLog } from '../services/telemetryStream';

const router = Router();

const GENERIC_PIN_ERROR = 'Invalid or expired provisioning PIN.';

function escapeHtml(value: unknown): string {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      case "'": return '&#39;';
      default: return ch;
    }
  });
}

// Anti-Brute-Force Rate Limiter: Max 5 failed attempts per IP per minute
interface FailedAttempt {
  count: number;
  resetAt: number;
}
const failedPinAttempts = new Map<string, FailedAttempt>();

// Periodic cleanup of expired rate limit records (runs every 5 minutes to prevent memory leak)
setInterval(() => {
  const now = Date.now();
  for (const [ip, attempt] of failedPinAttempts.entries()) {
    if (now >= attempt.resetAt) {
      failedPinAttempts.delete(ip);
    }
  }
}, 5 * 60 * 1000).unref();

// Pre-compiled high-frequency SQLite statements
const getPinRecordStmt = systemDb.prepare(`
  SELECT p.code, p.extension, p.claimed, p.expires_at,
         e.sip_username, e.sip_password, e.display_name, e.is_active, e.pbx_id,
         e.email, e.mobile, e.caller_id, e.register_name
  FROM softphone_pins p
  JOIN extensions e ON p.extension = e.extension
  WHERE p.code = ?
`);

const claimPinStmt = systemDb.prepare(`
  UPDATE softphone_pins SET claimed = 1
  WHERE code = ? AND claimed = 0
    AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
`);

const getPreviewRecordStmt = systemDb.prepare(`
  SELECT p.extension, p.claimed, p.expires_at,
         e.display_name, e.is_active
  FROM softphone_pins p
  JOIN extensions e ON p.extension = e.extension
  WHERE p.code = ?
`);

const getServerConfigStmt = systemDb.prepare(`
  SELECT * FROM server_config WHERE id = 1
`);

function isRateLimited(ip: string, now: number): number {
  const attemptRec = failedPinAttempts.get(ip);
  if (!attemptRec) return 0;
  if (now >= attemptRec.resetAt) {
    failedPinAttempts.delete(ip);
    return 0;
  }
  return attemptRec.count >= 5 ? Math.ceil((attemptRec.resetAt - now) / 1000) : 0;
}

function recordFailedAttempt(ip: string, now: number): void {
  const cur = failedPinAttempts.get(ip);
  if (!cur || now >= cur.resetAt) {
    failedPinAttempts.set(ip, { count: 1, resetAt: now + 60000 });
  } else {
    cur.count++;
  }
}

function rejectPinAttempt(res: Response, ip: string, pinRef: string, reason: string): Response {
  broadcastDeviceLog('SECURITY', 'WARN', `Failed softphone PIN attempt [${pinRef}] from ${ip}: ${reason}`, { ipAddress: ip });
  return res.status(404).json({ ok: false, error: GENERIC_PIN_ERROR });
}

// 1. Softphone Auto-Provisioning by 8-Digit PIN
// Handled for multiple endpoint patterns matching desktop client
const handlePinProvision = (req: Request, res: Response) => {
  const clientIp = String(req.ip || req.socket.remoteAddress || 'unknown');
  const now = Date.now();

  const waitSec = isRateLimited(clientIp, now);
  if (waitSec > 0) {
    broadcastDeviceLog('SECURITY', 'ERROR', `Blocked brute-force PIN provisioning flood from ${clientIp} (Rate limited for ${waitSec}s)`, { ipAddress: clientIp });
    return res.status(429).json({
      ok: false,
      error: `Too many failed provisioning PIN attempts. Rate limited for ${waitSec} seconds.`
    });
  }

  const rawCode = req.params.code || req.body.code || req.query.code;
  if (!rawCode) {
    return res.status(400).json({ ok: false, error: 'Provisioning PIN is required.' });
  }

  const cleanedCode = normalizePinCode(rawCode);
  if (!isPinCode(cleanedCode)) {
    return res.status(400).json({ ok: false, error: 'Provisioning PIN must be exactly 8 digits.' });
  }

  const pinRef = pinLogReference(cleanedCode);
  const lookupHash = hashPinCode(cleanedCode);
  const pinRecord = getPinRecordStmt.get(lookupHash) as PinWithExtensionRow | undefined;

  if (!pinRecord) {
    recordFailedAttempt(clientIp, now);
    return rejectPinAttempt(res, clientIp, pinRef, 'unknown PIN');
  }

  if (pinRecord.claimed === 1) {
    recordFailedAttempt(clientIp, now);
    return rejectPinAttempt(res, clientIp, pinRef, 'already claimed');
  }

  // Check expiration if set
  if (pinRecord.expires_at) {
    const expires = new Date(pinRecord.expires_at).getTime();
    if (!Number.isFinite(expires) || Date.now() > expires) {
      recordFailedAttempt(clientIp, now);
      return rejectPinAttempt(res, clientIp, pinRef, 'expired');
    }
  }

  if (pinRecord.is_active !== 1) {
    recordFailedAttempt(clientIp, now);
    return rejectPinAttempt(res, clientIp, pinRef, 'extension deactivated');
  }

  // Decrypt at-rest AES-256-GCM secret and reject empty values or 64-char
  // SHA-256 web hashes (MSuite SIP rejects those before SIP registration).
  const cleanPassword = decryptSecret(pinRecord.sip_password || '').trim();
  if (!isUsableSipSecretForExtension(cleanPassword, pinRecord.extension)) {
    recordFailedAttempt(clientIp, now);
    return rejectPinAttempt(res, clientIp, pinRef, 'no valid SIP registration secret stored');
  }

  // Authorize per-user license before claiming the PIN or releasing SIP credentials
  const licenseAuth = authorizeExtensionLicense(pinRecord.extension);
  if (!licenseAuth.authorized || !licenseAuth.license) {
    recordFailedAttempt(clientIp, now);
    broadcastDeviceLog('SECURITY', 'WARN', `Provisioning blocked for Ext ${pinRecord.extension}: ${licenseAuth.code}`, {
      deviceIdentifier: `Ext ${pinRecord.extension}`,
      ipAddress: clientIp
    });
    return res.status(404).json({ ok: false, error: GENERIC_PIN_ERROR });
  }

  // Atomically mark PIN as claimed (guarantees race-condition safety under concurrent requests)
  const claimResult = claimPinStmt.run(lookupHash);
  if (claimResult.changes === 0) {
    recordFailedAttempt(clientIp, now);
    return rejectPinAttempt(res, clientIp, pinRef, 'race condition');
  }

  failedPinAttempts.delete(clientIp);
  recordLicenseActivation(licenseAuth.license.id);
  systemDb.prepare(`
    UPDATE extensions
    SET last_registered_at = CURRENT_TIMESTAMP, last_ip = ?, user_agent = ?
    WHERE extension = ?
  `).run(clientIp, (req.headers['user-agent'] as string) || 'MerlinSIP Softphone', pinRecord.extension);
  logActivity('PIN_CLAIMED', `Extension ${pinRecord.extension} provisioned via PIN ref ${pinRef}`, clientIp);
  broadcastDeviceLog('SOFTPHONE', 'SUCCESS', `Softphone provisioned successfully via 8-digit PIN for Ext ${pinRecord.extension} (${pinRecord.display_name})`, {
    deviceIdentifier: `Ext ${pinRecord.extension}`,
    ipAddress: clientIp,
    userAgent: req.headers['user-agent'] as string,
    metadata: { extension: pinRecord.extension, username: pinRecord.sip_username, pinRef }
  });

  // Fetch current server config
  const config = (getServerConfigStmt.get() as ServerConfigRow | undefined) || defaultServerConfig;

  const baseHandlerUrl = resolvePublicBaseUrl(config.data_handler_url);
  const branding = {
    brand_name: config.brand_name || 'MerlinSIP',
    primary_color: config.primary_color || '#2563EB',
    accent_color: config.accent_color || '#38BDF8',
    logo_url: config.logo_url ? (config.logo_url.startsWith('http') ? config.logo_url : `${baseHandlerUrl}${config.logo_url}`) : `${baseHandlerUrl}/branding/logo`
  };

  const pbxEndpoint = resolvePbxEndpoint(pinRecord.pbx_id);
  const pbxServer = pbxEndpoint.server || config.pbx_server;
  let pbxPort = pbxEndpoint.port || config.pbx_port;
  const pbxTransport = pbxEndpoint.transport || config.pbx_transport;

  // Defensive fallback: port 5080 is often misconfigured; active PBX SIP runs on port 5060
  if (pbxPort === 5080) {
    pbxPort = 5060;
  }

  const companyName = config.brand_name || 'Licensed Deployment';
  const userLicense = licenseAuth.license;
  const effectiveLicenseKey = userLicense.license_key;
  const localKey = `CKM-LOCAL-PIN-${pinRef}-${Date.now().toString(36).toUpperCase()}`;

  const license = {
    license_key: effectiveLicenseKey,
    license_status: `Licensed to ${companyName} (Ext ${pinRecord.extension})`,
    licensee: companyName,
    local_key: localKey,
    status: 'Licensed',
    plan: userLicense.plan || 'standard',
    expires_at: userLicense.expires_at || null,
    max_devices: userLicense.max_devices,
    active: true,
    is_managed: false
  };

  const sipPayload = {
    server: pbxServer,
    port: pbxPort,
    domain: pbxServer,
    transport: pbxTransport,
    extension: pinRecord.extension,
    username: pinRecord.sip_username,
    auth_name: pinRecord.sip_username,
    password: cleanPassword,
    display_name: pinRecord.display_name,
    caller_id: pinRecord.caller_id || pinRecord.extension,
    register_name: pinRecord.register_name || pinRecord.sip_username,
    email: pinRecord.email || '',
    mobile: pinRecord.mobile || '',
    data_handler_url: config.data_handler_url
  };

  // Standardized CKM-ENC-V1 AES-256-GCM transport envelope (bound to APP_SECRET_KEY + one-time 8-digit PIN)
  const clientAppSecret = String(req.headers['x-ckm-app-secret'] || '').trim() || APP_SECRET_KEY;
  const encryptedSip = encryptTransportEnvelope(sipPayload, `${clientAppSecret}:${cleanedCode}`, 'app_secret_pin');

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');

  const response: Record<string, unknown> = {
    ok: true,
    success: true,
    message: 'Extension provisioned successfully.',
    encryption: 'CKM-ENC-V1',
    encrypted_sip: encryptedSip,
    license,
    branding
  };

  // Original MSuite SIP contract: return the plaintext `sip` object by default.
  // Clients that can decrypt the CKM-ENC-V1 envelope opt out of plaintext by
  // sending `X-CKM-Encryption: CKM-ENC-V1` on the request.
  const strictEncrypted = String(req.headers['x-ckm-encryption'] || '').trim().toUpperCase() === 'CKM-ENC-V1';
  if (!strictEncrypted) {
    response.sip = sipPayload;
  }

  return res.json(response);
};

/**
 * Browser-safe preview for the setup link in customer emails.
 *
 * Mail scanners and link previews routinely perform GET requests. This handler
 * therefore NEVER claims the PIN and NEVER returns SIP credentials; it only
 * renders instructions (and a deep link) so a prefetch cannot consume the PIN.
 */
const handlePinPreview = (req: Request, res: Response) => {
  const cleanedCode = normalizePinCode(req.params.code || req.query.code || '');
  const notFoundPage = () => res
    .status(404)
    .type('html')
    .send(`<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Provisioning PIN unavailable</title></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; background:#f8fafc; color:#1e293b; padding:48px 20px;">
  <div style="max-width:520px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:32px;text-align:center;">
    <h1 style="font-size:20px;margin-top:0;">This setup link is no longer valid</h1>
    <p style="color:#475569;line-height:1.6;">The provisioning PIN has expired, has already been used, or is invalid. Request a new PIN from your self-service portal or contact your administrator.</p>
  </div>
</body></html>`);

  if (!isPinCode(cleanedCode)) return notFoundPage();
  const clientIp = String(req.ip || req.socket.remoteAddress || 'unknown');
  const now = Date.now();
  if (isRateLimited(clientIp, now) > 0) {
    return res.status(429).type('html').send(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Too many requests</title></head><body style="font-family:sans-serif;padding:40px;text-align:center;"><h1>Too many requests</h1><p>Please wait a minute and try again.</p></body></html>`);
  }

  const row = getPreviewRecordStmt.get(hashPinCode(cleanedCode)) as
    | { extension: string; claimed: number; expires_at: string | null; display_name: string; is_active: number }
    | undefined;

  // Count every unsuccessful lookup so this page cannot be used as a free PIN oracle.
  if (!row || row.claimed === 1 || row.is_active !== 1) {
    recordFailedAttempt(clientIp, now);
    return notFoundPage();
  }
  if (row.expires_at) {
    const expires = new Date(row.expires_at).getTime();
    if (!Number.isFinite(expires) || now > expires) {
      recordFailedAttempt(clientIp, now);
      return notFoundPage();
    }
  }

  const config = (getServerConfigStmt.get() as ServerConfigRow | undefined) || defaultServerConfig;
  const baseUrl = resolvePublicBaseUrl(config.data_handler_url);
  const brand = escapeHtml(config.brand_name || 'MerlinSIP');
  const displayName = escapeHtml(row.display_name || `Extension ${row.extension}`);
  const extension = escapeHtml(row.extension);
  const formattedPin = escapeHtml(`${cleanedCode.slice(0, 4)} ${cleanedCode.slice(4)}`);
  const deepLink = `merlinsip://provision?code=${encodeURIComponent(cleanedCode)}&handler=${encodeURIComponent(baseUrl)}`;
  const primaryColor = /^#[0-9a-fA-F]{3,8}$/.test(config.primary_color || '') ? config.primary_color! : '#2563EB';

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Referrer-Policy', 'no-referrer');
  return res.type('html').send(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${brand} Softphone Setup</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; background:#f8fafc; color:#1e293b; padding:40px 20px;">
  <div style="max-width:560px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;">
    <div style="background:${primaryColor};padding:24px;text-align:center;color:#fff;">
      <h1 style="margin:0;font-size:20px;">${brand} Softphone Setup</h1>
    </div>
    <div style="padding:28px;">
      <p style="margin-top:0;font-size:15px;">Hello <strong>${displayName}</strong>,</p>
      <p style="font-size:14px;color:#475569;line-height:1.6;">Your one-time provisioning PIN for Extension <strong>${extension}</strong> is ready. For your security, this page never displays or transmits your SIP password.</p>
      <div style="background:#f1f5f9;border:2px dashed #cbd5e1;border-radius:10px;padding:18px;text-align:center;margin:22px 0;">
        <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#64748b;">Your 8-Digit PIN</div>
        <div style="font-size:30px;font-weight:800;letter-spacing:4px;color:#0f172a;font-family:ui-monospace,monospace;margin-top:6px;">${formattedPin}</div>
      </div>
      <ol style="font-size:14px;line-height:1.7;color:#334155;padding-left:20px;">
        <li>Open your <strong>${brand}</strong> softphone application.</li>
        <li>Choose <strong>Quick Provision with PIN</strong>.</li>
        <li>Enter Extension <strong>${extension}</strong> and the PIN shown above.</li>
      </ol>
      <div style="text-align:center;margin-top:26px;">
        <a href="${escapeHtml(deepLink)}" style="background:${primaryColor};color:#fff;text-decoration:none;padding:12px 24px;border-radius:6px;font-weight:600;font-size:14px;display:inline-block;">Open in ${brand}</a>
      </div>
      <p style="font-size:12px;color:#94a3b8;line-height:1.6;margin-top:26px;">This PIN can only be used once and expires 24 hours after it was requested. If it has expired, request a new one from your self-service portal.</p>
    </div>
  </div>
</body>
</html>`);
};

router.post('/sip/provision/:code', handlePinProvision);
router.post('/sip/register/:code', handlePinProvision);
router.post('/sip/autoprovision/:code', handlePinProvision);
router.post('/sip/details/:code', handlePinProvision);
router.post('/api/v1/provision', handlePinProvision);

// Browser-safe setup links. These never claim the PIN or return SIP credentials.
router.get('/sip/provision/:code', handlePinPreview);
router.get('/sip/register/:code', handlePinPreview);
router.get('/sip/autoprovision/:code', handlePinPreview);
router.get('/sip/details/:code', handlePinPreview);
router.get('/api/v1/provision', handlePinPreview);

// 2. Dynamic 10-Minute Config Sync Endpoint
router.get('/api/v1/config/sync', (req: Request, res: Response) => {
  res.set('Cache-Control', 'public, max-age=300');
  const config = (systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined) || defaultServerConfig;

  const baseHandlerUrl = resolvePublicBaseUrl(config.data_handler_url);
  const pbxEndpoint = resolvePbxEndpoint();
  const branding = {
    brand_name: config.brand_name || 'MerlinSIP',
    primary_color: config.primary_color || '#2563EB',
    accent_color: config.accent_color || '#38BDF8',
    logo_url: config.logo_url ? (config.logo_url.startsWith('http') ? config.logo_url : `${baseHandlerUrl}${config.logo_url}`) : `${baseHandlerUrl}/branding/logo`
  };

  return res.json({
    ok: true,
    version: APP_VERSION,
    sip: {
      server: pbxEndpoint.server || config.pbx_server,
      port: pbxEndpoint.port || config.pbx_port,
      transport: pbxEndpoint.transport || config.pbx_transport,
      domain: pbxEndpoint.server || config.pbx_server
    },
    data_handler: {
      socket_url: baseHandlerUrl,
      upload_endpoint: `${baseHandlerUrl}/files/upload`,
      presence_endpoint: `${baseHandlerUrl}/api/v1/presence`,
      telemetry_endpoint: `${baseHandlerUrl}/api/v1/telemetry`
    },
    features: {
      chat_enabled: true,
      file_transfer_enabled: true,
      presence_enabled: true,
      video_calls_enabled: true,
      remote_phonebook_enabled: true
    },
    branding
  });
});

export default router;
