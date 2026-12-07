import { Router, Request, Response } from 'express';
import systemDb, { logActivity } from '../database/systemDb';
import { ServerConfigRow, SoftphonePinRow, ExtensionRow } from '../types/models';
import { APP_SECRET_KEY, APP_VERSION } from '../config';
import { decryptSecret, encryptTransportEnvelope, isWebSha256Hash } from '../services/credentialCrypto';
import { authorizeExtensionLicense, recordLicenseActivation } from '../services/licenseService';

type PinWithExtensionRow = SoftphonePinRow & Pick<ExtensionRow, 'sip_username' | 'sip_password' | 'display_name' | 'is_active' | 'pbx_id'>;
import { broadcastDeviceLog } from '../services/telemetryStream';

const router = Router();

const defaultServerConfig: ServerConfigRow = {
  id: 1,
  pbx_server: '127.0.0.1',
  pbx_port: 5060,
  pbx_transport: 'UDP',
  data_handler_url: 'https://handler.chriskendall.media',
  license_key: null,
  api_key: null,
  brand_name: 'MerlinSIP',
  primary_color: '#2563EB',
  accent_color: '#38BDF8',
  logo_url: ''
};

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
         e.sip_username, e.sip_password, e.display_name, e.is_active, e.pbx_id
  FROM softphone_pins p
  JOIN extensions e ON p.extension = e.extension
  WHERE p.code = ?
`);

const claimPinStmt = systemDb.prepare(`
  UPDATE softphone_pins SET claimed = 1 WHERE code = ? AND claimed = 0
`);

const getServerConfigStmt = systemDb.prepare(`
  SELECT * FROM server_config WHERE id = 1
`);

// 1. Softphone Auto-Provisioning by 8-Digit PIN
// Handled for multiple endpoint patterns matching desktop client
const handlePinProvision = (req: Request, res: Response) => {
  const clientIp = String(req.ip || req.socket.remoteAddress || 'unknown');
  const now = Date.now();

  const attemptRec = failedPinAttempts.get(clientIp);
  if (attemptRec) {
    if (now < attemptRec.resetAt && attemptRec.count >= 5) {
      const waitSec = Math.ceil((attemptRec.resetAt - now) / 1000);
      broadcastDeviceLog('SECURITY', 'ERROR', `Blocked brute-force PIN provisioning flood from ${clientIp} (Rate limited for ${waitSec}s)`, { ipAddress: clientIp });
      return res.status(429).json({
        ok: false,
        error: `Too many failed provisioning PIN attempts. Rate limited for ${waitSec} seconds.`
      });
    } else if (now >= attemptRec.resetAt) {
      failedPinAttempts.delete(clientIp);
    }
  }

  const rawCode = req.params.code || req.body.code || req.query.code;
  if (!rawCode) {
    return res.status(400).json({ ok: false, error: 'Provisioning PIN is required.' });
  }

  const cleanedCode = String(rawCode).replace(/\D/g, '');
  if (cleanedCode.length !== 8) {
    return res.status(400).json({ ok: false, error: 'Provisioning PIN must be exactly 8 digits.' });
  }

  // Look up PIN using pre-compiled statement
  const pinRecord = getPinRecordStmt.get(cleanedCode) as PinWithExtensionRow | undefined;

  if (!pinRecord) {
    const cur = failedPinAttempts.get(clientIp);
    if (!cur) {
      failedPinAttempts.set(clientIp, { count: 1, resetAt: now + 60000 });
    } else {
      cur.count++;
    }
    broadcastDeviceLog('SECURITY', 'WARN', `Failed softphone PIN attempt [${cleanedCode}] from ${clientIp}`, { ipAddress: clientIp });
    return res.status(404).json({ ok: false, error: 'Invalid or expired provisioning PIN.' });
  }

  // Clear failed attempts counter on success
  failedPinAttempts.delete(clientIp);

  if (pinRecord.is_active !== 1) {
    broadcastDeviceLog('SOFTPHONE', 'WARN', `Extension ${pinRecord.extension} blocked: Account deactivated`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
    return res.status(403).json({ ok: false, error: 'This extension has been deactivated.' });
  }

  // Decrypt at-rest AES-256-GCM secret and guard against missing secrets or 64-character SHA-256 web hashes
  const cleanPassword = decryptSecret(pinRecord.sip_password || '').trim();
  if (!cleanPassword || cleanPassword === 'ExtPassword123!') {
    broadcastDeviceLog('SOFTPHONE', 'ERROR', `Provisioning blocked for Ext ${pinRecord.extension}: No SIP registration secret stored.`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
    return res.status(422).json({
      ok: false,
      error: `Extension ${pinRecord.extension} has no SIP registration secret stored. Please click Generate PIN or Provision Secrets in CKM Handler Admin Portal.`
    });
  }
  if (isWebSha256Hash(cleanPassword)) {
    broadcastDeviceLog('SOFTPHONE', 'ERROR', `Provisioning blocked for Ext ${pinRecord.extension}: Stored password is a 64-character Yeastar web hash, NOT a valid SIP registration secret.`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
    return res.status(422).json({
      ok: false,
      error: `Extension ${pinRecord.extension} has an invalid SIP registration secret (Yeastar web portal hash detected). Please ask your administrator to set the extension's SIP password in the CKM Handler Admin Portal.`
    });
  }

  // Check if PIN was already claimed
  if (pinRecord.claimed === 1) {
    broadcastDeviceLog('SECURITY', 'WARN', `Attempted re-use of already-claimed PIN [${cleanedCode}] for Ext ${pinRecord.extension}`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
    return res.status(409).json({ ok: false, error: 'This provisioning PIN has already been claimed and used.' });
  }

  // Check expiration if set
  if (pinRecord.expires_at) {
    const expires = new Date(pinRecord.expires_at).getTime();
    if (Date.now() > expires) {
      broadcastDeviceLog('SOFTPHONE', 'WARN', `PIN [${cleanedCode}] for Ext ${pinRecord.extension} expired at ${pinRecord.expires_at}`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
      return res.status(410).json({ ok: false, error: 'This provisioning PIN has expired.' });
    }
  }

  // Authorize per-user license before claiming the PIN or releasing SIP credentials
  const licenseAuth = authorizeExtensionLicense(pinRecord.extension);
  if (!licenseAuth.authorized || !licenseAuth.license) {
    broadcastDeviceLog('SECURITY', 'WARN', `Provisioning blocked for Ext ${pinRecord.extension}: ${licenseAuth.code} — ${licenseAuth.message}`, {
      deviceIdentifier: `Ext ${pinRecord.extension}`,
      ipAddress: clientIp
    });
    return res.status(403).json({
      ok: false,
      code: licenseAuth.code,
      error: licenseAuth.message
    });
  }

  // Atomically mark PIN as claimed (guarantees race-condition safety under concurrent requests)
  const claimResult = claimPinStmt.run(cleanedCode);
  if (claimResult.changes === 0) {
    broadcastDeviceLog('SECURITY', 'WARN', `Race-condition blocked on PIN [${cleanedCode}] for Ext ${pinRecord.extension}`, { deviceIdentifier: `Ext ${pinRecord.extension}`, ipAddress: clientIp });
    return res.status(409).json({ ok: false, error: 'This provisioning PIN has already been claimed.' });
  }
  recordLicenseActivation(licenseAuth.license.id);
  systemDb.prepare(`
    UPDATE extensions 
    SET last_registered_at = CURRENT_TIMESTAMP, last_ip = ?, user_agent = ? 
    WHERE extension = ?
  `).run(clientIp, (req.headers['user-agent'] as string) || 'MerlinSIP Softphone', pinRecord.extension);
  logActivity('PIN_CLAIMED', `Extension ${pinRecord.extension} provisioned via PIN [${cleanedCode}]`, clientIp);
  broadcastDeviceLog('SOFTPHONE', 'SUCCESS', `Softphone provisioned successfully via 8-digit PIN for Ext ${pinRecord.extension} (${pinRecord.display_name})`, {
    deviceIdentifier: `Ext ${pinRecord.extension}`,
    ipAddress: clientIp,
    userAgent: req.headers['user-agent'] as string,
    metadata: { extension: pinRecord.extension, username: pinRecord.sip_username, code: cleanedCode }
  });

  // Fetch current server config
  const config = (getServerConfigStmt.get() as ServerConfigRow | undefined) || defaultServerConfig;

  const baseHandlerUrl = (config.data_handler_url || '').trim().replace(/\/$/, '');
  const branding = {
    brand_name: config.brand_name || 'MerlinSIP',
    primary_color: config.primary_color || '#2563EB',
    accent_color: config.accent_color || '#38BDF8',
    logo_url: config.logo_url ? (config.logo_url.startsWith('http') ? config.logo_url : `${baseHandlerUrl}${config.logo_url}`) : `${baseHandlerUrl}/branding/logo`
  };

  let pbxServer = config.pbx_server;
  let pbxPort = config.pbx_port;
  let pbxTransport = config.pbx_transport;

  if (pinRecord.pbx_id) {
    try {
      const pbxRow = systemDb.prepare('SELECT host, sip_port, sip_transport FROM pbx_instances WHERE id = ? AND is_active = 1').get(pinRecord.pbx_id) as { host: string; sip_port: number; sip_transport: string } | undefined;
      if (pbxRow) {
        pbxServer = pbxRow.host;
        pbxPort = pbxRow.sip_port;
        pbxTransport = pbxRow.sip_transport;
      }
    } catch {}
  }

  // Defensive fallback: port 5080 is often misconfigured; active PBX SIP runs on port 5060
  if (pbxPort === 5080) {
    pbxPort = 5060;
  }

  const companyName = config.brand_name || 'Chris Kendall Media Services';
  const userLicense = licenseAuth.license;
  const effectiveLicenseKey = userLicense.license_key;
  const localKey = `CKM-LOCAL-PIN-${cleanedCode}-${Date.now().toString(36).toUpperCase()}`;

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
    data_handler_url: config.data_handler_url
  };

  // Standardized CKM-ENC-V1 AES-256-GCM transport envelope (bound to APP_SECRET_KEY + one-time 8-digit PIN)
  const clientAppSecret = String(req.headers['x-ckm-app-secret'] || '').trim() || APP_SECRET_KEY;
  const encryptedSip = encryptTransportEnvelope(sipPayload, `${clientAppSecret}:${cleanedCode}`, 'app_secret_pin');
  const strictEncrypted = String(req.headers['x-ckm-encryption'] || '').trim().toUpperCase() === 'CKM-ENC-V1';

  res.setHeader('Cache-Control', 'no-store');
  return res.json({
    ok: true,
    success: true,
    message: 'Extension provisioned successfully.',
    encryption: 'CKM-ENC-V1',
    encrypted_sip: encryptedSip,
    ...(strictEncrypted ? {} : { sip: sipPayload }),
    license,
    branding
  });
};

router.post('/sip/provision/:code', handlePinProvision);
router.post('/sip/register/:code', handlePinProvision);
router.post('/sip/autoprovision/:code', handlePinProvision);
router.post('/sip/details/:code', handlePinProvision);
router.post('/api/v1/provision', handlePinProvision);

// Support GET method for manual testing and browser diagnostics
router.get('/sip/provision/:code', handlePinProvision);
router.get('/sip/register/:code', handlePinProvision);
router.get('/sip/autoprovision/:code', handlePinProvision);
router.get('/sip/details/:code', handlePinProvision);
router.get('/api/v1/provision', handlePinProvision);

// 2. Dynamic 10-Minute Config Sync Endpoint
router.get('/api/v1/config/sync', (req: Request, res: Response) => {
  res.set('Cache-Control', 'public, max-age=300');
  const config = (systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined) || defaultServerConfig;

  const baseHandlerUrl = (config.data_handler_url || '').trim().replace(/\/$/, '');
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
      server: config.pbx_server,
      port: config.pbx_port,
      transport: config.pbx_transport,
      domain: config.pbx_server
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
