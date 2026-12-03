import { Router, Request, Response } from 'express';
import crypto from 'crypto';
import systemDb, { logActivity } from '../database/systemDb';
import { ServerConfigRow } from '../types/models';
import { broadcastDeviceLog } from '../services/telemetryStream';
import { verifyUserLicenseKey } from '../services/licenseService';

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

const getServerConfigStmt = systemDb.prepare(`
  SELECT * FROM server_config WHERE id = 1
`);

/**
 * Validates, activates, or verifies client and softphone licenses
 * Replaces legacy accounts.chriskendall.media endpoints
 */
const handleLicenseCheck = (req: Request, res: Response) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  const rawKey = req.body?.license_key || req.body?.key || req.body?.token || req.query?.license_key || req.query?.key || req.query?.token;
  const productId = req.body?.product_id || req.query?.product_id || 'merlin-sip';
  const softwareVersion = req.body?.software_version || req.query?.software_version || '';
  const localKey = req.body?.local_key || req.query?.local_key || '';

  const config = (getServerConfigStmt.get() as ServerConfigRow | undefined) || defaultServerConfig;
  const key = String(rawKey || '').trim();

  if (!key) {
    return res.status(400).json({
      success: false,
      valid: false,
      active: false,
      status: 'Invalid',
      verify_status: 'Invalid',
      license_status: 'Invalid',
      message: 'A valid license key is required.'
    });
  }

  const upperKey = key.toUpperCase();
  if (upperKey === 'REVOKED' || upperKey === 'EXPIRED' || upperKey === 'SUSPENDED') {
    broadcastDeviceLog('SECURITY', 'WARN', `License verification rejected explicitly suspended key: ${key}`, { ipAddress: clientIp });
    return res.status(403).json({
      success: false,
      valid: false,
      active: false,
      status: 'Suspended',
      verify_status: 'Suspended',
      license_status: 'Suspended',
      message: 'The license key has been revoked or suspended.'
    });
  }

  // 1. Check per-user license in user_licenses table
  const userLicenseCheck = verifyUserLicenseKey(key);

  // 2. Check exact match against server-wide configured license_key (timing-safe)
  const serverKey = (config.license_key || '').trim();
  const keyBuf = Buffer.from(key);
  const serverBuf = Buffer.from(serverKey);
  const matchesServerConfig = Boolean(serverKey && keyBuf.length === serverBuf.length && crypto.timingSafeEqual(keyBuf, serverBuf));

  // 3. Allow DEV-/LOCAL-/TEST- keys only in non-production environments
  const isDevBypass = process.env.NODE_ENV !== 'production' && (upperKey.startsWith('DEV-') || upperKey.startsWith('LOCAL-') || upperKey.startsWith('TEST-'));

  if (!userLicenseCheck.authorized && !matchesServerConfig && !isDevBypass) {
    const statusLabel =
      userLicenseCheck.code === 'LICENSE_REVOKED' ? 'Revoked'
        : userLicenseCheck.code === 'LICENSE_SUSPENDED' ? 'Suspended'
        : userLicenseCheck.code === 'LICENSE_EXPIRED' ? 'Expired'
        : 'Invalid';
    const httpCode = userLicenseCheck.code === 'LICENSE_REQUIRED' ? 403 : 403;
    broadcastDeviceLog('SECURITY', 'WARN', `License verification rejected [${key}] from ${clientIp}: ${userLicenseCheck.message}`, { ipAddress: clientIp });
    return res.status(httpCode).json({
      success: false,
      valid: false,
      active: false,
      code: userLicenseCheck.code,
      status: statusLabel,
      verify_status: statusLabel,
      license_status: statusLabel,
      message: userLicenseCheck.message
    });
  }

  const baseHandlerUrl = (config.data_handler_url || 'https://handler.chriskendall.media').trim().replace(/\/$/, '');
  const companyName = config.brand_name || 'Chris Kendall Media Services';
  const generatedLocalKey = localKey || `CKM-LOCAL-${Date.now()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

  logActivity('LICENSE_VERIFIED', `License [${key || 'MANAGED'}] verified for ${productId} (v${softwareVersion}) from ${clientIp}`, clientIp);

  return res.json({
    success: true,
    valid: true,
    active: true,
    status: 'Licensed',
    verify_status: 'Valid',
    license_status: 'Active',
    message: 'License verified successfully by CKM Handler.',
    requires_activation: false,
    local_key: generatedLocalKey,
    buyer: companyName,
    buyer_email: 'support@chriskendall.media',
    licensee: {
      name: companyName,
      email: 'support@chriskendall.media',
      company: companyName
    },
    contractor_profile: {
      handler_url: baseHandlerUrl,
      sip_server: config.pbx_server,
      sip_port: config.pbx_port,
      sip_transport: config.pbx_transport,
      company_name: companyName
    }
  });
};

// Mount endpoints matching legacy accounts.chriskendall.media
router.post('/license/verify', handleLicenseCheck);
router.get('/license/verify', handleLicenseCheck);

router.post('/license/activate', handleLicenseCheck);
router.get('/license/activate', handleLicenseCheck);

router.post('/api/v1/license/validate', handleLicenseCheck);
router.get('/api/v1/license/validate', handleLicenseCheck);

router.post('/api/v1/license/verify', handleLicenseCheck);
router.get('/api/v1/license/verify', handleLicenseCheck);

router.post('/api/v1/license/activate', handleLicenseCheck);
router.get('/api/v1/license/activate', handleLicenseCheck);

export default router;
