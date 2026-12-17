import http from 'http';
import https from 'https';
import { LICENSE_KEY, SERVER_DOMAIN, APP_VERSION } from '../config';
import { Request, Response, NextFunction } from 'express';

export interface LicenseState {
  isActive: boolean;
  status: string;
  licensee: string;
  lastCheckedAt: Date | null;
  revocationReason?: string;
  gracePeriodExpiresAt?: Date;
}

export const licenseState: LicenseState = {
  isActive: true, // Default to true on boot with 48-hr grace period
  status: 'Checking...',
  licensee: 'Authorized Client',
  lastCheckedAt: null,
  gracePeriodExpiresAt: new Date(Date.now() + 48 * 3600 * 1000)
};

/**
 * Validates the deployment's license key. Managed and local keys are accepted
 * without a remote check; contractor keys are verified against the central
 * handler configured by CENTRAL_HANDLER_HOST.
 */
export async function validateContainerLicense(): Promise<void> {
  const key = (LICENSE_KEY || '').trim();

  // 1. Managed & Local developer bypass (an unkeyed self-hosted deployment is also active)
  if (!key || key.startsWith('MANAGED-') || key.startsWith('DEV-') || key.startsWith('LOCAL-')) {
    licenseState.isActive = true;
    licenseState.status = 'Managed Service License (Active)';
    licenseState.licensee = 'Managed Deployment';
    licenseState.lastCheckedAt = new Date();
    return;
  }

  // 2. Validate buyout / contractor license remotely
  const centralHost = (process.env.CENTRAL_HANDLER_HOST || '').trim();
  if (!centralHost) {
    console.warn('[License Guard] CENTRAL_HANDLER_HOST is not configured; the contractor license cannot be verified remotely.');
    handleOfflineGrace();
    return;
  }

  const payload = JSON.stringify({
    license_key: key,
    domain: SERVER_DOMAIN,
    version: APP_VERSION,
    service: 'msuite-handler'
  });

  try {
    const isHttps = true;
    const client = https;

    const options = {
      hostname: centralHost,
      port: 443,
      path: '/api/v1/license/validate',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        'User-Agent': `MSuite-Handler/${APP_VERSION}`
      },
      timeout: 8000
    };

    const req = client.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        try {
          if (res.statusCode === 200 || res.statusCode === 201) {
            const body = JSON.parse(data);
            if (body.valid || body.active || body.status === 'Active' || body.status === 'Licensed') {
              licenseState.isActive = true;
              licenseState.status = 'Licensed (Active)';
              licenseState.licensee = body.licensee?.company || body.buyer || 'Contractor Licensee';
              licenseState.lastCheckedAt = new Date();
              licenseState.gracePeriodExpiresAt = new Date(Date.now() + 48 * 3600 * 1000);
              console.log(`[License Guard] Container license verified: ${licenseState.licensee}`);
              return;
            }
          }

          // Inactive / Revoked response
          licenseState.isActive = false;
          licenseState.status = 'Suspended / Revoked';
          licenseState.revocationReason = 'The contractor license for this CKM Handler has been terminated or expired.';
          licenseState.lastCheckedAt = new Date();
          console.warn(`[License Guard] WARNING: License check rejected by authority: ${licenseState.revocationReason}`);
        } catch {
          handleOfflineGrace();
        }
      });
    });

    req.on('error', (err) => {
      console.warn(`[License Guard] Remote verification network notice: ${err.message}`);
      handleOfflineGrace();
    });

    req.on('timeout', () => {
      req.destroy();
      handleOfflineGrace();
    });

    req.write(payload);
    req.end();
  } catch (err: unknown) {
    handleOfflineGrace();
  }
}

function handleOfflineGrace() {
  const now = new Date();
  if (licenseState.gracePeriodExpiresAt && now < licenseState.gracePeriodExpiresAt) {
    console.log('[License Guard] Operating in offline grace period until next validation cycle.');
    licenseState.isActive = true;
    licenseState.status = 'Active (Offline Grace Period)';
  } else {
    licenseState.isActive = false;
    licenseState.status = 'Grace Period Expired';
    licenseState.revocationReason = 'Unable to verify contractor license with licensing authority for over 48 hours.';
    console.error('[License Guard] CRITICAL: License grace period expired without authority check-in.');
  }
}

/**
 * Express Middleware: Enforces IP Protection Killswitch
 * Prevents provisioning or signaling if the contractor license is revoked
 */
export function licenseGateMiddleware(req: Request, res: Response, next: NextFunction) {
  // Always permit admin UI, pin self-service, health checks, and static assets so status can be viewed
  if (
    req.path.startsWith('/admin') ||
    req.path.startsWith('/api/admin') ||
    req.path.startsWith('/pin') ||
    req.path === '/api/health' ||
    req.path.startsWith('/license') ||
    req.path.startsWith('/api/v1/license') ||
    req.path === '/branding/logo' ||
    req.path === '/favicon.ico' ||
    req.path === '/favicon.png'
  ) {
    return next();
  }

  if (!licenseState.isActive) {
    return res.status(403).json({
      ok: false,
      error: 'LICENSE_SUSPENDED',
      message: licenseState.revocationReason || 'This CKM Handler server is currently disabled. Please contact your license administrator.'
    });
  }

  next();
}

/**
 * Initializes the 24-hour phone-home license guard daemon
 */
let licenseTimer: NodeJS.Timeout | null = null;

export function startLicenseGuardDaemon(): void {
  // Check immediately on boot
  validateContainerLicense();

  // Run periodic heartbeat check every 24 hours
  licenseTimer = setInterval(() => {
    validateContainerLicense();
  }, 24 * 3600 * 1000);
  licenseTimer.unref();
}

export function stopLicenseGuardDaemon(): void {
  if (licenseTimer) {
    clearInterval(licenseTimer);
    licenseTimer = null;
  }
}
