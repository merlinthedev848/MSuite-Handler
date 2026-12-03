import crypto from 'crypto';
import { Router, Request, Response } from 'express';
import systemDb, { logActivity } from '../database/systemDb';
import vaultDb from '../database/vaultDb';
import { sendEmail, SmtpConfig } from '../services/emailService';
import { broadcastDeviceLog } from '../services/telemetryStream';
import { ServerConfigRow } from '../types/models';
import { decryptSecret } from '../services/credentialCrypto';
import { authorizeExtensionLicense } from '../services/licenseService';

function escapeHtml(value: string): string {
  return String(value || '').replace(/[&<>"']/g, (ch) => {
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

const router = Router();

// In-memory rate limiting: max 3 requests per 10 minutes per email/IP
const rateLimitMap = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(key: string, maxLimit = 3, windowMs = 10 * 60 * 1000): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(key);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (entry.count >= maxLimit) {
    return false;
  }
  entry.count++;
  return true;
}

// Clean up stale rate limits every 15 minutes
const cleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateLimitMap.entries()) {
    if (now > v.resetAt) rateLimitMap.delete(k);
  }
}, 15 * 60 * 1000);
cleanupTimer.unref();

function maskEmail(email: string): string {
  const parts = email.split('@');
  if (parts.length !== 2) return '***@***';
  const [user, domain] = parts;
  const maskedUser = user.length <= 2 
    ? user[0] + '***' 
    : user[0] + '***' + user[user.length - 1];
  return `${maskedUser}@${domain}`;
}

interface ExtensionInfo {
  extension: string;
  display_name: string;
  email?: string;
}

interface VaultContactInfo {
  extension: string;
  full_name?: string;
  email?: string;
}

/**
 * POST /api/v1/self-service/request-pin
 * Customer Self-Service PIN Generation Endpoint
 * Supports:
 *   1. Email-Only: looks up extension registered to this email address automatically.
 *   2. Dual-Verification: verifies extension + email match when both provided.
 * Enforces email dispatch ONLY. PIN code is never returned in HTTP response.
 */
router.post('/api/v1/self-service/request-pin', async (req: Request, res: Response) => {
  const ip = req.ip || req.socket.remoteAddress || '127.0.0.1';
  const rawEmailInput = String(req.body?.email || '').trim().toLowerCase();
  const rawExt = String(req.body?.extension || '').trim();

  if (!rawEmailInput || !rawEmailInput.includes('@')) {
    return res.status(400).json({
      ok: false,
      error: 'Please enter a valid email address.'
    });
  }

  // Rate Limiting (per IP and per Email)
  if (!checkRateLimit(`ip_${ip}`, 10) || !checkRateLimit(`email_${rawEmailInput}`, 3)) {
    return res.status(429).json({
      ok: false,
      error: 'Too many PIN requests submitted. Please wait 10 minutes before requesting another code.'
    });
  }

  let targetExt = '';
  let displayName = '';
  let registeredEmail = '';

  if (rawExt) {
    // Dual Verification Mode (Specific extension requested)
    if (!/^\d{2,10}$/.test(rawExt)) {
      return res.status(400).json({
        ok: false,
        error: 'Please enter a valid numeric extension number (e.g. 101, 709).'
      });
    }

    const extRow = systemDb.prepare(`
      SELECT extension, display_name, email 
      FROM extensions 
      WHERE extension = ? AND is_active = 1
    `).get(rawExt) as ExtensionInfo | undefined;

    const contactRow = vaultDb.prepare(`
      SELECT extension, full_name, email 
      FROM contacts 
      WHERE extension = ?
    `).get(rawExt) as VaultContactInfo | undefined;

    if (!extRow && !contactRow) {
      return res.status(404).json({
        ok: false,
        error: `Extension ${rawExt} was not found in the communications directory. Please check the number or contact IT support.`
      });
    }

    targetExt = rawExt;
    displayName = extRow?.display_name || contactRow?.full_name || `Extension ${rawExt}`;
    registeredEmail = (extRow?.email || contactRow?.email || '').trim();

    if (!registeredEmail || !registeredEmail.includes('@')) {
      return res.status(422).json({
        ok: false,
        error: `No registered email address is on file for Extension ${rawExt}. For security, provisioning PINs cannot be generated without a verified email on file. Please contact your system administrator to add your email address.`
      });
    }

    if (rawEmailInput !== registeredEmail.toLowerCase()) {
      broadcastDeviceLog('SECURITY', 'WARN', `[PIN Request Rejected] Extension ${rawExt}: entered email "${rawEmailInput}" does not match registered record on PBX`, {
        deviceIdentifier: `Ext ${rawExt}`,
        ipAddress: ip
      });
      return res.status(403).json({
        ok: false,
        error: `The email address entered does not match the registered email address on file for Extension ${rawExt}. Please enter the correct email or contact IT support.`
      });
    }
  } else {
    // Email-Only Mode: lookup extension by email
    const extRows = systemDb.prepare(`
      SELECT extension, display_name, email 
      FROM extensions 
      WHERE LOWER(TRIM(email)) = ? AND is_active = 1
    `).all(rawEmailInput) as ExtensionInfo[];

    let matched: ExtensionInfo[] = extRows || [];
    if (!matched.length) {
      const contactRows = vaultDb.prepare(`
        SELECT extension, full_name as display_name, email 
        FROM contacts 
        WHERE LOWER(TRIM(email)) = ?
      `).all(rawEmailInput) as ExtensionInfo[];
      matched = contactRows || [];
    }

    if (!matched.length) {
      return res.status(404).json({
        ok: false,
        error: 'No active extension was found registered to this email address. Please verify your email address or contact your administrator.'
      });
    }

    const primary = matched[0];
    targetExt = primary.extension;
    displayName = primary.display_name || `Extension ${targetExt}`;
    registeredEmail = (primary.email || rawEmailInput).trim();
  }

  // Enforce per-user license before issuing a self-service provisioning PIN
  const licenseAuth = authorizeExtensionLicense(targetExt);
  if (!licenseAuth.authorized) {
    broadcastDeviceLog('SECURITY', 'WARN', `[Self-Service PIN Blocked] Ext ${targetExt}: ${licenseAuth.code}`, {
      deviceIdentifier: `Ext ${targetExt}`,
      ipAddress: ip
    });
    return res.status(403).json({
      ok: false,
      code: licenseAuth.code,
      error: licenseAuth.message
    });
  }

  // Invalidate previous unclaimed PINs for this extension
  systemDb.prepare('DELETE FROM softphone_pins WHERE extension = ? AND claimed = 0').run(targetExt);

  // Generate secure random 8-digit PIN
  const pin = crypto.randomInt(10000000, 100000000).toString();
  const expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString(); // 24-hour validity

  systemDb.prepare(`
    INSERT INTO softphone_pins (code, extension, expires_at)
    VALUES (?, ?, ?)
  `).run(pin, targetExt, expiresAt);

  // Fetch Server Branding & SMTP configuration
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow & {
    smtp_host?: string;
    smtp_port?: number;
    smtp_secure?: number;
    smtp_user?: string;
    smtp_pass?: string;
    smtp_from?: string;
  };

  const brandName = config.brand_name || 'MerlinSIP';
  const dataHandlerUrl = config.data_handler_url || `https://${req.get('host') || 'localhost'}`;
  const primaryColor = /^#[0-9a-fA-F]{3,8}$/.test(config.primary_color || '') ? config.primary_color! : '#2563EB';
  const supportEmail = config.support_email || 'support@merlinsip.com';
  const safeBrand = escapeHtml(brandName);
  const safeDisplay = escapeHtml(displayName);
  const safeExt = escapeHtml(targetExt);
  const safeSupport = escapeHtml(supportEmail);

  const smtpConfig: SmtpConfig = {
    host: config.smtp_host || '',
    port: config.smtp_port || 587,
    secure: config.smtp_secure === 1,
    user: config.smtp_user || '',
    pass: decryptSecret(config.smtp_pass || ''),
    from: config.smtp_from || `${brandName} Telephony <no-reply@${req.get('host')?.split(':')[0] || 'telephony'}>`
  };

  const formattedPin = `${pin.substring(0, 4)} ${pin.substring(4)}`;
  const setupUrl = `${dataHandlerUrl.replace(/\/+$/, '')}/sip/provision/${pin}`;

  const emailHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>${safeBrand} Softphone Provisioning Code</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f8fafc; margin: 0; padding: 30px 15px; color: #1e293b;">
  <div style="max-width: 540px; margin: 0 auto; background: #ffffff; border-radius: 12px; border: 1px solid #e2e8f0; overflow: hidden; box-shadow: 0 4px 12px rgba(0,0,0,0.05);">
    <div style="background-color: ${primaryColor}; padding: 24px 30px; text-align: center;">
      <h1 style="color: #ffffff; margin: 0; font-size: 20px; font-weight: 700; letter-spacing: -0.5px;">${safeBrand} Communications</h1>
      <p style="color: rgba(255,255,255,0.85); margin: 6px 0 0 0; font-size: 13px;">Softphone Self-Service Provisioning</p>
    </div>
    
    <div style="padding: 30px;">
      <p style="margin: 0 0 16px 0; font-size: 15px; line-height: 1.5;">Hello <strong>${safeDisplay}</strong>,</p>
      <p style="margin: 0 0 24px 0; font-size: 14px; line-height: 1.5; color: #475569;">
        A new setup PIN code was requested for your telephone extension <strong>${safeExt}</strong>. Use this one-time code to connect your MerlinSIP softphone.
      </p>

      <div style="background: #f1f5f9; border: 2px dashed #cbd5e1; border-radius: 8px; padding: 20px; text-align: center; margin-bottom: 24px;">
        <span style="font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #64748b; display: block; margin-bottom: 6px;">Your 8-Digit Provisioning PIN</span>
        <div style="font-size: 32px; font-weight: 800; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; letter-spacing: 4px; color: #0f172a;">${formattedPin}</div>
        <span style="font-size: 12px; color: #e11d48; margin-top: 8px; display: block;">Expires in 24 hours (Single use)</span>
      </div>

      <h3 style="font-size: 14px; margin: 0 0 10px 0; color: #0f172a;">How to activate:</h3>
      <ol style="margin: 0 0 24px 0; padding-left: 20px; font-size: 13.5px; line-height: 1.6; color: #334155;">
        <li>Open your <strong>${safeBrand}</strong> softphone application.</li>
        <li>Select <strong>Quick Provision with PIN</strong>.</li>
        <li>Enter Extension <strong>${safeExt}</strong> and the 8-digit PIN above.</li>
      </ol>

      <div style="text-align: center; margin: 25px 0;">
        <a href="${setupUrl}" style="background-color: ${primaryColor}; color: #ffffff; text-decoration: none; padding: 12px 24px; border-radius: 6px; font-size: 14px; font-weight: 600; display: inline-block;">
          ⚡ Auto-Configure My Softphone
        </a>
      </div>

      <div style="border-top: 1px solid #e2e8f0; padding-top: 18px; margin-top: 25px; font-size: 12px; color: #94a3b8; line-height: 1.5;">
        <p style="margin: 0 0 6px 0;"><strong>Security Notice:</strong> If you did not request this PIN, no action is needed. Your existing configuration remains active. You can report unauthorized requests to <a href="mailto:${safeSupport}" style="color: #64748b;">${safeSupport}</a>.</p>
      </div>
    </div>
  </div>
</body>
</html>
  `;

  // Dispatch Email
  const emailResult = await sendEmail(smtpConfig, {
    to: registeredEmail,
    subject: `Your ${brandName} Softphone PIN Code (Ext ${targetExt})`,
    text: `Hello ${displayName},\n\nYour softphone provisioning PIN for extension ${targetExt} is: ${pin}\n\nThis PIN is valid for 24 hours.\n\nOpen your softphone, select 'Quick Provision with PIN', and enter Extension ${targetExt} with PIN ${pin}.\n\nDirect Setup Link: ${setupUrl}\n`,
    html: emailHtml
  });

  // Audit Logging & Real-Time Telemetry
  broadcastDeviceLog('SOFTPHONE', emailResult.success ? 'INFO' : 'WARN', `[Self-Service PIN] PIN code generated for Ext ${targetExt}. Email status to ${maskEmail(registeredEmail)}: ${emailResult.message}`, {
    deviceIdentifier: `Ext ${targetExt}`,
    ipAddress: ip,
    metadata: { extension: targetExt, maskedEmail: maskEmail(registeredEmail), emailDelivered: emailResult.success }
  });

  logActivity('PIN_SELF_SERVICE_REQUEST', `Ext ${targetExt} requested setup PIN. Dispatched to ${maskEmail(registeredEmail)}. Result: ${emailResult.message}`, ip);

  // Response to client: NOTICE: PIN IS EXCLUDED FROM RESPONSE FOR SECURITY!
  return res.json({
    ok: true,
    message: `A new 8-digit setup PIN has been generated and sent to ${maskEmail(registeredEmail)}.`,
    maskedEmail: maskEmail(registeredEmail),
    emailDelivered: emailResult.success,
    emailStatus: emailResult.message
  });
});

export default router;
