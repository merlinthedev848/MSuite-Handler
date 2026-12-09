import http from 'http';
import https from 'https';
import systemDb, { logActivity } from '../database/systemDb';
import { sendEmail, SmtpConfig } from './emailService';
import { decryptSecret } from './credentialCrypto';
import { broadcastDeviceLog } from './telemetryStream';

export interface ExtensionStatusSnapshot {
  extension: string;
  displayName: string;
  customerName?: string;
  pbxStatus: string;
}

const lastKnownOnline = new Map<string, boolean>();
const lastAlertSentAt = new Map<string, number>();
const COOLDOWN_MS = 15 * 60 * 1000; // 15 min cooldown per extension

export function isOnlinePbxStatus(status: string): boolean {
  const s = String(status || '').trim().toLowerCase();
  return s === 'registered' || s === 'idle' || s === 'online' || s === 'ok';
}

function postJsonWebhook(webhookUrl: string, bodyObj: Record<string, unknown>): Promise<void> {
  return new Promise((resolve) => {
    try {
      const parsed = new URL(webhookUrl);
      const lib = parsed.protocol === 'https:' ? https : http;
      const body = JSON.stringify(bodyObj);
      const req = lib.request({
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method: 'POST',
        timeout: 6000,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body)
        }
      }, (res) => {
        res.resume();
        resolve();
      });
      req.on('error', () => resolve());
      req.on('timeout', () => { req.destroy(); resolve(); });
      req.write(body);
      req.end();
    } catch {
      resolve();
    }
  });
}

/**
 * Evaluates extension registration transitions after a read-only PBX sync.
 * Fires webhook and/or email alerts when previously online extensions drop offline.
 */
export async function evaluateOfflineTransitions(snapshots: ExtensionStatusSnapshot[]): Promise<ExtensionStatusSnapshot[]> {
  const newlyOffline: ExtensionStatusSnapshot[] = [];
  const now = Date.now();

  for (const snap of snapshots) {
    const onlineNow = isOnlinePbxStatus(snap.pbxStatus);
    const wasOnline = lastKnownOnline.get(snap.extension);
    lastKnownOnline.set(snap.extension, onlineNow);

    if (wasOnline === true && !onlineNow) {
      const prevAlert = lastAlertSentAt.get(snap.extension) || 0;
      if (now - prevAlert >= COOLDOWN_MS) {
        lastAlertSentAt.set(snap.extension, now);
        newlyOffline.push(snap);
      }
    }
  }

  if (newlyOffline.length === 0) return [];

  try {
    const cfg = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as Record<string, any> | undefined;
    if (!cfg || !cfg.alert_offline_enabled) return newlyOffline;

    const summaryLines = newlyOffline.map(e =>
      `Ext ${e.extension} (${e.displayName}${e.customerName ? ` · ${e.customerName}` : ''}) -> ${e.pbxStatus || 'Offline'}`
    );
    const headline = `[MSuite Handler Alert] ${newlyOffline.length} extension(s) went offline`;
    const bodyText = `${headline}\n\n${summaryLines.join('\n')}\n\nTimestamp: ${new Date().toISOString()}`;

    broadcastDeviceLog('PBX', 'WARN', `[Offline Alert] ${newlyOffline.length} extension(s) dropped offline: ${newlyOffline.map(e => e.extension).join(', ')}`, {
      deviceIdentifier: 'Alert Engine'
    });
    logActivity('OFFLINE_ALERT', `${newlyOffline.length} extension(s) went offline: ${newlyOffline.map(e => e.extension).join(', ')}`, '127.0.0.1');

    const dispatches: Promise<unknown>[] = [];

    const webhookUrl = String(cfg.alert_webhook_url || '').trim();
    if (webhookUrl) {
      // Compatible with Slack, Discord, Microsoft Teams, and generic JSON webhooks
      dispatches.push(
        postJsonWebhook(webhookUrl, {
          text: bodyText,
          content: bodyText,
          title: headline,
          event: 'extensions_offline',
          count: newlyOffline.length,
          extensions: newlyOffline,
          timestamp: new Date().toISOString()
        })
      );
    }

    const alertEmail = String(cfg.alert_email || '').trim();
    if (alertEmail && alertEmail.includes('@') && cfg.smtp_host) {
      const smtpCfg: SmtpConfig = {
        host: String(cfg.smtp_host || ''),
        port: Number(cfg.smtp_port) || 587,
        secure: cfg.smtp_secure === 1,
        user: String(cfg.smtp_user || ''),
        pass: decryptSecret(String(cfg.smtp_pass || '')),
        from: String(cfg.smtp_from || `MSuite Alerts <no-reply@${cfg.pbx_server || 'localhost'}>`)
      };
      dispatches.push(
        sendEmail(smtpCfg, {
          to: alertEmail,
          subject: headline,
          text: bodyText,
          html: `<div style="font-family:sans-serif;padding:16px;background:#fff7ed;border:1px solid #fed7aa;border-radius:8px;">
            <h3 style="color:#c2410c;margin-top:0;">${headline}</h3>
            <ul>${summaryLines.map(l => `<li>${l}</li>`).join('')}</ul>
            <p style="font-size:12px;color:#64748b;">Detected at ${new Date().toUTCString()}</p>
          </div>`
        })
      );
    }

    if (dispatches.length > 0) {
      await Promise.allSettled(dispatches);
    }
  } catch (err) {
    console.warn('[AlertService] Notice dispatching offline alert:', err);
  }

  return newlyOffline;
}

export function resetAlertStateForTest(): void {
  lastKnownOnline.clear();
  lastAlertSentAt.clear();
}
