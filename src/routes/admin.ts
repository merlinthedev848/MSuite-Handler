import { AdminConfigInputSchema } from '../validators/schemas';
import { sendEmail, SmtpConfig } from '../services/emailService';
import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import net from 'net';
import dgram from 'dgram';
import multer from 'multer';
import systemDb, { hashPassword, verifyPassword, logActivity, ignoreExtension, clearIgnoredExtension } from '../database/systemDb';
import vaultDb from '../database/vaultDb';
import { ADMIN_USER, ADMIN_PASS, UPLOADS_DIR, PORT, SERVER_DOMAIN, DEFAULT_PBX_SERVER, DEFAULT_PBX_TRANSPORT, APP_VERSION } from '../config';
import { generateRouterConfig, RouterConfigParams } from '../templates/routerTemplates';
import { HANDSET_CATALOG, ROUTER_CATALOG, generateDefaultHandsetConfig } from '../templates/catalog';
import { siteDefaultsForPbx, substituteTemplateVariables } from './hardwareProvision';
import { sanitizeBlfKeys } from '../templates/blf';
import { sanitizeDialPlan, sanitizeTimezone } from '../templates/site';
import { HandsetAccountConfig } from '../templates/yealink';
import { recordDeviceProvisionEvent, readDeviceProvisionLog, takeDiscoveredProvisionLog } from '../services/deviceProvisionLog';
import { licenseState } from '../services/licenseGuard';
import {
  assignUserLicense,
  authorizeExtensionLicense,
  bulkIssueLicensesForUnlicensed,
  getLicenseForExtension,
  normalizeLicenseStatus,
  syncLicensesFromAccountsServer
} from '../services/licenseService';
import { syncExtensionsFromPbx, syncPbxInstance, PbxSyncConfig, resolvePbxSyncPort, updatePbxSyncSchedule } from '../services/pbxSyncService';
import { encryptSecret, decryptSecret, isUsableSipSecretForExtension, isWebSha256Hash } from '../services/credentialCrypto';
import {
  getActivePinForExtension,
  replacePinForExtension,
  revokePinByPlainCode
} from '../services/pinService';
import { decryptPinCode, pinLogReference } from '../services/pinCrypto';
import { resolvePublicBaseUrl, resolvePublicHostname, resolveNoReplyHostname } from '../services/publicUrl';
import { AdminRequest, AdminRole, ServerConfigRow, PbxInstanceRow, AdminUserRow, AdminSessionRow, CountRow, TotalBytesRow, GdprRetentionPolicyRow, HandsetWithExtensionRow, ExtensionRow, defaultServerConfig } from '../types/models';
import { getSocketStats, getActiveSoftphones } from '../services/socketService';
import { runDatabaseBackup, listBackups, resolveBackupPath, verifyBackupIntegrity } from '../services/backupService';
import { createScopedApiKey, listScopedApiKeys, revokeScopedApiKey, VALID_API_SCOPES } from '../services/apiKeyService';
import { createWebhook, listWebhooks, deleteWebhook, listWebhookDeliveries, dispatchWebhookEvent } from '../services/webhookService';
import { registerSseClient, getRecentDeviceLogs, getFilteredDeviceLogs, clearDeviceLogs, broadcastDeviceLog } from '../services/telemetryStream';
import { getPresenceMap } from '../services/presenceService';
import { 
  getFirmwareCatalogStatus, 
  downloadFirmwareForModel, 
  saveUploadedFirmware, 
  deleteFirmwareFile, 
  syncAllStableFirmwares,
  findFirmwareFile
} from '../services/firmwareService';
import { performance } from 'perf_hooks';

const router = Router();

const EXTENSION_RE = /^\d{2,10}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validEmail(value: string): boolean {
  return value === '' || EMAIL_RE.test(value);
}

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

function parseExpiryHours(value: unknown): number | null {
  if (value === undefined || value === null || value === '') return 72;
  const hours = parseInt(String(value), 10);
  if (!Number.isFinite(hours) || hours < 1 || hours > 8760) return null;
  return hours;
}

function normalizeMac(value: unknown): string | null {
  const raw = String(value || '').trim().toLowerCase();
  if (!raw || !/^[0-9a-f:.\-\s]+$/.test(raw)) return null;
  const clean = raw.replace(/[:.\-\s]/g, '');
  return /^[0-9a-f]{12}$/.test(clean) ? clean : null;
}

// Configure Logo Upload Storage (raster images only to prevent stored XSS)
const ALLOWED_LOGO_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.ico']);
const logoStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, UPLOADS_DIR);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || '.png';
    if (!ALLOWED_LOGO_EXTS.has(ext)) {
      return cb(new Error('Only PNG, JPG, WEBP, or ICO logo files are allowed.'), '');
    }
    const id = `logo_${Date.now()}`;
    cb(null, `${id}${ext}`);
  }
});

const logoUpload = multer({
  storage: logoStorage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB max logo size
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_LOGO_EXTS.has(ext)) {
      return cb(new Error('Only PNG, JPG, WEBP, or ICO logo files are allowed.'));
    }
    cb(null, true);
  }
});

// Configure In-Memory Buffer Upload for Firmware Binaries (up to 350MB)
const firmwareUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 350 * 1024 * 1024 }
});

const getServerConfigStmt = systemDb.prepare('SELECT * FROM server_config WHERE id = 1');

export interface AuthenticatedAdmin {
  id: number;
  username: string;
  displayName: string;
  role: string;
  permissions: string[];
}

// Shared failed-attempt limiter for both the JSON login route and HTTP Basic Auth.
const loginFailedAttempts = new Map<string, { count: number; resetAt: number }>();
const ADMIN_LOGIN_WINDOW_MS = 5 * 60 * 1000;
const ADMIN_LOGIN_MAX_FAILURES = 5;

function getAdminFailureRecord(ip: string, now = Date.now()): { count: number; resetAt: number } {
  let attempt = loginFailedAttempts.get(ip);
  if (!attempt || now >= attempt.resetAt) {
    attempt = { count: 0, resetAt: now + ADMIN_LOGIN_WINDOW_MS };
    loginFailedAttempts.set(ip, attempt);
  }
  return attempt;
}

function adminLoginWaitSeconds(ip: string, now = Date.now()): number {
  const attempt = loginFailedAttempts.get(ip);
  return attempt && now < attempt.resetAt && attempt.count >= ADMIN_LOGIN_MAX_FAILURES
    ? Math.ceil((attempt.resetAt - now) / 1000)
    : 0;
}

function recordAdminLoginFailure(ip: string, now = Date.now()): void {
  const attempt = getAdminFailureRecord(ip, now);
  attempt.count++;
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, attempt] of loginFailedAttempts.entries()) {
    if (now >= attempt.resetAt) loginFailedAttempts.delete(ip);
  }
}, 5 * 60 * 1000).unref();

// Session-Backed & Basic Auth Admin Middleware
function isCrossOriginRequest(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host !== (req.headers.host || '');
  } catch {
    return true;
  }
}

// Short-lived, stream-scoped tickets for the SSE endpoint: the long-lived admin
// session token must never appear in a URL (and therefore in access logs).
const shellStreamTickets = new Map<string, { sessionToken: string; expiresAt: number }>();
const SHELL_STREAM_TICKET_TTL_MS = 60 * 60 * 1000;

function issueShellStreamTicket(sessionToken: string): string {
  const now = Date.now();
  for (const [key, value] of shellStreamTickets) {
    if (value.expiresAt <= now) shellStreamTickets.delete(key);
  }
  const ticket = crypto.randomBytes(32).toString('hex');
  shellStreamTickets.set(ticket, { sessionToken, expiresAt: now + SHELL_STREAM_TICKET_TTL_MS });
  return ticket;
}

function redeemShellStreamTicket(ticket: string): string | undefined {
  const entry = shellStreamTickets.get(String(ticket || ''));
  if (!entry || entry.expiresAt <= Date.now()) return undefined;
  return entry.sessionToken;
}

export const adminAuth = (req: Request, res: Response, next: NextFunction) => {
  // Allow a short-lived ticket only for EventSource SSE stream (which cannot set Authorization headers)
  const isSseStream = req.path === '/api/admin/shell/stream';
  const queryToken = isSseStream ? redeemShellStreamTicket(String(req.query.token || '')) : undefined;
  const authHeader = req.headers.authorization || (queryToken ? `Bearer ${queryToken}` : undefined);
  if (!authHeader) {
    res.setHeader('WWW-Authenticate', 'Basic realm="CKM Handler Admin"');
    return res.status(401).json({ ok: false, error: 'Authentication required' });
  }

  // 1. Check Bearer / Session Token
  const bearerMatch = authHeader.match(/^Bearer\s+(.*)$/i);
  if (bearerMatch) {
    const token = bearerMatch[1].trim();
    const session = systemDb.prepare(`
      SELECT s.token, s.expires_at, u.id, u.username, u.display_name, u.role, u.permissions, u.is_active
      FROM admin_sessions s
      JOIN admin_users u ON s.user_id = u.id
      WHERE s.token = ? AND datetime(s.expires_at) > datetime('now') AND u.is_active = 1
    `).get(token) as (AdminSessionRow & { id: number; username: string; display_name: string; role: AdminRole; permissions: string; is_active: number }) | undefined;

    if (session) {
      let perms: string[] = [];
      try { perms = JSON.parse(session.permissions || '[]'); } catch {}
      (req as AdminRequest).adminUser = {
        id: session.id,
        username: session.username,
        displayName: session.display_name,
        role: session.role,
        permissions: perms
      } as AuthenticatedAdmin;
      return next();
    }
  }

  // 2. Check HTTP Basic Authentication
  const basicMatch = authHeader.match(/^Basic\s+(.*)$/i);
  if (basicMatch) {
    // Browsers replay cached Basic credentials automatically. Refuse cross-site
    // state-changing requests to prevent login-CSRF against admin endpoints.
    const unsafeMethod = !['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase());
    if (unsafeMethod && isCrossOriginRequest(req)) {
      return res.status(403).json({ ok: false, error: 'Cross-site Basic authentication requests are not allowed. Use a bearer session token.' });
    }

    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    const waitSec = adminLoginWaitSeconds(clientIp);
    if (waitSec > 0) {
      res.setHeader('Retry-After', String(waitSec));
      return res.status(429).json({ ok: false, error: `Too many failed login attempts. Please wait ${waitSec} seconds before retrying.` });
    }
    try {
      const credentials = Buffer.from(basicMatch[1], 'base64').toString('utf-8');
      const [user, pass] = credentials.split(':');
      if (user && pass) {
        // Query database for admin user
        const uRow = systemDb.prepare('SELECT * FROM admin_users WHERE username = ? AND is_active = 1').get(user) as AdminUserRow | undefined;
        if (uRow && verifyPassword(pass, uRow.password_hash, uRow.salt)) {
          loginFailedAttempts.delete(clientIp);
          let perms: string[] = [];
          try { perms = JSON.parse(uRow.permissions || '[]'); } catch {}
          (req as AdminRequest).adminUser = {
            id: uRow.id,
            username: uRow.username,
            displayName: uRow.display_name,
            role: uRow.role,
            permissions: perms
          } as AuthenticatedAdmin;
          return next();
        }

        // Environment fallback for root bootstrap credentials
        const userBuf = Buffer.from(user);
        const adminUserBuf = Buffer.from(ADMIN_USER);
        const passBuf = Buffer.from(pass);
        const adminPassBuf = Buffer.from(ADMIN_PASS);
        if (!uRow && userBuf.length === adminUserBuf.length && passBuf.length === adminPassBuf.length &&
            crypto.timingSafeEqual(userBuf, adminUserBuf) && crypto.timingSafeEqual(passBuf, adminPassBuf)) {
          loginFailedAttempts.delete(clientIp);
          (req as AdminRequest).adminUser = {
            id: 0,
            username: ADMIN_USER,
            displayName: 'Root Administrator',
            role: 'superadmin',
            permissions: ['*']
          } as AuthenticatedAdmin;
          return next();
        }
      }
    } catch {}
    recordAdminLoginFailure(clientIp);
  }

  return res.status(401).json({ ok: false, error: 'Invalid or expired credentials' });
};

// RBAC Granular Permission Guard Middleware
export const requirePermission = (permission: string) => {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = (req as AdminRequest).adminUser as AuthenticatedAdmin | undefined;
    if (!user) {
      return res.status(401).json({ ok: false, error: 'Authentication required' });
    }
    if (user.role === 'superadmin' || (user.permissions && (user.permissions.includes('*') || user.permissions.includes(permission)))) {
      return next();
    }
    return res.status(403).json({ ok: false, error: `Forbidden: Missing required permission [${permission}].` });
  };
};

// ----------------------------------------------------------------------------
// Authentication Endpoints (Login, Logout, Current User)
// ----------------------------------------------------------------------------
router.post('/api/admin/login', (req: Request, res: Response) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const waitSec = adminLoginWaitSeconds(clientIp, now);
  if (waitSec > 0) {
    return res.status(429).json({
      ok: false,
      error: `Too many failed login attempts. Please wait ${waitSec} seconds before retrying.`
    });
  }

  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ ok: false, error: 'Username and password are required.' });
  }

  const cleanUser = String(username).trim();
  const cleanPass = String(password);
  let matchedUser = systemDb.prepare('SELECT * FROM admin_users WHERE username = ? AND is_active = 1').get(cleanUser) as AdminUserRow | undefined;

  let isValid = false;
  if (matchedUser && verifyPassword(cleanPass, matchedUser.password_hash, matchedUser.salt)) {
    isValid = true;
  } else if (!matchedUser) {
    const uBuf = Buffer.from(cleanUser);
    const auBuf = Buffer.from(ADMIN_USER);
    const pBuf = Buffer.from(cleanPass);
    const apBuf = Buffer.from(ADMIN_PASS);
    const userMatch = uBuf.length === auBuf.length && crypto.timingSafeEqual(uBuf, auBuf);
    const passMatch = pBuf.length === apBuf.length && crypto.timingSafeEqual(pBuf, apBuf);
    if (userMatch && passMatch) {
      // Seed and match root user if logging in with env credentials
      const { hash, salt } = hashPassword(ADMIN_PASS);
      systemDb.prepare(`
        INSERT OR IGNORE INTO admin_users (username, password_hash, salt, display_name, role, permissions, is_active)
        VALUES (?, ?, ?, 'System Administrator', 'superadmin', '["*"]', 1)
      `).run(ADMIN_USER, hash, salt);
      matchedUser = systemDb.prepare('SELECT * FROM admin_users WHERE username = ?').get(cleanUser) as AdminUserRow | undefined;
      isValid = true;
    }
  }

  if (!isValid || !matchedUser) {
    recordAdminLoginFailure(clientIp, now);
    return res.status(401).json({ ok: false, error: 'Invalid username or password.' });
  }

  // Clear rate limiter on success
  loginFailedAttempts.delete(clientIp);

  // Generate secure 32-byte session token with 30-day expiry
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();

  systemDb.prepare(`
    INSERT INTO admin_sessions (token, user_id, expires_at)
    VALUES (?, ?, ?)
  `).run(token, matchedUser.id, expiresAt);

  systemDb.prepare('UPDATE admin_users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?').run(matchedUser.id);

  let perms: string[] = [];
  try { perms = JSON.parse(matchedUser.permissions || '[]'); } catch {}

  return res.json({
    ok: true,
    token,
    user: {
      id: matchedUser.id,
      username: matchedUser.username,
      displayName: matchedUser.display_name,
      role: matchedUser.role,
      permissions: perms
    }
  });
});

router.get('/api/admin/me', adminAuth, (req: Request, res: Response) => {
  const user = (req as AdminRequest).adminUser;
  return res.json({ ok: true, user });
});

router.post('/api/admin/logout', adminAuth, (req: Request, res: Response) => {
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.*)$/i);
  if (match) {
    const token = match[1].trim();
    systemDb.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
  }
  return res.json({ ok: true, message: 'Logged out successfully.' });
});

// ----------------------------------------------------------------------------
// Admin Users & Permissions Management (RBAC)
// ----------------------------------------------------------------------------
router.get('/api/admin/users', adminAuth, requirePermission('manage_users'), (req: Request, res: Response) => {
  const users = (systemDb.prepare(`
    SELECT id, username, display_name, role, permissions, is_active, last_login_at, created_at
    FROM admin_users
    ORDER BY id ASC
  `).all() as AdminUserRow[]).map(u => {
    let perms = [];
    try { perms = JSON.parse(u.permissions || '[]'); } catch {}
    return { ...u, permissions: perms };
  });

  return res.json({ ok: true, users });
});

router.post('/api/admin/users', adminAuth, requirePermission('manage_users'), (req: Request, res: Response) => {
  const actor = (req as AdminRequest).adminUser as AuthenticatedAdmin;
  const { username, password, displayName, role, permissions } = req.body;
  if (!username || !password) {
    return res.status(400).json({ ok: false, error: 'Username and password are required.' });
  }

  const cleanUser = String(username).trim().toLowerCase();
  if (cleanUser.length < 3) {
    return res.status(400).json({ ok: false, error: 'Username must be at least 3 characters.' });
  }

  const requestedRole = ['superadmin', 'technician', 'support', 'custom'].includes(role) ? role : 'technician';
  const requestedPerms = Array.isArray(permissions) ? permissions.map(String) : (requestedRole === 'superadmin' ? ['*'] : ['manage_extensions', 'manage_handsets']);
  if (actor.role !== 'superadmin' && (requestedRole === 'superadmin' || requestedPerms.includes('*'))) {
    return res.status(403).json({ ok: false, error: 'Only a Superadmin can create a Superadmin account or grant wildcard (*) permissions.' });
  }

  const existing = systemDb.prepare('SELECT id FROM admin_users WHERE LOWER(username) = ?').get(cleanUser);
  if (existing) {
    return res.status(400).json({ ok: false, error: `Username [${cleanUser}] is already in use.` });
  }

  const { hash, salt } = hashPassword(password);
  const permsJson = JSON.stringify(requestedPerms);

  systemDb.prepare(`
    INSERT INTO admin_users (username, password_hash, salt, display_name, role, permissions, is_active)
    VALUES (?, ?, ?, ?, ?, ?, 1)
  `).run(cleanUser, hash, salt, displayName || cleanUser, requestedRole, permsJson);

  return res.json({ ok: true, message: `Admin user [${cleanUser}] created successfully.` });
});

router.put('/api/admin/users/:id', adminAuth, requirePermission('manage_users'), (req: Request, res: Response) => {
  const actor = (req as AdminRequest).adminUser as AuthenticatedAdmin;
  const id = parseInt(String(req.params.id), 10);
  const targetUser = systemDb.prepare('SELECT * FROM admin_users WHERE id = ?').get(id) as AdminUserRow | undefined;
  if (!targetUser) {
    return res.status(404).json({ ok: false, error: 'User not found.' });
  }

  const { displayName, role, permissions, isActive, password } = req.body;
  const requestedPerms = Array.isArray(permissions) ? permissions.map(String) : undefined;
  if (actor.role !== 'superadmin' && (targetUser.role === 'superadmin' || role === 'superadmin' || requestedPerms?.includes('*'))) {
    return res.status(403).json({ ok: false, error: 'Only a Superadmin can modify Superadmin accounts or grant wildcard (*) permissions.' });
  }

  // Prevent demoting the last active superadmin
  if (targetUser.role === 'superadmin' && (role && role !== 'superadmin' || isActive === 0)) {
    const superCount = (systemDb.prepare("SELECT COUNT(*) as count FROM admin_users WHERE role = 'superadmin' AND is_active = 1 AND id != ?").get(id) as CountRow).count;
    if (superCount === 0) {
      return res.status(400).json({ ok: false, error: 'Cannot demote or disable the only active Superadmin account.' });
    }
  }

  const newName = displayName !== undefined ? String(displayName).trim() : targetUser.display_name;
  const newRole = role !== undefined ? role : targetUser.role;
  const newActive = isActive !== undefined ? (isActive ? 1 : 0) : targetUser.is_active;
  const newPerms = permissions !== undefined ? JSON.stringify(permissions) : targetUser.permissions;

  systemDb.prepare(`
    UPDATE admin_users
    SET display_name = ?, role = ?, permissions = ?, is_active = ?
    WHERE id = ?
  `).run(newName, newRole, newPerms, newActive, id);

  if (password && String(password).trim().length > 0) {
    const { hash, salt } = hashPassword(String(password).trim());
    systemDb.prepare('UPDATE admin_users SET password_hash = ?, salt = ? WHERE id = ?').run(hash, salt, id);
    // Invalidate sessions on password change
    systemDb.prepare('DELETE FROM admin_sessions WHERE user_id = ?').run(id);
  }

  return res.json({ ok: true, message: `User [${targetUser.username}] updated successfully.` });
});

router.delete('/api/admin/users/:id', adminAuth, requirePermission('manage_users'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const curUser = (req as AdminRequest).adminUser as AuthenticatedAdmin;

  if (curUser && curUser.id === id) {
    return res.status(400).json({ ok: false, error: 'You cannot delete your own active administrator account.' });
  }

  const targetUser = systemDb.prepare('SELECT * FROM admin_users WHERE id = ?').get(id) as any;
  if (!targetUser) {
    return res.status(404).json({ ok: false, error: 'User not found.' });
  }

  if (targetUser.role === 'superadmin') {
    const superCount = (systemDb.prepare("SELECT COUNT(*) as count FROM admin_users WHERE role = 'superadmin' AND is_active = 1 AND id != ?").get(id) as any).count;
    if (superCount === 0) {
      return res.status(400).json({ ok: false, error: 'Cannot delete the only remaining Superadmin account.' });
    }
  }

  systemDb.prepare('DELETE FROM admin_sessions WHERE user_id = ?').run(id);
  systemDb.prepare('DELETE FROM admin_users WHERE id = ?').run(id);

  return res.json({ ok: true, message: `Admin user [${targetUser.username}] deleted.` });
});

// Self Password Change Endpoint
router.post('/api/admin/change-password', adminAuth, (req: Request, res: Response) => {
  const { currentPassword, newPassword } = req.body;
  const user = (req as AdminRequest).adminUser as AuthenticatedAdmin;
  if (!user || !user.id) {
    return res.status(400).json({ ok: false, error: 'Cannot change password for unmanaged root user.' });
  }
  if (!currentPassword || !newPassword || newPassword.length < 6) {
    return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters.' });
  }

  const uRow = systemDb.prepare('SELECT * FROM admin_users WHERE id = ?').get(user.id) as AdminUserRow | undefined;
  if (!uRow || !verifyPassword(currentPassword, uRow.password_hash, uRow.salt)) {
    return res.status(400).json({ ok: false, error: 'Current password is incorrect.' });
  }

  const { hash, salt } = hashPassword(newPassword);
  systemDb.prepare('UPDATE admin_users SET password_hash = ?, salt = ? WHERE id = ?').run(hash, salt, user.id);
  logActivity('PASSWORD_CHANGED', `User [${user.username}] updated their password`, req.ip);
  return res.json({ ok: true, message: 'Password updated successfully.' });
});

// Live Audit & Telemetry Activity Stream (Last 40 events)
router.get('/api/admin/audit-logs', adminAuth, (req: Request, res: Response) => {
  const logs = systemDb.prepare(`
    SELECT id, event_type, details, ip_address, created_at
    FROM audit_activity_logs
    ORDER BY id DESC
    LIMIT 40
  `).all();
  return res.json({ ok: true, logs });
});

// ==============================================================================
// Reusable Multi-PBX Latency & SIP OPTIONS Prober
// ==============================================================================
export function probePbxLatency(
  host: string,
  port: number,
  transport: string = 'UDP',
  timeoutMs: number = 2500
): Promise<{ reachable: boolean; latencyMs: string; message: string; error?: string }> {
  const cleanTransport = (transport || 'UDP').toUpperCase();
  const t0 = performance.now();

  if (!host || !Number.isFinite(port) || port < 1 || port > 65535) {
    return Promise.resolve({
      reachable: false,
      latencyMs: '-',
      error: 'Invalid target',
      message: 'A PBX hostname and a port between 1 and 65535 are required.'
    });
  }

  if (cleanTransport === 'TCP') {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      let responded = false;
      socket.setTimeout(timeoutMs);

      socket.connect(port, host, () => {
        responded = true;
        const latency = (performance.now() - t0).toFixed(1);
        socket.destroy();
        resolve({ reachable: true, latencyMs: latency, message: `Connected to ${host}:${port} via TCP in ${latency}ms` });
      });

      socket.on('error', (err) => {
        if (!responded) {
          responded = true;
          socket.destroy();
          resolve({ reachable: false, latencyMs: '-', error: err.message, message: `Failed to connect to ${host}:${port}: ${err.message}` });
        }
      });

      socket.on('timeout', () => {
        if (!responded) {
          responded = true;
          socket.destroy();
          resolve({ reachable: false, latencyMs: '-', error: 'Timeout', message: `Connection to ${host}:${port} timed out after ${timeoutMs}ms` });
        }
      });
    });
  }

  // UDP SIP OPTIONS. A sent packet is not a response: reachable only after a SIP reply.
  return new Promise((resolve) => {
    const client = dgram.createSocket('udp4');
    let settled = false;
    const waitMs = Math.min(Math.max(timeoutMs, 500), 5000);

    function finish(result: { reachable: boolean; latencyMs: string; message: string; error?: string }) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { client.close(); } catch { /* socket may already be closed */ }
      resolve(result);
    }

    const sipPacket = `OPTIONS sip:${host}:${port} SIP/2.0\r\n` +
      `Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-${Date.now()}\r\n` +
      `Max-Forwards: 70\r\n` +
      `From: <sip:probe@ckm-handler>;tag=${Date.now()}\r\n` +
      `To: <sip:${host}>\r\n` +
      `Call-ID: ${Date.now()}@ckm\r\n` +
      `CSeq: 1 OPTIONS\r\n` +
      `User-Agent: CKM-Handler-Probe/1.4.1\r\n` +
      `Content-Length: 0\r\n\r\n`;

    const timer = setTimeout(() => {
      finish({
        reachable: false,
        latencyMs: '-',
        error: 'No SIP response',
        message: `No SIP response from ${host}:${port} within ${waitMs}ms. The packet was sent, but the PBX did not answer.`
      });
    }, waitMs);

    client.on('error', (err) => {
      finish({ reachable: false, latencyMs: '-', error: err.message, message: `Probe failed: ${err.message}` });
    });

    client.on('message', (msg) => {
      const text = msg.toString('utf8');
      if (!text.startsWith('SIP/2.0')) return;
      const latency = (performance.now() - t0).toFixed(1);
      const statusLine = text.split('\r\n', 1)[0] || 'SIP/2.0';
      finish({
        reachable: true,
        latencyMs: latency,
        message: `SIP response from ${host}:${port} in ${latency}ms (${statusLine}).`
      });
    });

    try {
      client.send(Buffer.from(sipPacket), port, host, (err) => {
        if (err) {
          finish({ reachable: false, latencyMs: '-', error: err.message, message: `Probe failed: ${err.message}` });
        }
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'UDP send failed';
      finish({ reachable: false, latencyMs: '-', error: message, message: `Probe failed: ${message}` });
    }
  });
}

// Live SIP OPTIONS & PBX Connection Latency Probe (Multi-PBX capable)
router.post('/api/admin/pbx/ping', adminAuth, async (req: Request, res: Response) => {
  const { pbxId, host: customHost, port: customPort, transport: customTransport } = req.body || {};

  // Case 1: Direct ad-hoc host probe (used in "Test Connection" before saving)
  if (customHost) {
    const port = parseInt(String(customPort || 5060), 10);
    const transport = String(customTransport || 'UDP').toUpperCase();
    const result = await probePbxLatency(customHost, port, transport);
    return res.json({ ok: true, ...result, target: `${customHost}:${port} (${transport})` });
  }

  // Case 2: Specific PBX instance ID
  if (pbxId) {
    const inst = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(pbxId) as PbxInstanceRow | undefined;
    if (!inst) {
      return res.status(404).json({ ok: false, error: `PBX instance [${pbxId}] not found.` });
    }
    const result = await probePbxLatency(inst.host, inst.sip_port, inst.sip_transport);
    const now = new Date().toISOString();
    systemDb.prepare(`
      UPDATE pbx_instances
      SET last_ping_status = ?, last_ping_rtt = ?, last_ping_at = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(result.reachable ? 'CONNECTED' : 'FAILED', result.latencyMs, now, inst.id);

    return res.json({
      ok: true,
      ...result,
      pbxId: inst.id,
      name: inst.name,
      target: `${inst.host}:${inst.sip_port} (${inst.sip_transport})`
    });
  }

  // Case 3: Probe all active PBX instances in parallel
  const instances = systemDb.prepare('SELECT * FROM pbx_instances WHERE is_active = 1').all() as PbxInstanceRow[];
  if (instances.length > 0) {
    const results = await Promise.all(instances.map(async (inst) => {
      const probe = await probePbxLatency(inst.host, inst.sip_port, inst.sip_transport);
      const now = new Date().toISOString();
      systemDb.prepare(`
        UPDATE pbx_instances
        SET last_ping_status = ?, last_ping_rtt = ?, last_ping_at = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).run(probe.reachable ? 'CONNECTED' : 'FAILED', probe.latencyMs, now, inst.id);

      return {
        id: inst.id,
        name: inst.name,
        target: `${inst.host}:${inst.sip_port} (${inst.sip_transport})`,
        reachable: probe.reachable,
        latencyMs: probe.latencyMs,
        message: probe.message
      };
    }));

    const def = results.find(r => r.id === 'default') || results[0];
    return res.json({
      ok: true,
      reachable: def.reachable,
      latencyMs: def.latencyMs,
      message: def.message,
      target: def.target,
      instances: results
    });
  }

  // Fallback to server_config
  const config = systemDb.prepare('SELECT pbx_server, pbx_port, pbx_transport FROM server_config WHERE id = 1').get() as Pick<ServerConfigRow, 'pbx_server' | 'pbx_port' | 'pbx_transport'>;
  const host = String(config?.pbx_server || '').trim();
  const port = parseInt(String(config?.pbx_port || 5060), 10);
  const transport = (config?.pbx_transport || 'UDP').toUpperCase();
  if (!host) {
    return res.json({ ok: true, reachable: false, latencyMs: '-', error: 'Not configured', message: 'No PBX server is configured. Set the PBX server in Global Settings.', target: 'not configured' });
  }
  const probe = await probePbxLatency(host, port, transport);
  return res.json({ ok: true, ...probe, target: `${host}:${port} (${transport})` });
});

// ==============================================================================
// Multi-PBX Cluster Management API Endpoints
// ==============================================================================
router.get('/api/admin/pbx-instances', adminAuth, (req: Request, res: Response) => {
  const rawInstances = systemDb.prepare(`
    SELECT p.*,
           (SELECT COUNT(*) FROM extensions e WHERE e.pbx_id = p.id) as extension_count
    FROM pbx_instances p
    ORDER BY p.is_default DESC, p.name ASC
  `).all() as PbxInstanceRow[];
  const instances = rawInstances.map(inst => ({
    ...inst,
    has_api_secret: Boolean(inst.api_secret && String(inst.api_secret).trim()),
    api_secret: ''
  }));
  return res.json({ ok: true, instances });
});

router.post('/api/admin/pbx-instances', adminAuth, requirePermission('manage_settings'), async (req: Request, res: Response) => {
  const {
    name, host, sip_port, sip_transport, pbx_type,
    api_host, api_port, api_protocol, api_path, api_user, api_secret,
    verify_ssl, is_active, is_default, auto_sync_enabled, auto_sync_interval_mins
  } = req.body || {};

  if (!name || !host) {
    return res.status(400).json({ ok: false, error: 'PBX Name and Server Hostname are required.' });
  }

  const cleanName = String(name).trim();
  const cleanHost = String(host).trim();
  const port = parseInt(String(sip_port || 5060), 10);
  const transport = String(sip_transport || 'UDP').toUpperCase();
  const type = String(pbx_type || 'yeastar_api');
  const makeDefault = is_default === 1 || is_default === true || String(is_default) === '1';
  const id = `pbx_${cleanName.toLowerCase().replace(/[^a-z0-9]/g, '_').slice(0, 16)}_${crypto.randomBytes(3).toString('hex')}`;

  if (makeDefault) {
    systemDb.prepare('UPDATE pbx_instances SET is_default = 0').run();
  }

  systemDb.prepare(`
    INSERT INTO pbx_instances (
      id, name, host, sip_port, sip_transport, pbx_type,
      api_host, api_port, api_protocol, api_path, api_user, api_secret,
      verify_ssl, is_active, is_default, auto_sync_enabled, auto_sync_interval_mins,
      timezone, dial_plan
    ) VALUES (
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?,
      ?, ?
    )
  `).run(
    id, cleanName, cleanHost, port, transport, type,
    String(api_host || '').trim(), resolvePbxSyncPort(type, api_port),
    String(api_protocol || 'https'), String(api_path || 'api/v2.0.0'),
    String(api_user || '').trim(), encryptSecret(String(api_secret || '').trim()),
    verify_ssl ? 1 : 0, is_active !== false ? 1 : 0, makeDefault ? 1 : 0,
    auto_sync_enabled !== false ? 1 : 0, parseInt(String(auto_sync_interval_mins || 5), 10),
    sanitizeTimezone(req.body?.timezone), sanitizeDialPlan(req.body?.dial_plan)
  );

  logActivity('PBX_INSTANCE_CREATED', `Added PBX instance [${cleanName}] (${cleanHost}:${port})`, req.ip);
  broadcastDeviceLog('PBX', 'INFO', `New PBX instance registered: [${cleanName}] (${cleanHost}:${port})`, {
    deviceIdentifier: cleanHost,
    ipAddress: req.ip
  });

  // Background ping probe to initialize status
  probePbxLatency(cleanHost, port, transport).then(result => {
    systemDb.prepare(`
      UPDATE pbx_instances
      SET last_ping_status = ?, last_ping_rtt = ?, last_ping_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(result.reachable ? 'CONNECTED' : 'FAILED', result.latencyMs, id);
  }).catch(() => {});

  const created = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(id);
  return res.json({ ok: true, message: `PBX instance [${cleanName}] created successfully.`, instance: created });
});

router.put('/api/admin/pbx-instances/:id', adminAuth, requirePermission('manage_settings'), async (req: Request, res: Response) => {
  const id = String(req.params.id || '');
  const existing = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(id) as PbxInstanceRow | undefined;
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'PBX instance not found.' });
  }

  const {
    name, host, sip_port, sip_transport, pbx_type,
    api_host, api_port, api_protocol, api_path, api_user, api_secret,
    verify_ssl, is_active, is_default, auto_sync_enabled, auto_sync_interval_mins
  } = req.body || {};

  const cleanName = String(name || existing.name).trim();
  const cleanHost = String(host || existing.host).trim();
  const port = parseInt(String(sip_port || existing.sip_port), 10);
  const transport = String(sip_transport || existing.sip_transport).toUpperCase();
  const type = String(pbx_type || existing.pbx_type);

  if ((is_default === 1 || is_default === true || String(is_default) === '1') && !existing.is_default) {
    systemDb.prepare('UPDATE pbx_instances SET is_default = 0').run();
  }

  // Keep the API/AMI port consistent with the selected engine
  const resolvedApiPort = resolvePbxSyncPort(type, api_port !== undefined ? api_port : null, { type: existing.pbx_type, port: existing.api_port });

  systemDb.prepare(`
    UPDATE pbx_instances SET
      name = ?, host = ?, sip_port = ?, sip_transport = ?, pbx_type = ?,
      api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?, api_secret = ?,
      verify_ssl = ?, is_active = ?, is_default = ?, auto_sync_enabled = ?, auto_sync_interval_mins = ?,
      timezone = ?, dial_plan = ?,
      updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    cleanName, cleanHost, port, transport, type,
    api_host !== undefined ? String(api_host).trim() : existing.api_host,
    resolvedApiPort,
    api_protocol !== undefined ? String(api_protocol) : existing.api_protocol,
    api_path !== undefined ? String(api_path) : existing.api_path,
    api_user !== undefined ? String(api_user).trim() : existing.api_user,
    api_secret !== undefined && String(api_secret).trim() ? encryptSecret(String(api_secret).trim()) : existing.api_secret,
    verify_ssl !== undefined ? (verify_ssl ? 1 : 0) : existing.verify_ssl,
    is_active !== undefined ? (is_active ? 1 : 0) : existing.is_active,
    is_default !== undefined ? (is_default ? 1 : 0) : existing.is_default,
    auto_sync_enabled !== undefined ? (auto_sync_enabled ? 1 : 0) : existing.auto_sync_enabled,
    auto_sync_interval_mins !== undefined ? parseInt(String(auto_sync_interval_mins), 10) : existing.auto_sync_interval_mins,
    req.body?.timezone !== undefined ? sanitizeTimezone(req.body.timezone) : sanitizeTimezone(existing.timezone),
    req.body?.dial_plan !== undefined ? sanitizeDialPlan(req.body.dial_plan) : sanitizeDialPlan(existing.dial_plan),
    id
  );

  // If this is default, keep server_config in sync
  if (existing.is_default || is_default === 1 || is_default === true || String(is_default) === '1' || id === 'default') {
    systemDb.prepare(`
      UPDATE server_config SET
        pbx_server = ?, pbx_port = ?, pbx_transport = ?, pbx_type = ?,
        api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?,
        verify_ssl = ?, auto_sync_enabled = ?, auto_sync_interval_mins = ?
      WHERE id = 1
    `).run(
      cleanHost, port, transport, type,
      api_host !== undefined ? String(api_host).trim() : existing.api_host,
      resolvedApiPort,
      api_protocol !== undefined ? String(api_protocol) : existing.api_protocol,
      api_path !== undefined ? String(api_path) : existing.api_path,
      api_user !== undefined ? String(api_user).trim() : existing.api_user,
      verify_ssl !== undefined ? (verify_ssl ? 1 : 0) : existing.verify_ssl,
      auto_sync_enabled !== undefined ? (auto_sync_enabled ? 1 : 0) : existing.auto_sync_enabled,
      auto_sync_interval_mins !== undefined ? parseInt(String(auto_sync_interval_mins), 10) : existing.auto_sync_interval_mins
    );
    if (api_secret !== undefined && String(api_secret).trim()) {
      systemDb.prepare('UPDATE server_config SET api_secret = ? WHERE id = 1').run(encryptSecret(String(api_secret).trim()));
    }
  }

  logActivity('PBX_INSTANCE_UPDATED', `Updated PBX instance [${cleanName}]`, req.ip);
  return res.json({ ok: true, message: `PBX instance [${cleanName}] updated successfully.` });
});

router.delete('/api/admin/pbx-instances/:id', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  const id = String(req.params.id || '');
  const target = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(id) as PbxInstanceRow | undefined;
  if (!target) {
    return res.status(404).json({ ok: false, error: 'PBX instance not found.' });
  }

  // Any core, including the primary/default one, can be deleted. Extensions keep
  // working: they are reassigned to the remaining default core, or fall back to
  // the Global Settings values when no core is left.
  const remaining = systemDb.prepare(`
    SELECT * FROM pbx_instances WHERE id != ?
    ORDER BY is_default DESC, is_active DESC, name ASC
  `).all(id) as PbxInstanceRow[];
  const nextDefault = remaining[0] || null;

  systemDb.transaction(() => {
    if (nextDefault) {
      systemDb.prepare('UPDATE extensions SET pbx_id = ? WHERE pbx_id = ?').run(nextDefault.id, id);
    } else if (id !== 'default') {
      systemDb.prepare("UPDATE extensions SET pbx_id = 'default' WHERE pbx_id = ?").run(id);
    }

    systemDb.prepare('DELETE FROM pbx_instances WHERE id = ?').run(id);

    if (target.is_default && nextDefault) {
      systemDb.prepare('UPDATE pbx_instances SET is_default = 1 WHERE id = ?').run(nextDefault.id);
      // Keep the Global Settings mirror in step with the promoted core.
      systemDb.prepare(`
        UPDATE server_config SET
          pbx_server = ?, pbx_port = ?, pbx_transport = ?, pbx_type = ?,
          api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?, verify_ssl = ?
        WHERE id = 1
      `).run(
        nextDefault.host, nextDefault.sip_port, nextDefault.sip_transport, nextDefault.pbx_type,
        nextDefault.api_host || '', nextDefault.api_port || 0, nextDefault.api_protocol || 'https',
        nextDefault.api_path || '', nextDefault.api_user || '', nextDefault.verify_ssl || 0
      );
    }
  })();

  logActivity('PBX_INSTANCE_DELETED', `Deleted PBX instance [${target.name}] (${target.host})`, req.ip);

  return res.json({
    ok: true,
    message: nextDefault
      ? `PBX instance [${target.name}] deleted. Assigned extensions were moved to [${nextDefault.name}].`
      : `PBX instance [${target.name}] deleted. Global Settings values are now used for provisioning.`
  });
});

router.post('/api/admin/pbx-instances/:id/sync', adminAuth, requirePermission('manage_settings'), async (req: Request, res: Response) => {
  const id = String(req.params.id || '');
  const result = await syncPbxInstance(id);
  return res.json({ ok: result.success, ...result });
});

router.post('/api/admin/pbx-instances/:id/ping', adminAuth, async (req: Request, res: Response) => {
  const id = String(req.params.id || '');
  const inst = systemDb.prepare('SELECT * FROM pbx_instances WHERE id = ?').get(id) as PbxInstanceRow | undefined;
  if (!inst) {
    return res.status(404).json({ ok: false, error: `PBX instance [${id}] not found.` });
  }

  const probe = await probePbxLatency(inst.host, inst.sip_port, inst.sip_transport);
  const now = new Date().toISOString();
  systemDb.prepare(`
    UPDATE pbx_instances
    SET last_ping_status = ?, last_ping_rtt = ?, last_ping_at = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(probe.reachable ? 'CONNECTED' : 'FAILED', probe.latencyMs, now, inst.id);

  return res.json({
    ok: true,
    ...probe,
    pbxId: inst.id,
    name: inst.name,
    target: `${inst.host}:${inst.sip_port} (${inst.sip_transport})`
  });
});

// Live Shell Streaming Endpoints (Server-Sent Events + Buffer History)
router.post('/api/admin/shell/stream-ticket', adminAuth, (req: Request, res: Response) => {
  const sessionToken = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  return res.json({ ok: true, ticket: issueShellStreamTicket(sessionToken) });
});

router.get('/api/admin/shell/stream', adminAuth, (req: Request, res: Response) => {
  registerSseClient(res);
});

router.get('/api/admin/shell/history', adminAuth, (req: Request, res: Response) => {
  const limit = parseInt(req.query.limit as string || '250', 10);
  const category = req.query.category as string | undefined;
  const device = req.query.device as string | undefined;
  const search = req.query.search as string | undefined;

  if (category || device || search) {
    const logs = getFilteredDeviceLogs({ category, device, search, limit });
    return res.json({ ok: true, logs });
  }

  const logs = getRecentDeviceLogs(limit);
  return res.json({ ok: true, logs });
});

// Dedicated Filtered Telemetry Endpoints for Individual Devices & Services
router.get('/api/admin/telemetry/device/:identifier', adminAuth, (req: Request, res: Response) => {
  const identifier = String(req.params.identifier || '');
  const limit = parseInt(req.query.limit as string || '100', 10);
  const logs = getFilteredDeviceLogs({ device: identifier, limit });
  return res.json({ ok: true, identifier, count: logs.length, logs });
});

router.get('/api/admin/telemetry/service/:category', adminAuth, (req: Request, res: Response) => {
  const category = String(req.params.category || '');
  const limit = parseInt(req.query.limit as string || '100', 10);
  const logs = getFilteredDeviceLogs({ category, limit });
  return res.json({ ok: true, category, count: logs.length, logs });
});

router.post('/api/admin/shell/clear', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  clearDeviceLogs();
  return res.json({ ok: true, message: 'Shell connectivity log buffer cleared.' });
});

// 1. Dashboard Overview Stats & Component Health
router.get('/api/admin/overview', adminAuth, (req: Request, res: Response) => {
  const tSys0 = performance.now();
  const extCount = (systemDb.prepare('SELECT COUNT(*) as count FROM extensions').get() as CountRow).count;
  const licensedExtCount = (systemDb.prepare("SELECT COUNT(DISTINCT extension) as count FROM user_licenses WHERE status = 'active'").get() as CountRow).count;
  const handsetCount = (systemDb.prepare('SELECT COUNT(*) as count FROM physical_handsets').get() as CountRow).count;
  const pinCount = (systemDb.prepare("SELECT COUNT(*) as count FROM softphone_pins WHERE claimed = 0 AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))").get() as CountRow).count;
  const routerCount = (systemDb.prepare('SELECT COUNT(*) as count FROM routers').get() as CountRow).count;
  const discoveredCount = (systemDb.prepare("SELECT COUNT(*) as count FROM discovered_devices WHERE status = 'PENDING_ADOPTION'").get() as CountRow).count;
  const firmwareCount = (systemDb.prepare("SELECT COUNT(*) as count FROM firmware_binaries WHERE status IN ('AVAILABLE', 'DOWNLOADED', 'CUSTOM_UPLOAD')").get() as CountRow).count;
  const sysPages = systemDb.pragma('page_count', { simple: true });
  const tSys = performance.now() - tSys0;

  const tVault0 = performance.now();
  const msgCount = (vaultDb.prepare('SELECT COUNT(*) as count FROM messages').get() as CountRow).count;
  const fileCount = (vaultDb.prepare('SELECT COUNT(*) as count FROM media_vault_files').get() as CountRow).count;
  const policy = vaultDb.prepare('SELECT * FROM gdpr_retention_policy WHERE id = 1').get() as GdprRetentionPolicyRow | undefined;
  const tVault = performance.now() - tVault0;

  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow;
  const socketStats = getSocketStats();

  const storageRow = vaultDb.prepare('SELECT COALESCE(SUM(file_size), 0) as totalBytes FROM media_vault_files').get() as TotalBytesRow | undefined;
  const totalBytes = storageRow?.totalBytes || 0;

  const mem = process.memoryUsage();
  const memMb = (mem.rss / (1024 * 1024)).toFixed(1);

  // Query all configured PBX instances
  const pbxInstances = systemDb.prepare(`
    SELECT id, name, host, sip_port, sip_transport, pbx_type, is_active, is_default,
           auto_sync_enabled, last_sync_at, last_sync_status,
           last_ping_status, last_ping_rtt, last_ping_at,
           (SELECT COUNT(*) FROM extensions e WHERE e.pbx_id = pbx_instances.id) as extension_count
    FROM pbx_instances
    ORDER BY is_default DESC, name ASC
  `).all() as PbxInstanceRow[];

  // Live Component Health Matrix
  const components = [
    {
      id: 'api',
      name: 'HTTP Application Server',
      status: 'operational',
      latency: `${tSys.toFixed(2)}ms`,
      details: `Node.js ${process.version} · Memory: ${memMb} MB RSS · Port ${PORT}`,
      badge: 'Active'
    },
    {
      id: 'socket',
      name: 'WebSocket Signaling Service',
      status: 'operational',
      latency: '< 1ms',
      details: `${socketStats.connectedClients} active softphone connection(s)`,
      badge: 'Online'
    },
    {
      id: 'system_db',
      name: 'Operational Database (system.db)',
      status: 'operational',
      latency: `${tSys.toFixed(2)}ms`,
      details: `SQLite 3 · WAL Mode · ${sysPages} allocated database page(s)`,
      badge: 'Healthy'
    },
    {
      id: 'vault_db',
      name: 'Encrypted Vault (comms_vault.db)',
      status: 'operational',
      latency: `${tVault.toFixed(2)}ms`,
      details: `AES-256-GCM · ${msgCount} encrypted record(s) · ${fileCount} stored file(s)`,
      badge: 'Encrypted'
    },
    {
      id: 'softphone_prov',
      name: 'Softphone Provisioning Service',
      status: 'operational',
      latency: '< 1ms',
      details: `${pinCount} pending unclaimed claim code(s)`,
      badge: 'Active'
    },
    {
      id: 'deskphone_prov',
      name: 'Deskphone Auto-Provisioning Service',
      status: 'operational',
      latency: '< 1ms',
      details: `${handsetCount} registered hardware MAC address(es)`,
      badge: 'Active'
    },
    {
      id: 'router_engine',
      name: 'Network Gateway Engine',
      status: 'operational',
      latency: '< 1ms',
      details: `${routerCount} configured gateway profile(s)`,
      badge: 'Active'
    },
    {
      id: 'firmware_repo',
      name: 'Firmware Binary Repository',
      status: 'operational',
      latency: '< 1ms',
      details: `${firmwareCount} firmware image package(s) cached internally`,
      badge: 'Ready'
    },
    ...pbxInstances.map(p => {
      const answered = p.last_ping_status === 'CONNECTED';
      const failed = p.last_ping_status === 'FAILED';
      const role = p.is_default ? 'Primary core' : (p.is_active ? 'Cluster node' : 'Inactive');
      return {
        id: `pbx_${p.id}`,
        name: `PBX: ${p.name}`,
        status: answered ? 'operational' : (failed ? 'degraded' : 'unknown'),
        latency: answered && p.last_ping_rtt && p.last_ping_rtt !== '-' ? `${p.last_ping_rtt} ms` : '—',
        details: `Target: ${p.host}:${p.sip_port} (${p.sip_transport}) · ${p.extension_count || 0} extension(s) bound. ${
          answered ? `Last probe ${p.last_ping_rtt} ms.` : (failed ? 'Last probe received no SIP response.' : 'Latency has not been measured.')
        }`,
        badge: failed ? 'Unreachable' : (answered ? role : 'Not probed')
      };
    }),
    {
      id: 'gdpr_daemon',
      name: 'Automated Retention Daemon',
      status: policy?.auto_prune_enabled ? 'operational' : 'paused',
      latency: '-',
      details: `Prune: Chat ${policy?.chat_retention_days || 90}d · Media ${policy?.media_retention_days || 90}d`,
      badge: policy?.auto_prune_enabled ? 'Active' : 'Disabled'
    }
  ];

  return res.json({
    ok: true,
    stats: {
      extensions: extCount,
      licensedExtensions: licensedExtCount,
      handsets: handsetCount,
      unclaimedPins: pinCount,
      routers: routerCount,
      firmwareCount: firmwareCount,
      discoveredDevices: discoveredCount,
      autoAdoptEnabled: config.auto_adopt_enabled === 1,
      autoSync: {
        enabled: config.auto_sync_enabled === 1,
        intervalMins: config.auto_sync_interval_mins || 5,
        lastSyncAt: config.last_sync_at,
        lastSyncStatus: config.last_sync_status || 'IDLE'
      },
      messages: msgCount,
      vaultFiles: fileCount,
      storageMb: (totalBytes / (1024 * 1024)).toFixed(2),
      messagingStats: {
        activeSockets: socketStats.connectedClients,
        totalMessages: msgCount,
        totalFiles: fileCount,
        storageBytes: totalBytes,
        storageMb: (totalBytes / (1024 * 1024)).toFixed(2)
      },
      uptimeSeconds: Math.floor(process.uptime()),
      pbxServer: `${config.pbx_server}:${config.pbx_port} (${config.pbx_transport})`,
      pbxInstances,
      activePbxCount: pbxInstances.filter(p => p.is_active === 1).length,
      handlerUrl: config.data_handler_url,
      licenseKey: config.license_key,
      licenseStatus: licenseState.status,
      isLicenseActive: licenseState.isActive
    },
    components
  });
});

// Purge dummy/test data from communications vault
router.post('/api/admin/vault/purge', adminAuth, requirePermission('manage_gdpr'), (req: Request, res: Response) => {
  vaultDb.exec('DELETE FROM messages; DELETE FROM media_vault_files;');
  logActivity('VAULT_PURGE', 'All messages and media files were purged by administrator.', req.ip);
  return res.json({ ok: true, message: 'Communications vault purged. Message and file counts reset to 0.' });
});

// 2. Extensions Management
router.get('/api/admin/extensions', adminAuth, (req: Request, res: Response) => {
  const adminUser = (req as AdminRequest).adminUser;
  const canViewSecret = Boolean(
    adminUser && (adminUser.role === 'superadmin' || adminUser.role === 'SUPERADMIN' || (Array.isArray(adminUser.permissions) && adminUser.permissions.includes('manage_extensions')))
  );
  const rawRows = systemDb.prepare(`
    SELECT e.extension, e.sip_username, e.sip_password, e.display_name, e.email, e.is_active, e.created_at,
           e.last_registered_at, e.last_ip, e.user_agent, e.pbx_id,
           e.caller_id, e.register_name, e.mobile, e.pbx_status, e.max_registrations, e.has_voicemail, e.customer_name,
           COALESCE(p.name, (SELECT name FROM pbx_instances WHERE is_active = 1 ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC LIMIT 1), 'Global Settings') as pbx_name,
           COALESCE(p.host, (SELECT host FROM pbx_instances WHERE is_active = 1 ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC LIMIT 1), (SELECT pbx_server FROM server_config WHERE id = 1), '') as pbx_host,
           COALESCE(p.sip_port, (SELECT sip_port FROM pbx_instances WHERE is_active = 1 ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC LIMIT 1), 5060) as pbx_port,
           COALESCE(p.sip_transport, (SELECT sip_transport FROM pbx_instances WHERE is_active = 1 ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC LIMIT 1), 'UDP') as pbx_transport,
           (SELECT COALESCE(NULLIF(p2.code_enc, ''), p2.code) FROM softphone_pins p2
              WHERE p2.extension = e.extension AND p2.claimed = 0
                AND (p2.expires_at IS NULL OR datetime(p2.expires_at) > datetime('now'))
              ORDER BY datetime(p2.created_at) DESC LIMIT 1) as active_pin,
           (SELECT COUNT(*) FROM physical_handsets h WHERE h.extension = e.extension) as bound_handsets,
           ul.id as license_id,
           ul.license_key as license_key,
           ul.status as license_status,
           ul.plan as license_plan,
           ul.max_devices as license_max_devices,
           ul.active_devices as license_active_devices,
           ul.expires_at as license_expires_at,
           ul.notes as license_notes
    FROM extensions e
    LEFT JOIN pbx_instances p ON e.pbx_id = p.id
    LEFT JOIN user_licenses ul ON ul.id = (
      SELECT ul2.id FROM user_licenses ul2
      WHERE ul2.extension = e.extension
      ORDER BY CASE WHEN ul2.status = 'active' THEN 0 ELSE 1 END, ul2.id DESC
      LIMIT 1
    )
    ORDER BY e.extension ASC
  `).all() as Array<Record<string, any>>;

  const presenceMap = getPresenceMap();
  const rows = rawRows.map(r => {
    const decryptedPass = decryptSecret(String(r.sip_password || '')).trim();
    const hasWebHash = isWebSha256Hash(decryptedPass) ? 1 : 0;
    const passwordMissing = !isUsableSipSecretForExtension(decryptedPass, String(r.extension)) ? 1 : 0;
    const pState = presenceMap.get(String(r.extension));
    return {
      ...r,
      active_pin: decryptPinCode(r.active_pin) || null,
      sip_password: canViewSecret && !passwordMissing ? decryptedPass : '',
      has_web_hash: hasWebHash,
      password_missing: passwordMissing,
      secret_encrypted_at_rest: String(r.sip_password || '').startsWith('enc:v1:') ? 1 : 0,
      presence_status: pState ? pState.status : null,
      presence_note: pState ? pState.note : '',
      presence_updated_at: pState ? pState.updatedAt : null
    };
  });

  return res.json({ ok: true, extensions: rows });
});

// 2b. Legacy bulk secret-provisioning route is retired: the handler is strictly
// read-only against the PBX and never invents or overwrites SIP secrets.
router.post('/api/admin/pbx/provision-secrets', adminAuth, requirePermission('manage_extensions'), (_req: Request, res: Response) => {
  return res.status(410).json({
    ok: false,
    error: 'Bulk secret provisioning has been removed. CKM Handler is read-only against the PBX; sync the real extension data from the PBX API instead.'
  });
});

router.post('/api/admin/extensions', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const { extension, username, password, displayName, email, pbx_id, issueLicense, licensePlan, licenseMaxDevices, licenseExpiresAt } = req.body;
  const cleanExt = String(extension || '').trim();
  const cleanPass = String(password || '');
  if (!cleanExt || !cleanPass.trim()) {
    return res.status(400).json({ ok: false, error: 'Extension and password are required.' });
  }
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  if (!isUsableSipSecretForExtension(cleanPass, cleanExt)) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'SIP password must be the real plaintext PBX secret (not a 64-character web hash, extension-number placeholder, or placeholder).' });
  }

  const cleanUser = String(username || cleanExt).trim();
  const cleanName = String(displayName || `Extension ${cleanExt}`).trim();
  const cleanEmail = String(email || '').trim();
  const targetPbxId = String(pbx_id || 'default').trim() || 'default';
  if (!validEmail(cleanEmail)) {
    return res.status(400).json({ ok: false, error: 'Enter a valid email address, or leave it blank.' });
  }
  const existing = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?').get(cleanExt);
  if (existing) {
    return res.status(409).json({ ok: false, error: `Extension ${cleanExt} already exists. Edit it instead of creating it again.` });
  }

  systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, pbx_id)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(cleanExt, cleanUser, encryptSecret(cleanPass), cleanName, cleanEmail, targetPbxId);
  clearIgnoredExtension(cleanExt);

  let assignedLicense = null;
  if (issueLicense === true || issueLicense === 1 || String(issueLicense) === 'true') {
    const adminUser = (req as AdminRequest).adminUser;
    assignedLicense = assignUserLicense({
      extension: cleanExt,
      plan: licensePlan ? String(licensePlan) : 'standard',
      maxDevices: licenseMaxDevices ? Number(licenseMaxDevices) : 3,
      expiresAt: licenseExpiresAt ? String(licenseExpiresAt) : null,
      assignedBy: adminUser?.username || 'admin'
    });
  }

  broadcastDeviceLog('SOFTPHONE', 'INFO', `[Extension Managed] Extension ${cleanExt} (${cleanName}) configured`, {
    deviceIdentifier: `Ext ${cleanExt}`,
    ipAddress: req.ip
  });

  return res.json({ ok: true, license: assignedLicense, message: `Extension ${cleanExt} saved successfully.` });
});

router.put('/api/admin/extensions/:ext/email', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const ext = String(req.params.ext || '').trim();
  const email = String(req.body.email || '').trim();
  if (!EXTENSION_RE.test(ext)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  if (!validEmail(email)) {
    return res.status(400).json({ ok: false, error: 'Enter a valid email address, or leave it blank.' });
  }
  const updated = systemDb.prepare('UPDATE extensions SET email = ? WHERE extension = ?').run(email, ext);
  if (updated.changes === 0) {
    return res.status(404).json({ ok: false, error: `Extension ${ext} was not found.` });
  }
  try {
    vaultDb.prepare('UPDATE contacts SET email = ? WHERE extension = ?').run(email, ext);
  } catch {}
  broadcastDeviceLog('SOFTPHONE', 'INFO', `[Extension Email Updated] Extension ${ext} email set to "${email}"`, {
    deviceIdentifier: `Ext ${ext}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: `Email for Extension ${ext} updated.` });
});

router.put('/api/admin/extensions/:ext/password', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const ext = String(req.params.ext || '').trim();
  const password = String(req.body.password || '');
  if (!EXTENSION_RE.test(ext)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  if (!password.trim()) {
    return res.status(400).json({ ok: false, error: 'Password cannot be empty.' });
  }
  if (!isUsableSipSecretForExtension(password, String(ext))) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'SIP password must be the real plaintext PBX secret (not a 64-character web hash, extension-number placeholder, or placeholder).' });
  }
  const updated = systemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?').run(encryptSecret(password), ext);
  if (updated.changes === 0) {
    return res.status(404).json({ ok: false, error: `Extension ${ext} was not found.` });
  }
  broadcastDeviceLog('SOFTPHONE', 'INFO', `[Extension Password Updated] Extension ${ext} SIP password/secret updated by administrator`, {
    deviceIdentifier: `Ext ${ext}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: `SIP Password for Extension ${ext} updated successfully.` });
});

router.put('/api/admin/extensions/:ext', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const ext = req.params.ext;
  const { displayName, username, password, email, pbx_id } = req.body;
  const current = systemDb.prepare('SELECT * FROM extensions WHERE extension = ?').get(ext) as ExtensionRow | undefined;
  if (!current) {
    return res.status(404).json({ ok: false, error: 'Extension not found.' });
  }
  const cleanName = displayName !== undefined ? String(displayName).trim() : current.display_name;
  const cleanUser = username !== undefined ? String(username).trim() : current.sip_username;
  if (password !== undefined && String(password).trim().length > 0 && !isUsableSipSecretForExtension(String(password), String(ext))) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'SIP password must be the real plaintext PBX secret (not a 64-character web hash, extension-number placeholder, or placeholder).' });
  }
  const cleanPass = password !== undefined && String(password).trim().length > 0 ? encryptSecret(String(password).trim()) : current.sip_password;
  const cleanEmail = email !== undefined ? String(email).trim() : (current.email || '');
  if (!validEmail(cleanEmail)) {
    return res.status(400).json({ ok: false, error: 'Enter a valid email address, or leave it blank.' });
  }
  const cleanPbx = pbx_id !== undefined ? String(pbx_id).trim() : (current.pbx_id || 'default');

  systemDb.prepare(`
    UPDATE extensions
    SET display_name = ?, sip_username = ?, sip_password = ?, email = ?, pbx_id = ?
    WHERE extension = ?
  `).run(cleanName, cleanUser, cleanPass, cleanEmail, cleanPbx, ext);

  broadcastDeviceLog('SOFTPHONE', 'INFO', `[Extension Updated] Extension ${ext} details updated`, {
    deviceIdentifier: `Ext ${ext}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: `Extension ${ext} updated successfully.` });
});

router.delete('/api/admin/extensions/:ext', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const ext = String(req.params.ext || '').trim();
  const removed = systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  if (removed.changes === 0) {
    return res.status(404).json({ ok: false, error: `Extension ${ext} was not found.` });
  }
  // Remember the deletion so the next PBX sync does not recreate it.
  ignoreExtension(ext, 'Deleted by administrator');
  try { systemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(ext); } catch {}
  try { systemDb.prepare('DELETE FROM address_book_extensions WHERE extension = ?').run(ext); } catch {}
  try { vaultDb.prepare('DELETE FROM contacts WHERE extension = ?').run(ext); } catch {}
  broadcastDeviceLog('SOFTPHONE', 'WARN', `[Extension Removed] Extension ${ext} deleted from directory (ignored by future PBX syncs)`, {
    deviceIdentifier: `Ext ${ext}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: `Extension ${ext} removed. It will be ignored by PBX syncs until you add it again.` });
});

// 3. Generate 8-Digit Softphone PIN (requires active per-user license)
router.post('/api/admin/pins', adminAuth, requirePermission('manage_extensions'), async (req: Request, res: Response) => {
  const { extension, expiryHours, issueLicense } = req.body;
  const cleanExt = String(extension || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  const owned = systemDb.prepare('SELECT extension, sip_password, display_name, pbx_id FROM extensions WHERE extension = ?').get(cleanExt) as (ExtensionRow & { pbx_id?: string }) | undefined;
  if (!owned) {
    return res.status(404).json({ ok: false, error: `Extension ${cleanExt} was not found.` });
  }

  let licenseAuth = authorizeExtensionLicense(cleanExt);
  if (!licenseAuth.authorized && (issueLicense === true || issueLicense === 1 || String(issueLicense) === 'true')) {
    const adminUser = (req as AdminRequest).adminUser;
    assignUserLicense({
      extension: cleanExt,
      assignedBy: adminUser?.username || 'admin'
    });
    licenseAuth = authorizeExtensionLicense(cleanExt);
  }
  if (!licenseAuth.authorized) {
    return res.status(403).json({
      ok: false,
      code: licenseAuth.code,
      error: licenseAuth.message
    });
  }

  const storedPass = decryptSecret(owned.sip_password || '').trim();
  const storedWebHash = isWebSha256Hash(storedPass);
  if (!isUsableSipSecretForExtension(storedPass, cleanExt)) {
    return res.status(400).json({
      ok: false,
      code: 'SIP_SECRET_INVALID',
      has_web_hash: storedWebHash,
      error: `Extension ${cleanExt} ${storedWebHash ? 'stores a 64-character web hash instead of a real SIP secret' : 'has no valid plaintext SIP secret stored'}. CKM Handler is read-only against the PBX and does not generate or overwrite PBX secrets; sync the real extension data from the PBX API or record the existing PBX SIP password.`
    });
  }

  const hours = parseExpiryHours(expiryHours);
  if (hours === null) {
    return res.status(400).json({ ok: false, error: 'PIN expiry must be between 1 and 8760 hours.' });
  }

  // Generate a random 8-digit PIN
  const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const pin = replacePinForExtension(cleanExt, expiresAt);
  const pinRef = pinLogReference(pin);

  broadcastDeviceLog('SOFTPHONE', 'SUCCESS', `[PIN Generated] 8-digit setup PIN ref ${pinRef} issued for Ext ${cleanExt}`, {
    deviceIdentifier: `Ext ${cleanExt}`,
    ipAddress: req.ip,
    metadata: { pinRef, expiresAt }
  });

  return res.json({
    ok: true,
    code: pin,
    extension: cleanExt,
    expiresAt,
    message: `8-digit PIN ${pin} generated for extension ${cleanExt}.`
  });
});

// 3b. Quick Pull & Provision Extension
router.post('/api/admin/extensions/quick-provision', adminAuth, requirePermission('manage_extensions'), async (req: Request, res: Response) => {
  const { extension, displayName, sipPassword, expiryHours, queryPbx, amiConfig } = req.body;
  const cleanExt = String(extension || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  const hours = parseExpiryHours(expiryHours);
  if (hours === null) {
    return res.status(400).json({ ok: false, error: 'PIN expiry must be between 1 and 8760 hours.' });
  }
  if (sipPassword && !String(sipPassword).trim()) {
    return res.status(400).json({ ok: false, error: 'SIP password cannot be blank. Leave it empty to use the synced PBX secret.' });
  }
  if (sipPassword && !isUsableSipSecretForExtension(String(sipPassword), cleanExt)) {
    return res.status(400).json({ ok: false, code: 'SIP_SECRET_INVALID', error: 'A 64-character hex value, extension-number placeholder, or placeholder cannot be used as a SIP password because MSuite SIP rejects it. Record the real existing PBX SIP secret or fix the PBX sync.' });
  }

  const serverCfg = (systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined) || defaultServerConfig;

  // 1. Check if extension exists, or query the configured PBX if requested
  let extRecord = systemDb.prepare('SELECT * FROM extensions WHERE extension = ?').get(cleanExt) as ExtensionRow | undefined;
  let pbxWarning = '';

  if (!extRecord && queryPbx) {
    const inst = systemDb.prepare(`
      SELECT * FROM pbx_instances
      WHERE is_active = 1
      ORDER BY CASE WHEN is_default = 1 THEN 0 ELSE 1 END, id ASC
      LIMIT 1
    `).get() as PbxInstanceRow | undefined;
    const effectiveType = (amiConfig?.type || inst?.pbx_type || serverCfg.pbx_type || 'yeastar_api') as PbxSyncConfig['type'];
    const syncConfig: PbxSyncConfig = {
      type: effectiveType,
      host: amiConfig?.host || inst?.api_host || inst?.host || serverCfg.api_host || serverCfg.pbx_server,
      port: resolvePbxSyncPort(
        effectiveType,
        amiConfig?.port ?? inst?.api_port ?? serverCfg.api_port,
        { type: inst?.pbx_type ?? serverCfg.pbx_type, port: inst?.api_port ?? serverCfg.api_port }
      ),
      username: amiConfig?.username || inst?.api_user || serverCfg.api_user || '',
      secret: amiConfig?.secret || decryptSecret(inst?.api_secret || serverCfg.api_secret || ''),
      protocol: (amiConfig?.protocol || inst?.api_protocol || serverCfg.api_protocol) === 'http' ? 'http' : 'https',
      apiPath: amiConfig?.apiPath || inst?.api_path || serverCfg.api_path || 'api/v2.0.0',
      verifySsl: amiConfig?.verifySsl !== undefined ? Boolean(amiConfig.verifySsl) : Boolean(inst?.verify_ssl ?? serverCfg.verify_ssl)
    };
    const pulled = await syncExtensionsFromPbx(syncConfig);
    extRecord = systemDb.prepare('SELECT * FROM extensions WHERE extension = ?').get(cleanExt) as ExtensionRow | undefined;
    if (!extRecord && !pulled.success) {
      return res.status(502).json({
        ok: false,
        error: pulled.message || 'PBX query failed. Confirm the PBX core credentials and sync again.'
      });
    }
    if (!extRecord) {
      pbxWarning = pulled.message || 'The PBX did not return this extension.';
    }
  }

  // 2. Never invent local extensions or SIP secrets: the PBX is the source of truth.
  if (!extRecord) {
    return res.status(404).json({
      ok: false,
      code: 'PBX_EXTENSION_NOT_FOUND',
      error: `Extension ${cleanExt} was not found in CKM Handler or on the PBX. CKM Handler does not create extension records or SIP secrets; confirm the extension exists on the PBX and sync it from the PBX API.`
    });
  }
  if (displayName || sipPassword) {
    if (displayName) extRecord.display_name = displayName;
    if (sipPassword) extRecord.sip_password = encryptSecret(sipPassword);

    systemDb.prepare(`
      UPDATE extensions 
      SET display_name = ?, sip_password = ?
      WHERE extension = ?
    `).run(extRecord.display_name, extRecord.sip_password, cleanExt);
  }

  const quickSecret = decryptSecret(extRecord.sip_password || '').trim();
  if (!isUsableSipSecretForExtension(quickSecret, cleanExt)) {
    return res.status(400).json({
      ok: false,
      code: 'SIP_SECRET_INVALID',
      has_web_hash: isWebSha256Hash(quickSecret),
      error: `Extension ${cleanExt} has no usable SIP secret stored (missing, web hash, or extension-number placeholder). CKM Handler is read-only against the PBX; sync the real extension data from the PBX API or record the existing PBX SIP password.`
    });
  }

  // 3. Ensure extension has an active per-user license (auto-issue if missing during quick-provision unless explicitly disabled)
  let userLicense = getLicenseForExtension(cleanExt);
  if (!userLicense && req.body?.issueLicense !== false) {
    const adminUser = (req as AdminRequest).adminUser;
    userLicense = assignUserLicense({
      extension: cleanExt,
      plan: req.body?.licensePlan ? String(req.body.licensePlan) : 'standard',
      maxDevices: req.body?.licenseMaxDevices !== undefined ? Number(req.body.licenseMaxDevices) : 0,
      expiresAt: req.body?.licenseExpiresAt ? String(req.body.licenseExpiresAt) : null,
      assignedBy: adminUser?.username || 'admin'
    });
  }
  const licenseCheck = authorizeExtensionLicense(cleanExt);
  if (!licenseCheck.authorized) {
    return res.status(403).json({
      ok: false,
      code: licenseCheck.code,
      error: licenseCheck.message
    });
  }

  // 4. Issue fresh 8-digit PIN
  const expiresAt = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const pin = replacePinForExtension(cleanExt, expiresAt);

  const deepLink = `merlinsip://provision?code=${pin}&handler=${encodeURIComponent(serverCfg.data_handler_url)}`;
  const welcomeCard = `========================================\nMerlinSIP Softphone Configuration Card\n========================================\nUser / Display Name: ${extRecord.display_name}\nExtension Number:    ${cleanExt}\n8-Digit Setup PIN:   ${pin}\nAuto-Setup Link:     ${deepLink}\nHandler Gateway:     ${serverCfg.data_handler_url}\nCode Expiration:     ${expiresAt}\n\nInstructions:\n1. Download or open MerlinSIP Softphone.\n2. In the setup prompt, enter the 8-Digit PIN [${pin}] or click the Auto-Setup link above.\n3. Your softphone will configure its SIP credentials and connect to the secure chat network automatically!`;

  return res.json({
    ok: true,
    extension: cleanExt,
    displayName: extRecord.display_name,
    code: pin,
    expiresAt,
    license: licenseCheck.license || userLicense || null,
    warning: pbxWarning || undefined,
    handlerUrl: serverCfg.data_handler_url,
    pbxServer: serverCfg.pbx_server,
    deepLink,
    userWelcomeCard: welcomeCard
  });
});

function catalogFirmwareNotes(model: { directDownloadUrl?: string; firmwareNotes?: string }): string {
  if (model.directDownloadUrl) {
    return model.firmwareNotes || 'Standard tested vendor release';
  }
  return `${model.firmwareNotes ? `${model.firmwareNotes}. ` : ''}Upload only. This catalog has no direct firmware file.`;
}

// Device Catalogs Metadata Endpoint (Full Makes & Models for Handsets & Routers)
router.get('/api/admin/catalogs', adminAuth, (req: Request, res: Response) => {
  return res.json({
    ok: true,
    handsets: HANDSET_CATALOG,
    routers: ROUTER_CATALOG
  });
});

// Dynamic Profile & Firmware Preview Endpoint
router.post('/api/admin/catalogs/preview', adminAuth, (req: Request, res: Response) => {
  const { type, brand, model, extension, displayName, vlan, subnet, alg, qos } = req.body || {};
  const serverCfg = (getServerConfigStmt.get() as ServerConfigRow | undefined) || defaultServerConfig;

  if (type === 'router') {
    const brandMeta = ROUTER_CATALOG.find(r => r.id === (brand || '').toLowerCase());
    const modelMeta = brandMeta?.models.find(m => m.id === model) || brandMeta?.models[0];
    const gen = generateRouterConfig(brand || 'mikrotik', {
      siteName: 'Standard Branch Deployment',
      brand: brand || 'mikrotik',
      model: model || 'hex',
      voiceVlanId: parseInt(vlan || '20', 10),
      voiceSubnet: subnet || '10.20.0.1/24',
      disableSipAlg: alg !== false,
      enableQos: qos !== false,
      pbxServer: serverCfg.pbx_server,
      dataHandlerUrl: serverCfg.data_handler_url
    });
    const localFwPath = (brandMeta && modelMeta) ? findFirmwareFile(brandMeta.id, modelMeta.firmwareFilename, modelMeta.id) : null;
    return res.json({
      ok: true,
      type: 'router',
      brand: brandMeta?.name || brand,
      model: modelMeta?.name || model,
      extension: brandMeta?.configExt || '.rsc',
      firmware: modelMeta ? {
        version: modelMeta.firmwareVersion,
        url: modelMeta.firmwareUrl,
        directDownloadUrl: modelMeta.directDownloadUrl || null,
        filename: modelMeta.firmwareFilename,
        notes: catalogFirmwareNotes(modelMeta),
        isCached: !!localFwPath,
        localServingUrl: `${serverCfg.data_handler_url || ''}/firmware/${brandMeta?.id}/${modelMeta.id}/${modelMeta.firmwareFilename}`
      } : null,
      content: gen.content
    });
  } else {
    // Handset
    const brandMeta = HANDSET_CATALOG.find(h => h.id === (brand || 'yealink').toLowerCase());
    const modelMeta = brandMeta?.models.find(m => m.id === model) || brandMeta?.models[0];
    const requestedLines = req.body?.lineCount;
    const previewSite = siteDefaultsForPbx(null);
    const previewCfg: HandsetAccountConfig = {
      extension: extension || '101',
      username: extension || '101',
      password: '{{SIP_PASSWORD}}',
      displayName: displayName || 'Standard Deskphone',
      sipServer: serverCfg.pbx_server,
      sipPort: serverCfg.pbx_port,
      sipTransport: serverCfg.pbx_transport || 'UDP',
      dataHandlerUrl: serverCfg.data_handler_url || '',
      timezone: previewSite.timezone,
      dialPlan: previewSite.dialPlan
    };
    if (requestedLines !== undefined && requestedLines !== null && requestedLines !== '') {
      const n = Number(requestedLines);
      if (!Number.isInteger(n) || n < 1 || n > 16) {
        return res.status(400).json({ ok: false, error: 'lineCount must be an integer from 1 to 16.' });
      }
      previewCfg.lineCount = n;
    }
    const conf = generateDefaultHandsetConfig(brand || 'yealink', previewCfg, model);

    const localFwPath = (brandMeta && modelMeta) ? findFirmwareFile(brandMeta.id, modelMeta.firmwareFilename, modelMeta.id) : null;
    return res.json({
      ok: true,
      type: 'handset',
      brand: brandMeta?.name || brand,
      model: modelMeta?.name || model,
      extension: brandMeta?.configExt || '.cfg',
      firmware: modelMeta ? {
        version: modelMeta.firmwareVersion,
        url: modelMeta.firmwareUrl,
        directDownloadUrl: modelMeta.directDownloadUrl || null,
        filename: modelMeta.firmwareFilename,
        notes: catalogFirmwareNotes(modelMeta),
        isCached: !!localFwPath,
        localServingUrl: `${serverCfg.data_handler_url || ''}/firmware/${brandMeta?.id}/${modelMeta.id}/${modelMeta.firmwareFilename}`
      } : null,
      content: conf
    });
  }
});

// ==============================================================================
// 3.1 Firmware Repository & Automated Downloader Endpoints
// ==============================================================================
// GET /api/admin/firmware/status — Returns catalog & internal disk cache status
router.get('/api/admin/firmware/status', adminAuth, (req: Request, res: Response) => {
  try {
    const catalog = getFirmwareCatalogStatus();
    return res.json({ ok: true, catalog });
  } catch (err: unknown) {
    return res.status(500).json({ ok: false, error: err instanceof Error ? err.message : String(err) || 'Failed to retrieve firmware status' });
  }
});

// POST /api/admin/firmware/download — Trigger auto-download to internal directory for a model
router.post('/api/admin/firmware/download', adminAuth, requirePermission('manage_pbx'), async (req: Request, res: Response) => {
  const { brand, model, customUrl } = req.body;
  if (!brand || !model) {
    return res.status(400).json({ ok: false, error: 'Missing required parameters: brand and model' });
  }

  try {
    const result = await downloadFirmwareForModel(brand, model, customUrl);
    broadcastDeviceLog('FIRMWARE', 'INFO', `[Firmware Cached] Download completed for ${brand.toUpperCase()} ${model} (${result?.filename || 'binary'})`, {
      ipAddress: req.ip,
      metadata: { brand, model, filename: result?.filename }
    });
    return res.json({ ok: true, result });
  } catch (err: unknown) {
    broadcastDeviceLog('FIRMWARE', 'ERROR', `[Firmware Download Failed] ${brand.toUpperCase()} ${model}: ${err instanceof Error ? err.message : String(err) || 'Error'}`, { ipAddress: req.ip });
    return res.status(500).json({ ok: false, error: err instanceof Error ? err.message : String(err) || 'Download failed' });
  }
});

// POST /api/admin/firmware/sync-all — Trigger batch auto-download of all stable firmwares
router.post('/api/admin/firmware/sync-all', adminAuth, requirePermission('manage_pbx'), async (req: Request, res: Response) => {
  try {
    const result = await syncAllStableFirmwares();
    broadcastDeviceLog('FIRMWARE', 'SUCCESS', `[Firmware Batch Sync] Completed across catalog (${result.queued} models queued)`, {
      ipAddress: req.ip
    });
    return res.json({ ok: true, ...result });
  } catch (err: unknown) {
    broadcastDeviceLog('FIRMWARE', 'ERROR', `[Firmware Batch Sync Failed] ${err instanceof Error ? err.message : String(err) || 'Error'}`, { ipAddress: req.ip });
    return res.status(500).json({ ok: false, error: err instanceof Error ? err.message : String(err) || 'Batch sync failed' });
  }
});

// POST /api/admin/firmware/upload — Upload binary directly to model directory
router.post('/api/admin/firmware/upload', adminAuth, requirePermission('manage_pbx'), firmwareUpload.single('firmwareFile'), (req: Request, res: Response) => {
  const { brand, model } = req.body;
  if (!brand || !model || !req.file) {
    return res.status(400).json({ ok: false, error: 'Missing required fields: brand, model, and firmwareFile' });
  }

  try {
    const result = saveUploadedFirmware(brand, model, req.file.originalname, req.file.buffer);
    broadcastDeviceLog('FIRMWARE', 'SUCCESS', `[Firmware Uploaded] Binary [${req.file.originalname}] saved for ${brand.toUpperCase()} ${model}`, {
      ipAddress: req.ip,
      metadata: { brand, model, filename: req.file.originalname, size: req.file.size }
    });
    return res.json({ ok: true, result });
  } catch (err: unknown) {
    return res.status(500).json({ ok: false, error: err instanceof Error ? err.message : String(err) || 'Upload failed' });
  }
});

// DELETE /api/admin/firmware/:brand/:model — Purge local firmware file
router.delete('/api/admin/firmware/:brand/:model', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const brand = String(req.params.brand || '');
  const model = String(req.params.model || '');
  try {
    deleteFirmwareFile(brand, model);
    broadcastDeviceLog('FIRMWARE', 'WARN', `[Firmware Purged] Local firmware file for ${brand.toUpperCase()} ${model} deleted by admin`, {
      ipAddress: req.ip
    });
    return res.json({ ok: true, message: `Local firmware for ${brand} ${model} removed.` });
  } catch (err: unknown) {
    return res.status(500).json({ ok: false, error: err instanceof Error ? err.message : String(err) || 'Delete failed' });
  }
});

// 4. Physical Handsets Management
router.get('/api/admin/handsets', adminAuth, (req: Request, res: Response) => {
  const rows = systemDb.prepare(`
    SELECT h.mac_address, h.brand, h.model, h.line_label, h.blf_keys_json, h.custom_config, h.last_provisioned_at,
           h.ip_address, h.user_agent, h.firmware_version,
           e.extension, e.display_name
    FROM physical_handsets h
    JOIN extensions e ON h.extension = e.extension
    ORDER BY h.created_at DESC
  `).all();
  return res.json({ ok: true, handsets: rows });
});

router.get('/api/admin/handsets/:mac/preview', adminAuth, (req: Request, res: Response) => {
  const cleanMac = String(req.params.mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const handset = systemDb.prepare(`
    SELECT h.mac_address, h.brand, h.model, h.line_label, h.line_count, h.blf_keys_json, h.custom_config,
           e.extension, e.sip_username, e.sip_password, e.display_name, e.is_active, e.pbx_id
    FROM physical_handsets h
    JOIN extensions e ON h.extension = e.extension
    WHERE LOWER(REPLACE(h.mac_address, ':', '')) = ?
  `).get(cleanMac) as HandsetWithExtensionRow | undefined;

  if (!handset) {
    return res.status(404).json({ ok: false, error: 'Handset not found.' });
  }

  const config = (systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined) || defaultServerConfig;
  let blfKeys = [];
  try { if (handset.blf_keys_json) blfKeys = JSON.parse(handset.blf_keys_json); } catch {}
  const previewHandsetSite = siteDefaultsForPbx((handset as { pbx_id?: string }).pbx_id);

  const accountCfg: HandsetAccountConfig = {
    extension: handset.extension,
    username: handset.sip_username,
    password: decryptSecret(handset.sip_password || ''),
    displayName: handset.line_label || handset.display_name,
    sipServer: config.pbx_server,
    sipPort: config.pbx_port,
    sipTransport: config.pbx_transport,
    dataHandlerUrl: config.data_handler_url,
    blfKeys,
    timezone: previewHandsetSite.timezone,
    dialPlan: previewHandsetSite.dialPlan
  };
  if (handset.line_count != null && Number.isInteger(Number(handset.line_count))) {
    accountCfg.lineCount = Number(handset.line_count);
  }

  const defaultContent = generateDefaultHandsetConfig(handset.brand, accountCfg, handset.model);
  const isCustomized = !!(handset.custom_config && handset.custom_config.trim().length > 0);
  const rawContent = (isCustomized ? handset.custom_config : defaultContent) || defaultContent;
  const resolvedContent = substituteTemplateVariables(rawContent, config, accountCfg);

  return res.json({
    ok: true,
    macAddress: cleanMac,
    brand: handset.brand,
    model: handset.model,
    extension: handset.extension,
    displayName: handset.display_name,
    isCustomized,
    content: rawContent,
    resolvedContent,
    defaultContent
  });
});

router.get('/api/admin/handsets/:mac/log', adminAuth, (req: Request, res: Response) => {
  const limit = parseInt(String(req.query.limit || '40'), 10);
  const found = readDeviceProvisionLog(String(req.params.mac || ''), Number.isFinite(limit) ? limit : 40);
  if (!found) {
    return res.status(404).json({ ok: false, error: 'No device record for that MAC.' });
  }
  const mac = String(req.params.mac || '').toUpperCase().replace(/[^0-9A-F]/g, '');
  const logs = found.logs.map(event => ({
    id: event.id,
    timestamp: event.at,
    category: 'DESKPHONE',
    level: event.level,
    kind: event.kind,
    message: event.message,
    deviceIdentifier: mac,
    ipAddress: ''
  }));
  return res.json({ ok: true, mac, store: found.store, count: logs.length, logs });
});

router.put('/api/admin/handsets/:mac/config', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const cleanMac = String(req.params.mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const { customConfig } = req.body;

  systemDb.prepare(`
    UPDATE physical_handsets
    SET custom_config = ?
    WHERE LOWER(REPLACE(mac_address, ':', '')) = ?
  `).run(customConfig || '', cleanMac);

  recordDeviceProvisionEvent(cleanMac, {
    level: 'INFO',
    kind: 'profile',
    message: customConfig && String(customConfig).trim()
      ? 'Administrator saved a custom provisioning profile for this handset.'
      : 'Administrator cleared the custom profile. The next fetch uses the generated template.'
  });
  logActivity('HANDSET_CONFIG_UPDATED', `Custom provisioning profile updated for Handset [${cleanMac.toUpperCase()}]`, req.ip);
  broadcastDeviceLog('DESKPHONE', 'INFO', `[Profile Updated] Custom provisioning template saved for Handset [${cleanMac.toUpperCase()}]`, {
    deviceIdentifier: cleanMac.toUpperCase(),
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: 'Handset provisioning configuration saved.' });
});

router.post('/api/admin/handsets', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const { macAddress, brand, model, extension, lineLabel, blfKeys, customConfig } = req.body;
  const cleanExt = String(extension || '').trim();
  const cleanMac = normalizeMac(macAddress);
  if (!cleanMac) {
    return res.status(400).json({ ok: false, error: 'MAC address must be 12 hex digits (e.g. 001565A1B2C3).' });
  }
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  const cleanBrand = String(brand || '').trim().toLowerCase();
  const cleanModel = String(model || '').trim();
  if (!cleanBrand || !cleanModel) {
    return res.status(400).json({ ok: false, error: 'Phone brand and model are required.' });
  }
  const ownedExt = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?').get(cleanExt);
  if (!ownedExt) {
    return res.status(400).json({ ok: false, error: `Extension ${cleanExt} does not exist. Create it before binding a handset.` });
  }
  const existingMac = systemDb.prepare('SELECT mac_address FROM physical_handsets WHERE mac_address = ?').get(cleanMac);
  if (existingMac) {
    return res.status(409).json({ ok: false, error: `MAC ${cleanMac.toUpperCase()} is already registered. Remove it before registering it again.` });
  }

  const parsedBlf = sanitizeBlfKeys(blfKeys);
  if (!parsedBlf.ok) {
    return res.status(400).json({ ok: false, error: parsedBlf.error });
  }
  const blfJson = parsedBlf.keys.length ? JSON.stringify(parsedBlf.keys) : null;
  let storedLineCount: number | null = null;
  if (req.body.lineCount !== undefined && req.body.lineCount !== null && req.body.lineCount !== '') {
    const n = Number(req.body.lineCount);
    if (!Number.isInteger(n) || n < 1 || n > 16) {
      return res.status(400).json({ ok: false, error: 'lineCount must be an integer from 1 to 16. Omit it to use two lines.' });
    }
    storedLineCount = n;
  }

  systemDb.prepare(`
    INSERT INTO physical_handsets (mac_address, brand, model, extension, line_label, line_count, blf_keys_json, custom_config, provision_log)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(cleanMac, cleanBrand, cleanModel, cleanExt, lineLabel || '', storedLineCount, blfJson, customConfig || '', takeDiscoveredProvisionLog(cleanMac));

  broadcastDeviceLog('DESKPHONE', 'INFO', `[Fleet Registration] Handset MAC [${cleanMac.toUpperCase()}] registered to Ext ${cleanExt} (${cleanBrand.toUpperCase()} ${cleanModel})`, {
    deviceIdentifier: cleanMac.toUpperCase(),
    ipAddress: req.ip,
    metadata: { extension: cleanExt, brand: cleanBrand, model: cleanModel }
  });

  return res.json({ ok: true, message: `Handset MAC [${cleanMac}] bound to extension ${cleanExt}.` });
});

router.put('/api/admin/handsets/:mac/blf', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const cleanMac = String(req.params.mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const existing = systemDb.prepare("SELECT mac_address FROM physical_handsets WHERE LOWER(REPLACE(mac_address, ':', '')) = ?").get(cleanMac);
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'Handset not found.' });
  }
  const parsedBlf = sanitizeBlfKeys(req.body?.blfKeys);
  if (!parsedBlf.ok) {
    return res.status(400).json({ ok: false, error: parsedBlf.error });
  }
  systemDb.prepare(`
    UPDATE physical_handsets
    SET blf_keys_json = ?
    WHERE LOWER(REPLACE(mac_address, ':', '')) = ?
  `).run(parsedBlf.keys.length ? JSON.stringify(parsedBlf.keys) : null, cleanMac);
  recordDeviceProvisionEvent(cleanMac, {
    level: 'INFO',
    kind: 'profile',
    message: `Busy lamp keys updated (${parsedBlf.keys.length}). The next fetch writes them into the phone profile.`
  });
  return res.json({ ok: true, blfKeys: parsedBlf.keys, message: `Saved ${parsedBlf.keys.length} busy lamp key(s).` });
});

router.delete('/api/admin/handsets/:mac', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const cleanMac = String(req.params.mac || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  systemDb.prepare("DELETE FROM physical_handsets WHERE LOWER(REPLACE(mac_address, ':', '')) = ?").run(cleanMac);
  broadcastDeviceLog('DESKPHONE', 'WARN', `[Fleet Removed] Handset MAC [${cleanMac.toUpperCase()}] removed from directory`, {
    deviceIdentifier: cleanMac.toUpperCase(),
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: `Handset MAC [${cleanMac}] removed.` });
});

// 5. PBX Server & Global Config
router.get('/api/admin/config', adminAuth, (req: Request, res: Response) => {
  const raw = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const adminUser = (req as AdminRequest).adminUser;
  // Secrets and keys are only returned to administrators who can manage them.
  const canSeeKeys = Boolean(adminUser && (
    adminUser.role === 'superadmin' ||
    adminUser.permissions.includes('*') ||
    adminUser.permissions.includes('manage_settings') ||
    adminUser.permissions.includes('manage_pbx')
  ));
  const config = raw ? {
    ...raw,
    has_api_secret: Boolean(raw.api_secret && String(raw.api_secret).trim()),
    has_smtp_pass: Boolean(raw.smtp_pass && String(raw.smtp_pass).trim()),
    has_api_key: Boolean(raw.api_key),
    api_key: canSeeKeys ? raw.api_key : '',
    license_key: canSeeKeys ? raw.license_key : '',
    api_secret: '',
    smtp_pass: ''
  } : raw;
  return res.json({ ok: true, config });
});

router.post('/api/admin/config', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const parseResult = AdminConfigInputSchema.safeParse(req.body);
  if (!parseResult.success) {
    return res.status(400).json({ ok: false, error: parseResult.error.errors[0]?.message || 'Invalid configuration input' });
  }
  const {
    pbxServer, pbxPort, pbxTransport, dataHandlerUrl,
    pbxType, apiHost, apiPort, apiProtocol, apiPath, apiUser, apiSecret, verifySsl,
    smtpHost, smtpPort, smtpSecure, smtpUser, smtpPass, smtpFrom
  } = parseResult.data;

  const existing = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const effectiveSecret = (apiSecret !== undefined && apiSecret !== '') ? encryptSecret(String(apiSecret)) : (existing?.api_secret || '');
  const effectiveSmtpPass = (smtpPass !== undefined && smtpPass !== '') ? encryptSecret(String(smtpPass)) : (existing?.smtp_pass || '');

  const cleanPbxServer = String(pbxServer).trim();
  const cleanPbxPort = Number(pbxPort) || 5060;
  const cleanPbxTransport = String(pbxTransport || 'UDP').toUpperCase();
  const cleanPbxType = String(pbxType || existing?.pbx_type || 'yeastar_api');
  const cleanApiHost = String(apiHost || pbxServer).trim();
  // Never store a port that belongs to the other engine (e.g. a REST port for an AMI engine)
  const cleanApiPort = resolvePbxSyncPort(cleanPbxType, apiPort, { type: existing?.pbx_type, port: existing?.api_port });
  const cleanApiProto = String(apiProtocol || 'https').toLowerCase();
  const cleanApiPath = String(apiPath || 'api/v2.0.0').trim();
  const cleanApiUser = String(apiUser || existing?.api_user || '').trim();
  const cleanVerifySsl = verifySsl !== undefined ? verifySsl : (existing?.verify_ssl ?? 0);

  systemDb.transaction(() => {
    systemDb.prepare(`
      UPDATE server_config
      SET pbx_server = ?, pbx_port = ?, pbx_transport = ?, data_handler_url = ?,
          pbx_type = ?, api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?, api_secret = ?, verify_ssl = ?,
          smtp_host = ?, smtp_port = ?, smtp_secure = ?, smtp_user = ?, smtp_pass = ?, smtp_from = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = 1
    `).run(
      cleanPbxServer,
      cleanPbxPort,
      cleanPbxTransport,
      String(dataHandlerUrl || '').trim(),
      cleanPbxType,
      cleanApiHost,
      cleanApiPort,
      cleanApiProto,
      cleanApiPath,
      cleanApiUser,
      effectiveSecret,
      cleanVerifySsl,
      smtpHost !== undefined ? smtpHost : (existing?.smtp_host || ''),
      Number(smtpPort) || 587,
      smtpSecure !== undefined ? smtpSecure : (existing?.smtp_secure || 0),
      smtpUser !== undefined ? smtpUser : (existing?.smtp_user || ''),
      effectiveSmtpPass,
      smtpFrom !== undefined ? smtpFrom : (existing?.smtp_from || '')
    );

    // Keep default pbx_instances row 100% synchronized with server_config
    systemDb.prepare(`
      UPDATE pbx_instances
      SET host = ?, sip_port = ?, sip_transport = ?, pbx_type = ?,
          api_host = ?, api_port = ?, api_protocol = ?, api_path = ?, api_user = ?, api_secret = ?, verify_ssl = ?,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = 'default' OR is_default = 1
    `).run(
      cleanPbxServer,
      cleanPbxPort,
      cleanPbxTransport,
      cleanPbxType,
      cleanApiHost,
      cleanApiPort,
      cleanApiProto,
      cleanApiPath,
      cleanApiUser,
      effectiveSecret,
      cleanVerifySsl
    );
  })();

  broadcastDeviceLog('PBX', 'INFO', `[PBX Config Updated] Primary PBX set to ${pbxServer}:${pbxPort} (${pbxTransport}), API Integration: ${pbxType} (${apiHost}:${apiPort})`, {
    ipAddress: req.ip,
    metadata: { pbxServer, pbxPort, pbxTransport, dataHandlerUrl, pbxType, apiHost, apiPort, apiUser }
  });

  return res.json({ ok: true, message: 'Server and PBX integration configuration updated. Settings saved globally.' });
});

router.post('/api/admin/smtp/test', adminAuth, requirePermission('manage_pbx'), async (req: Request, res: Response) => {
  const { host, port, secure, user, pass, from, targetEmail } = req.body;
  const to = String(targetEmail || '').trim();
  if (!to || !to.includes('@')) {
    return res.status(400).json({ ok: false, error: 'A valid recipient email address is required to test SMTP delivery.' });
  }

  const existing = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const effectivePass = (pass !== undefined && pass !== '') ? String(pass) : decryptSecret(existing?.smtp_pass || '');

  const smtpConfig: SmtpConfig = {
    host: String(host !== undefined ? host : existing?.smtp_host || '').trim(),
    port: parseInt(String(port || existing?.smtp_port || 587), 10),
    secure: secure === 1 || secure === true || String(secure) === '1',
    user: String(user !== undefined ? user : existing?.smtp_user || '').trim(),
    pass: effectivePass,
    from: String(from !== undefined ? from : existing?.smtp_from || `MerlinSIP Telephony <no-reply@${resolveNoReplyHostname(existing?.data_handler_url)}>`).trim()
  };

  const smtpHostLabel = resolvePublicHostname(existing?.data_handler_url);

  const result = await sendEmail(smtpConfig, {
    to,
    subject: 'MerlinSIP Telephony SMTP Connectivity Test',
    text: `This is an automated test message confirming that your outbound SMTP gateway configuration is working properly on ${smtpHostLabel}.\n\nTimestamp: ${new Date().toISOString()}`,
    html: `<div style="font-family:sans-serif;padding:20px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;">
      <h2 style="color:#2563eb;margin-top:0;">MerlinSIP SMTP Test</h2>
      <p>This is a test notification confirming that the outbound SMTP mailer configuration on <strong>${escapeHtml(smtpHostLabel)}</strong> is functional.</p>
      <p style="color:#64748b;font-size:12px;">Dispatched at: ${new Date().toUTCString()}</p>
    </div>`
  });

  return res.json({
    ok: result.success,
    message: result.message
  });
});

router.post('/api/admin/config/regenerate-api-key', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const newKey = `ckm_live_${crypto.randomBytes(16).toString('hex')}`;
  systemDb.prepare('UPDATE server_config SET api_key = ? WHERE id = 1').run(newKey);
  broadcastDeviceLog('SECURITY', 'WARN', '[Security] System API key regenerated by administrator', {
    ipAddress: req.ip
  });
  return res.json({ ok: true, apiKey: newKey, message: 'New API key generated.' });
});

// Danger Zone: Complete System Purge
router.post('/api/admin/system/purge', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const { confirmation } = req.body;
  if (confirmation !== 'PURGE') {
    return res.status(400).json({ ok: false, error: 'Confirmation string "PURGE" is required to purge system configurations.' });
  }

  try {
    systemDb.transaction(() => {
      systemDb.prepare('DELETE FROM softphone_pins').run();
      systemDb.prepare('DELETE FROM physical_handsets').run();
      systemDb.prepare('DELETE FROM discovered_devices').run();
      systemDb.prepare('DELETE FROM routers').run();
      systemDb.prepare('DELETE FROM address_book_contacts').run();
      systemDb.prepare('DELETE FROM address_book_extensions').run();
      systemDb.prepare('DELETE FROM shared_address_books').run();
      systemDb.prepare('DELETE FROM extensions').run();
      systemDb.prepare("DELETE FROM pbx_instances WHERE id != 'default'").run();
      systemDb.prepare(`
        UPDATE server_config
        SET pbx_server = ?, pbx_port = 5060, pbx_transport = ?,
            pbx_type = 'yeastar_api', api_host = '', api_port = 8260, api_user = '', api_secret = '',
            auto_adopt_enabled = 0, auto_sync_enabled = 1, auto_sync_interval_mins = 5
        WHERE id = 1
      `).run(DEFAULT_PBX_SERVER, DEFAULT_PBX_TRANSPORT);
      systemDb.prepare(`
        UPDATE pbx_instances
        SET host = ?, sip_port = 5060, sip_transport = ?, pbx_type = 'yeastar_api',
            api_host = '', api_port = 8260, api_user = '', api_secret = '',
            last_sync_status = 'IDLE', last_ping_status = 'UNKNOWN', is_active = 1
        WHERE id = 'default'
      `).run(DEFAULT_PBX_SERVER, DEFAULT_PBX_TRANSPORT);
    })();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error('[Admin] System purge failed:', msg);
    return res.status(500).json({ ok: false, error: `System purge failed: ${msg}` });
  }

  broadcastDeviceLog('SYSTEM', 'WARN', `[Maintenance] System configurations purged by admin ${((req as AdminRequest).adminUser?.username || 'admin')}`);
  return res.json({ ok: true, message: 'All system configurations, extensions, and trunks purged successfully.' });
});

// 6. Router & Voice Gateway Provisioning Management
router.get('/api/admin/routers', adminAuth, (req: Request, res: Response) => {
  const rows = systemDb.prepare('SELECT * FROM routers ORDER BY created_at DESC').all();
  return res.json({ ok: true, routers: rows });
});

router.get('/api/admin/routers/:id/preview', adminAuth, (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const routerRec = systemDb.prepare('SELECT * FROM routers WHERE id = ?').get(id) as any;
  if (!routerRec) {
    return res.status(404).json({ ok: false, error: 'Router profile not found.' });
  }

  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as any;
  const params: RouterConfigParams = {
    siteName: routerRec.site_name,
    brand: routerRec.brand,
    model: routerRec.model,
    macAddress: routerRec.mac_address,
    lanSubnet: routerRec.lan_subnet,
    voiceVlanId: routerRec.voice_vlan_id,
    voiceSubnet: routerRec.voice_subnet,
    pbxServer: config.pbx_server,
    dataHandlerUrl: config.data_handler_url,
    disableSipAlg: routerRec.disable_sip_alg === 1,
    enableQos: routerRec.enable_qos === 1
  };

  const generated = generateRouterConfig(params);
  const defaultContent = generated.content;
  const isCustomized = !!(routerRec.custom_script && routerRec.custom_script.trim().length > 0);
  const content = isCustomized ? routerRec.custom_script : defaultContent;

  return res.json({
    ok: true,
    id: routerRec.id,
    siteName: routerRec.site_name,
    brand: routerRec.brand,
    model: routerRec.model,
    filename: generated.filename,
    isCustomized,
    content,
    defaultContent
  });
});

router.put('/api/admin/routers/:id/script', adminAuth, requirePermission('manage_routers'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const { customScript } = req.body;

  systemDb.prepare(`
    UPDATE routers
    SET custom_script = ?
    WHERE id = ?
  `).run(customScript || '', id);

  logActivity('ROUTER_SCRIPT_UPDATED', `Custom deployment script updated for Router profile #${id}`, req.ip);
  broadcastDeviceLog('ROUTER', 'INFO', `[Script Updated] Custom bootstrap script saved for Router #${id}`, {
    deviceIdentifier: `Router #${id}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: 'Router configuration script saved.' });
});

router.post('/api/admin/routers', adminAuth, requirePermission('manage_routers'), (req: Request, res: Response) => {
  const { siteName, brand, model, macAddress, lanSubnet, voiceVlanId, voiceSubnet, disableSipAlg, enableQos, notes, customScript } = req.body;
  if (!siteName || !brand) {
    return res.status(400).json({ ok: false, error: 'Site name and router brand are required.' });
  }

  const result = systemDb.prepare(`
    INSERT INTO routers (site_name, brand, model, mac_address, lan_subnet, voice_vlan_id, voice_subnet, disable_sip_alg, enable_qos, notes, custom_script)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    String(siteName).trim(),
    String(brand).trim().toLowerCase(),
    String(model || '').trim(),
    String(macAddress || '').trim(),
    String(lanSubnet || '192.168.1.1/24').trim(),
    parseInt(voiceVlanId || '20', 10),
    String(voiceSubnet || '10.20.0.1/24').trim(),
    disableSipAlg ? 1 : 0,
    enableQos ? 1 : 0,
    String(notes || '').trim(),
    String(customScript || '').trim()
  );

  broadcastDeviceLog('ROUTER', 'INFO', `[Gateway Provisioned] Voice gateway profile created for site '${siteName}' (${brand.toUpperCase()} ${model || ''})`, {
    deviceIdentifier: siteName,
    ipAddress: req.ip,
    metadata: { siteName, brand, model, lanSubnet, voiceVlanId }
  });

  return res.json({ ok: true, id: result.lastInsertRowid, message: `Router for site '${siteName}' created successfully.` });
});

router.delete('/api/admin/routers/:id', adminAuth, requirePermission('manage_routers'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  systemDb.prepare('DELETE FROM routers WHERE id = ?').run(id);
  broadcastDeviceLog('ROUTER', 'WARN', `[Gateway Removed] Router profile #${id} deleted`, {
    deviceIdentifier: `Router #${id}`,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: 'Router profile removed.' });
});

router.get('/api/admin/routers/:id/script', adminAuth, (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id), 10);
  const routerRec = systemDb.prepare('SELECT * FROM routers WHERE id = ?').get(id) as any;
  if (!routerRec) {
    return res.status(404).json({ ok: false, error: 'Router profile not found.' });
  }

  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as any;

  const params: RouterConfigParams = {
    siteName: routerRec.site_name,
    brand: routerRec.brand,
    model: routerRec.model,
    macAddress: routerRec.mac_address,
    lanSubnet: routerRec.lan_subnet,
    voiceVlanId: routerRec.voice_vlan_id,
    voiceSubnet: routerRec.voice_subnet,
    pbxServer: config.pbx_server,
    dataHandlerUrl: config.data_handler_url,
    disableSipAlg: routerRec.disable_sip_alg === 1,
    enableQos: routerRec.enable_qos === 1
  };

  const generated = generateRouterConfig(params);

  res.setHeader('Content-Type', generated.mimeType);
  res.setHeader('Content-Disposition', `attachment; filename="${generated.filename}"`);

  // If customized, send custom script
  if (routerRec.custom_script && routerRec.custom_script.trim().length > 0) {
    return res.send(routerRec.custom_script);
  }

  return res.send(generated.content);
});

// 7. PBX Extension Auto-Sync (Yeastar API & Asterisk AMI)
router.post('/api/admin/pbx/sync', adminAuth, requirePermission('manage_pbx'), async (req: Request, res: Response) => {
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow;
  const { pbxType, amiHost, amiPort, amiUser, amiSecret, apiProtocol, apiPath, verifySsl, saveAsDefault } = req.body || {};

  const requestedType = String(pbxType || '').trim();
  const effectiveType = requestedType || config.pbx_type || (parseInt(String(amiPort ?? '5038'), 10) === 5038 ? 'asterisk_ami' : 'yeastar_api');
  const effectiveHost = String((amiHost && String(amiHost).trim()) || config.api_host || config.pbx_server || '').trim();
  // The port must match the engine: a REST port saved for an AMI engine (or the
  // reverse) is replaced by the engine default instead of being dialled.
  const effectivePort = resolvePbxSyncPort(effectiveType, amiPort, { type: config.pbx_type, port: config.api_port });
  const effectiveUser = String((amiUser && String(amiUser).trim()) || config.api_user || '').trim();
  const effectiveSecret = (amiSecret !== undefined && amiSecret !== '') ? decryptSecret(String(amiSecret)) : decryptSecret(config.api_secret || '');
  const effectiveProto = apiProtocol || config.api_protocol || 'https';
  const effectivePath = apiPath || config.api_path || 'api/v2.0.0';
  const effectiveVerifySsl = verifySsl !== undefined ? Boolean(verifySsl) : Boolean(config.verify_ssl);

  // Validate before anything is saved or dialled so a missing value reports
  // immediately instead of ending in a connection timeout.
  const missing = [
    !effectiveHost ? 'PBX host' : '',
    !effectiveUser ? 'API / AMI username' : '',
    !effectiveSecret ? 'API / AMI secret' : ''
  ].filter(Boolean);
  if (missing.length > 0) {
    return res.status(400).json({
      ok: false,
      error: `PBX ${effectiveType === 'yeastar_api' ? 'API' : 'AMI'} ${missing.join(', ')} not configured. Set ${missing.join(' and ')} in Global Settings (PBX Integration & API / AMI Credentials) and try again.`
    });
  }

  // Persist only when explicitly requested (a connection test must never overwrite working settings)
  if (saveAsDefault) {
    try {
      const encSecret = encryptSecret(effectiveSecret);
      systemDb.transaction(() => {
        systemDb.prepare(`
          UPDATE server_config
          SET pbx_type = ?, api_host = ?, api_port = ?, api_user = ?, api_secret = ?, api_protocol = ?, api_path = ?, verify_ssl = ?, updated_at = CURRENT_TIMESTAMP
          WHERE id = 1
        `).run(effectiveType, effectiveHost, effectivePort, effectiveUser, encSecret, effectiveProto, effectivePath, effectiveVerifySsl ? 1 : 0);

        systemDb.prepare(`
          UPDATE pbx_instances
          SET pbx_type = ?, api_host = ?, api_port = ?, api_user = ?, api_secret = ?, api_protocol = ?, api_path = ?, verify_ssl = ?, updated_at = CURRENT_TIMESTAMP
          WHERE id = 'default' OR is_default = 1
        `).run(effectiveType, effectiveHost, effectivePort, effectiveUser, encSecret, effectiveProto, effectivePath, effectiveVerifySsl ? 1 : 0);
      })();
    } catch {}
  }

  const syncConfig: PbxSyncConfig = {
    type: effectiveType as any,
    host: effectiveHost,
    port: effectivePort,
    username: effectiveUser,
    secret: effectiveSecret,
    protocol: effectiveProto as any,
    apiPath: effectivePath,
    verifySsl: effectiveVerifySsl
  };

  const syncResult = await syncExtensionsFromPbx(syncConfig);
  if (!syncResult.success) {
    return res.status(502).json({ ok: false, error: syncResult.message });
  }

  return res.json({ ok: true, count: syncResult.count, message: syncResult.message });
});

router.post('/api/admin/pbx/save-credentials', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const { pbxType, amiHost, amiPort, amiUser, amiSecret, apiProtocol, apiPath, verifySsl } = req.body || {};
  const config = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow;

  const effectiveType = pbxType || config.pbx_type || 'yeastar_api';
  const effectiveHost = (amiHost && String(amiHost).trim()) || config.api_host || config.pbx_server;
  const effectivePort = resolvePbxSyncPort(effectiveType, amiPort, { type: config.pbx_type, port: config.api_port });
  const effectiveUser = (amiUser && String(amiUser).trim()) || config.api_user || '';
  const effectiveSecret = (amiSecret !== undefined && amiSecret !== '') ? encryptSecret(String(amiSecret)) : (config.api_secret || '');
  const effectiveProto = apiProtocol || config.api_protocol || 'https';
  const effectivePath = apiPath || config.api_path || 'api/v2.0.0';
  const effectiveVerifySsl = verifySsl !== undefined ? (verifySsl ? 1 : 0) : (config.verify_ssl || 0);

  systemDb.transaction(() => {
    systemDb.prepare(`
      UPDATE server_config
      SET pbx_type = ?, api_host = ?, api_port = ?, api_user = ?, api_secret = ?, api_protocol = ?, api_path = ?, verify_ssl = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = 1
    `).run(effectiveType, effectiveHost, effectivePort, effectiveUser, effectiveSecret, effectiveProto, effectivePath, effectiveVerifySsl);

    systemDb.prepare(`
      UPDATE pbx_instances
      SET pbx_type = ?, api_host = ?, api_port = ?, api_user = ?, api_secret = ?, api_protocol = ?, api_path = ?, verify_ssl = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = 'default' OR is_default = 1
    `).run(effectiveType, effectiveHost, effectivePort, effectiveUser, effectiveSecret, effectiveProto, effectivePath, effectiveVerifySsl);
  })();

  broadcastDeviceLog('PBX', 'INFO', `[PBX Credentials Saved] Saved default ${effectiveType} integration for ${effectiveHost}:${effectivePort} (${effectiveUser})`, {
    ipAddress: req.ip
  });

  return res.json({ ok: true, message: 'PBX integration credentials saved successfully to global configuration.' });
});

// ==============================================================================
// Omada / GenieACS Zero-Touch Discovery & Adoption Endpoints
// ==============================================================================
router.get('/api/admin/discovered-devices', adminAuth, (req: Request, res: Response) => {
  const devices = systemDb.prepare(`
    SELECT mac_address, brand, model, ip_address, user_agent, status, first_seen_at, last_seen_at
    FROM discovered_devices
    WHERE status = 'PENDING_ADOPTION'
    ORDER BY last_seen_at DESC
  `).all();
  return res.json({ ok: true, devices });
});

router.post('/api/admin/discovered-devices/:mac/adopt', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const mac = String(req.params.mac || '').toUpperCase().replace(/[^0-9A-F]/g, '');
  const { extension, brand, model, lineLabel, blfKeys } = req.body;
  const parsedBlf = sanitizeBlfKeys(blfKeys);
  if (!parsedBlf.ok) {
    return res.status(400).json({ ok: false, error: parsedBlf.error });
  }

  if (!extension) {
    return res.status(400).json({ ok: false, error: 'Extension assignment is required for adoption.' });
  }

  // Verify extension exists
  const extRec = systemDb.prepare('SELECT extension, display_name FROM extensions WHERE extension = ?').get(extension) as Pick<ExtensionRow, 'extension' | 'display_name'> | undefined;
  if (!extRec) {
    return res.status(400).json({ ok: false, error: `Extension ${extension} does not exist.` });
  }

  // Check if MAC already adopted
  const existingHandset = systemDb.prepare("SELECT mac_address FROM physical_handsets WHERE UPPER(REPLACE(mac_address, ':', '')) = ?").get(mac);
  if (existingHandset) {
    systemDb.prepare("UPDATE discovered_devices SET status = 'ADOPTED' WHERE UPPER(REPLACE(mac_address, ':', '')) = ?").run(mac);
    return res.status(409).json({ ok: false, error: `Device ${mac} is already registered.` });
  }

  const finalBrand = (brand || 'yealink').toLowerCase();
  const finalModel = model || 'T46U';
  const label = lineLabel || extRec.display_name || `Ext ${extension}`;

  systemDb.prepare(`
    INSERT INTO physical_handsets (mac_address, brand, model, extension, line_label, blf_keys_json, provision_log, last_provisioned_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).run(mac, finalBrand, finalModel, extension, label, parsedBlf.keys.length ? JSON.stringify(parsedBlf.keys) : null, takeDiscoveredProvisionLog(mac));
  recordDeviceProvisionEvent(mac, {
    level: 'INFO',
    kind: 'profile',
    message: `Handset adopted onto Ext ${extension} (${finalBrand} ${finalModel}).`
  });

  systemDb.prepare("UPDATE discovered_devices SET status = 'ADOPTED', last_seen_at = CURRENT_TIMESTAMP WHERE UPPER(REPLACE(mac_address, ':', '')) = ?").run(mac);

  logActivity('DEVICE_ADOPTED', `Handset [${mac}] (${finalBrand.toUpperCase()} ${finalModel}) adopted by admin and bound to Ext ${extension}`, req.ip);
  broadcastDeviceLog('DESKPHONE', 'SUCCESS', `[Adopted] Device [${mac}] bound to Ext ${extension} (${label})`, {
    deviceIdentifier: mac,
    ipAddress: req.ip,
    metadata: { extension, brand: finalBrand, model: finalModel }
  });

  return res.json({ ok: true, message: `Device ${mac} successfully adopted and provisioned to Ext ${extension}.` });
});

router.delete('/api/admin/discovered-devices/:mac', adminAuth, requirePermission('manage_handsets'), (req: Request, res: Response) => {
  const mac = String(req.params.mac || '').toUpperCase().replace(/[^0-9A-F]/g, '');
  systemDb.prepare("UPDATE discovered_devices SET status = 'IGNORED' WHERE UPPER(REPLACE(mac_address, ':', '')) = ?").run(mac);
  logActivity('DEVICE_IGNORED', `Discovered device [${mac}] dismissed by admin.`, req.ip);
  broadcastDeviceLog('DESKPHONE', 'WARN', `[Device Dismissed] Discovered device [${mac}] ignored`, {
    deviceIdentifier: mac,
    ipAddress: req.ip
  });
  return res.json({ ok: true, message: 'Device dismissed from pending adoption queue.' });
});

router.post('/api/admin/auto-adopt/toggle', adminAuth, (req: Request, res: Response) => {
  const user = (req as AdminRequest).adminUser;
  if (!user) return res.status(401).json({ ok: false, error: 'Authentication required' });
  const hasPerm = user.role === 'superadmin' || 
    (user.permissions && (
      user.permissions.includes('*') || 
      user.permissions.includes('manage_settings') || 
      user.permissions.includes('manage_handsets')
    ));
  if (!hasPerm) {
    return res.status(403).json({ ok: false, error: 'Forbidden: Missing required permission.' });
  }

  const { enabled } = req.body;
  const val = enabled ? 1 : 0;
  systemDb.prepare('UPDATE server_config SET auto_adopt_enabled = ? WHERE id = 1').run(val);
  logActivity('AUTO_ADOPT_TOGGLE', `Zero-Touch Auto-Adoption changed to: ${val === 1 ? 'ENABLED' : 'DISABLED'}`, req.ip);
  return res.json({ ok: true, autoAdoptEnabled: val === 1 });
});

router.post('/api/admin/auto-sync/toggle', adminAuth, (req: Request, res: Response) => {
  const user = (req as AdminRequest).adminUser;
  if (!user) return res.status(401).json({ ok: false, error: 'Authentication required' });
  const hasPerm = user.role === 'superadmin' || 
    (user.permissions && (
      user.permissions.includes('*') || 
      user.permissions.includes('manage_settings') || 
      user.permissions.includes('manage_pbx')
    ));
  if (!hasPerm) {
    return res.status(403).json({ ok: false, error: 'Forbidden: Missing required permission.' });
  }

  const { enabled, intervalMins } = req.body;
  const val = enabled !== undefined ? (enabled ? 1 : 0) : 1;
  const interval = Math.max(1, Math.min(60, parseInt(intervalMins || '5', 10)));
  systemDb.prepare('UPDATE server_config SET auto_sync_enabled = ?, auto_sync_interval_mins = ? WHERE id = 1').run(val, interval);
  updatePbxSyncSchedule(interval, val === 1);
  logActivity('AUTO_SYNC_TOGGLE', `PBX Auto-Sync changed to: ${val === 1 ? 'ENABLED' : 'DISABLED'} (${interval}m interval)`, req.ip);
  return res.json({ ok: true, autoSyncEnabled: val === 1, intervalMins: interval });
});

// Atomic Autonomous Daemons Settings Save Endpoint
router.post('/api/admin/automation/settings', adminAuth, (req: Request, res: Response) => {
  const user = (req as AdminRequest).adminUser;
  if (!user) return res.status(401).json({ ok: false, error: 'Authentication required' });
  const hasPerm = user.role === 'superadmin' || 
    (user.permissions && (
      user.permissions.includes('*') || 
      user.permissions.includes('manage_settings') || 
      user.permissions.includes('manage_pbx') || 
      user.permissions.includes('manage_handsets')
    ));
  if (!hasPerm) {
    return res.status(403).json({ ok: false, error: 'Forbidden: Insufficient administrative privileges.' });
  }

  const { autoAdoptEnabled, autoSyncEnabled, autoSyncIntervalMins } = req.body;
  const adoptVal = autoAdoptEnabled ? 1 : 0;
  const syncVal = autoSyncEnabled !== undefined ? (autoSyncEnabled ? 1 : 0) : 1;
  const interval = Math.max(1, Math.min(60, parseInt(autoSyncIntervalMins || '5', 10)));

  systemDb.prepare(`
    UPDATE server_config 
    SET auto_adopt_enabled = ?, auto_sync_enabled = ?, auto_sync_interval_mins = ?
    WHERE id = 1
  `).run(adoptVal, syncVal, interval);

  updatePbxSyncSchedule(interval, syncVal === 1);
  logActivity('AUTOMATION_SETTINGS_UPDATED', `Autonomous daemons updated: Auto-Adopt=${adoptVal === 1 ? 'ON' : 'OFF'}, Auto-Sync=${syncVal === 1 ? 'ON' : 'OFF'} (${interval}m interval)`, req.ip);

  return res.json({
    ok: true,
    message: 'Autonomous daemon settings saved successfully.',
    autoAdoptEnabled: adoptVal === 1,
    autoSyncEnabled: syncVal === 1,
    autoSyncIntervalMins: interval
  });
});

// 8. Custom Branding & Theme Configuration
router.get('/api/admin/branding', adminAuth, (req: Request, res: Response) => {
  const config = systemDb.prepare('SELECT brand_name, primary_color, accent_color, logo_url FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  return res.json({
    ok: true,
    branding: {
      brandName: config?.brand_name || 'MerlinSIP',
      primaryColor: config?.primary_color || '#2563EB',
      accentColor: config?.accent_color || '#38BDF8',
      logoUrl: config?.logo_url || ''
    }
  });
});

router.post('/api/admin/branding', adminAuth, requirePermission('manage_branding'), (req: Request, res: Response) => {
  const { brandName, primaryColor, accentColor, logoUrl } = req.body;

  systemDb.prepare(`
    UPDATE server_config 
    SET brand_name = ?, primary_color = ?, accent_color = ?, logo_url = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = 1
  `).run(
    String(brandName || 'MerlinSIP').trim(),
    String(primaryColor || '#2563EB').trim(),
    String(accentColor || '#38BDF8').trim(),
    String(logoUrl || '').trim()
  );

  return res.json({
    ok: true,
    message: 'Branding customization updated. Connected softphones will receive these colors and logo on registration and dynamic sync.'
  });
});

router.post('/api/admin/branding/logo', adminAuth, requirePermission('manage_branding'), logoUpload.single('logo'), (req: Request, res: Response) => {
  if (!req.file) {
    return res.status(400).json({ ok: false, error: 'No logo image file was provided.' });
  }

  try {
    for (const f of fs.readdirSync(UPLOADS_DIR)) {
      if (f.startsWith('logo_') && f !== req.file.filename) {
        try { fs.unlinkSync(path.join(UPLOADS_DIR, f)); } catch {}
      }
    }
  } catch {}
  const logoUrl = `/branding/logo?v=${Date.now()}`;
  systemDb.prepare('UPDATE server_config SET logo_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1').run(logoUrl);

  return res.json({
    ok: true,
    logoUrl,
    message: 'Brand logo uploaded successfully.'
  });
});

// Public Logo Fetch Endpoint for Softphones & Deskphones
router.get('/branding/logo', (req: Request, res: Response) => {
  try {
    const files = fs.readdirSync(UPLOADS_DIR);
    const logoFiles = files.filter(f => f.startsWith('logo_')).sort().reverse();
    const logoFile = logoFiles[0];
    if (logoFile) {
      const filePath = path.join(UPLOADS_DIR, logoFile);
      const ext = path.extname(logoFile).toLowerCase();
      const mime = ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : ext === '.ico' ? 'image/x-icon' : 'image/jpeg';
      res.setHeader('Content-Type', mime);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'public, max-age=3600');
      return res.sendFile(filePath);
    }
  } catch {
    // fallback
  }

  return res.status(404).send('No custom logo uploaded yet.');
});

// ==============================================================================
// Global Shared Address Books (GDPR-Isolated Multi-Tenant Customer Directories)
// ==============================================================================
const csvUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 } // 10MB max CSV upload
});

function parseCsvRows(csvText: string): string[][] {
  const rows: string[][] = [];
  const clean = String(csvText || '').replace(/^\uFEFF/, '');
  const lines = clean.split(/\r?\n/);
  const firstNonEmpty = lines.find(l => l.trim().length > 0) || '';
  const delimiter = (firstNonEmpty.split(';').length > firstNonEmpty.split(',').length) ? ';' : ',';

  for (const rawLine of lines) {
    if (!rawLine.trim()) continue;
    const cols: string[] = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if (inQuotes) {
        if (ch === '"') {
          if (i + 1 < rawLine.length && rawLine[i + 1] === '"') {
            cur += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          cur += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === delimiter) {
          cols.push(cur.trim());
          cur = '';
        } else {
          cur += ch;
        }
      }
    }
    cols.push(cur.trim());
    if (cols.some(c => c.length > 0)) {
      rows.push(cols);
    }
  }
  return rows;
}

function escapeCsvField(val: string): string {
  const str = String(val ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

// GET /api/admin/address-books - List all shared address books with assigned extensions and contact counts
router.get('/api/admin/address-books', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const books = systemDb.prepare(`
    SELECT b.id, b.name, b.description, b.include_assigned_extensions, b.created_at, b.updated_at,
           (SELECT COUNT(*) FROM address_book_contacts c WHERE c.address_book_id = b.id) AS contact_count
    FROM shared_address_books b
    ORDER BY b.name COLLATE NOCASE ASC, b.id ASC
  `).all() as Array<{
    id: number;
    name: string;
    description: string;
    include_assigned_extensions: number;
    created_at: string;
    updated_at: string;
    contact_count: number;
  }>;

  const getBookExtsStmt = systemDb.prepare(`
    SELECT abe.extension, e.display_name
    FROM address_book_extensions abe
    LEFT JOIN extensions e ON abe.extension = e.extension
    WHERE abe.address_book_id = ?
    ORDER BY CAST(abe.extension AS INTEGER) ASC, abe.extension ASC
  `);

  const enriched = books.map(b => {
    const extRows = getBookExtsStmt.all(b.id) as Array<{ extension: string; display_name: string | null }>;
    return {
      ...b,
      extensions: extRows.map(r => r.extension),
      extension_details: extRows.map(r => ({
        extension: r.extension,
        display_name: r.display_name || `Ext ${r.extension}`
      }))
    };
  });

  return res.json({ ok: true, addressBooks: enriched });
});

// GET /api/admin/address-books/:id - Get single address book with assigned extensions and all contacts
router.get('/api/admin/address-books/:id', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const book = systemDb.prepare('SELECT * FROM shared_address_books WHERE id = ?').get(bookId) as {
    id: number;
    name: string;
    description: string;
    include_assigned_extensions: number;
    created_at: string;
    updated_at: string;
  } | undefined;

  if (!book) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  const extRows = systemDb.prepare(`
    SELECT abe.extension, e.display_name
    FROM address_book_extensions abe
    LEFT JOIN extensions e ON abe.extension = e.extension
    WHERE abe.address_book_id = ?
    ORDER BY CAST(abe.extension AS INTEGER) ASC, abe.extension ASC
  `).all(bookId) as Array<{ extension: string; display_name: string | null }>;

  const contacts = systemDb.prepare(`
    SELECT id, address_book_id, name, number, extension, mobile, email, company, department, notes, created_at
    FROM address_book_contacts
    WHERE address_book_id = ?
    ORDER BY name COLLATE NOCASE ASC, id ASC
  `).all(bookId);

  return res.json({
    ok: true,
    addressBook: {
      ...book,
      extensions: extRows.map(r => r.extension),
      extension_details: extRows.map(r => ({
        extension: r.extension,
        display_name: r.display_name || `Ext ${r.extension}`
      })),
      contacts
    }
  });
});

// POST /api/admin/address-books - Create a new Global Shared Address Book & assign extensions
router.post('/api/admin/address-books', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const { name, description, include_assigned_extensions, extensions } = req.body;
  const cleanName = String(name || '').trim();
  if (!cleanName) {
    return res.status(400).json({ ok: false, error: 'Address book name is required.' });
  }

  const cleanDesc = String(description || '').trim();
  const includeExts = include_assigned_extensions ? 1 : 0;
  const extList: string[] = Array.isArray(extensions)
    ? Array.from(new Set(extensions.map((e: unknown) => String(e || '').trim()).filter(Boolean)))
    : [];

  const createTx = systemDb.transaction(() => {
    const info = systemDb.prepare(`
      INSERT INTO shared_address_books (name, description, include_assigned_extensions)
      VALUES (?, ?, ?)
    `).run(cleanName, cleanDesc, includeExts);

    const newBookId = Number(info.lastInsertRowid);
    const checkExtStmt = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?');
    const insertExtStmt = systemDb.prepare(`
      INSERT OR IGNORE INTO address_book_extensions (address_book_id, extension)
      VALUES (?, ?)
    `);

    for (const ext of extList) {
      if (checkExtStmt.get(ext)) {
        insertExtStmt.run(newBookId, ext);
      }
    }
    return newBookId;
  });

  const bookId = createTx();
  logActivity('ADDRESS_BOOK_CREATED', `Shared Address Book [${cleanName}] (#${bookId}) created with ${extList.length} assigned extension(s)`, req.ip);

  return res.json({
    ok: true,
    id: bookId,
    message: `Shared Address Book "${cleanName}" created and attached to ${extList.length} extension(s).`
  });
});

// PUT /api/admin/address-books/:id - Update Address Book metadata & assigned extensions
router.put('/api/admin/address-books/:id', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const existing = systemDb.prepare('SELECT id, name FROM shared_address_books WHERE id = ?').get(bookId) as { id: number; name: string } | undefined;
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  const { name, description, include_assigned_extensions, extensions } = req.body;
  const cleanName = String(name || existing.name).trim();
  if (!cleanName) {
    return res.status(400).json({ ok: false, error: 'Address book name is required.' });
  }

  const cleanDesc = String(description ?? '').trim();
  const includeExts = include_assigned_extensions ? 1 : 0;
  const extList: string[] | null = Array.isArray(extensions)
    ? Array.from(new Set(extensions.map((e: unknown) => String(e || '').trim()).filter(Boolean)))
    : null;

  const updateTx = systemDb.transaction(() => {
    systemDb.prepare(`
      UPDATE shared_address_books
      SET name = ?, description = ?, include_assigned_extensions = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(cleanName, cleanDesc, includeExts, bookId);

    if (extList !== null) {
      systemDb.prepare('DELETE FROM address_book_extensions WHERE address_book_id = ?').run(bookId);
      const checkExtStmt = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?');
      const insertExtStmt = systemDb.prepare(`
        INSERT OR IGNORE INTO address_book_extensions (address_book_id, extension)
        VALUES (?, ?)
      `);
      for (const ext of extList) {
        if (checkExtStmt.get(ext)) {
          insertExtStmt.run(bookId, ext);
        }
      }
    }
  });

  updateTx();
  logActivity('ADDRESS_BOOK_UPDATED', `Shared Address Book [${cleanName}] (#${bookId}) updated`, req.ip);

  return res.json({
    ok: true,
    message: `Shared Address Book "${cleanName}" updated successfully.`
  });
});

// DELETE /api/admin/address-books/:id - Delete a Shared Address Book and its contacts/assignments
router.delete('/api/admin/address-books/:id', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const existing = systemDb.prepare('SELECT id, name FROM shared_address_books WHERE id = ?').get(bookId) as { id: number; name: string } | undefined;
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  systemDb.prepare('DELETE FROM address_book_contacts WHERE address_book_id = ?').run(bookId);
  systemDb.prepare('DELETE FROM address_book_extensions WHERE address_book_id = ?').run(bookId);
  systemDb.prepare('DELETE FROM shared_address_books WHERE id = ?').run(bookId);

  logActivity('ADDRESS_BOOK_DELETED', `Shared Address Book [${existing.name}] (#${bookId}) deleted`, req.ip);
  return res.json({ ok: true, message: `Shared Address Book "${existing.name}" deleted.` });
});

// POST /api/admin/address-books/:id/contacts - Add a contact to a Shared Address Book
router.post('/api/admin/address-books/:id/contacts', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const book = systemDb.prepare('SELECT id, name FROM shared_address_books WHERE id = ?').get(bookId) as { id: number; name: string } | undefined;
  if (!book) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  const { name, number, extension, mobile, email, company, department, notes } = req.body;
  const cleanName = String(name || '').trim();
  const cleanNumber = String(number || extension || mobile || '').trim();
  if (!cleanName || !cleanNumber) {
    return res.status(400).json({ ok: false, error: 'Contact Name and Phone Number / Extension are required.' });
  }

  const info = systemDb.prepare(`
    INSERT INTO address_book_contacts (address_book_id, name, number, extension, mobile, email, company, department, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    bookId,
    cleanName,
    cleanNumber,
    String(extension || '').trim(),
    String(mobile || '').trim(),
    String(email || '').trim(),
    String(company || '').trim(),
    String(department || '').trim(),
    String(notes || '').trim()
  );

  systemDb.prepare('UPDATE shared_address_books SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(bookId);
  return res.json({
    ok: true,
    contactId: Number(info.lastInsertRowid),
    message: `Contact "${cleanName}" added to ${book.name}.`
  });
});

// PUT /api/admin/address-books/:id/contacts/:contactId - Edit a contact in a Shared Address Book
router.put('/api/admin/address-books/:id/contacts/:contactId', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  const contactId = parseInt(String(req.params.contactId), 10);
  if (isNaN(bookId) || isNaN(contactId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book or contact ID.' });
  }

  const { name, number, extension, mobile, email, company, department, notes } = req.body;
  const cleanName = String(name || '').trim();
  const cleanNumber = String(number || extension || mobile || '').trim();
  if (!cleanName || !cleanNumber) {
    return res.status(400).json({ ok: false, error: 'Contact Name and Phone Number / Extension are required.' });
  }

  const result = systemDb.prepare(`
    UPDATE address_book_contacts
    SET name = ?, number = ?, extension = ?, mobile = ?, email = ?, company = ?, department = ?, notes = ?
    WHERE id = ? AND address_book_id = ?
  `).run(
    cleanName,
    cleanNumber,
    String(extension || '').trim(),
    String(mobile || '').trim(),
    String(email || '').trim(),
    String(company || '').trim(),
    String(department || '').trim(),
    String(notes || '').trim(),
    contactId,
    bookId
  );

  if (result.changes === 0) {
    return res.status(404).json({ ok: false, error: 'Contact not found in this address book.' });
  }

  systemDb.prepare('UPDATE shared_address_books SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(bookId);
  return res.json({ ok: true, message: `Contact "${cleanName}" updated.` });
});

// DELETE /api/admin/address-books/:id/contacts/:contactId - Remove a contact from a Shared Address Book
router.delete('/api/admin/address-books/:id/contacts/:contactId', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  const contactId = parseInt(String(req.params.contactId), 10);
  if (isNaN(bookId) || isNaN(contactId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book or contact ID.' });
  }

  systemDb.prepare('DELETE FROM address_book_contacts WHERE id = ? AND address_book_id = ?').run(contactId, bookId);
  systemDb.prepare('UPDATE shared_address_books SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(bookId);
  return res.json({ ok: true, message: 'Contact removed from address book.' });
});

// POST /api/admin/address-books/:id/import-csv - Bulk upload / import CSV contacts into a Shared Address Book
router.post('/api/admin/address-books/:id/import-csv', adminAuth, requirePermission('manage_extensions'), csvUpload.single('file'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const book = systemDb.prepare('SELECT id, name FROM shared_address_books WHERE id = ?').get(bookId) as { id: number; name: string } | undefined;
  if (!book) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  const csvText = req.file
    ? req.file.buffer.toString('utf-8')
    : String(req.body?.csvText || req.body?.csv || '');

  if (!csvText.trim()) {
    return res.status(400).json({ ok: false, error: 'No CSV content provided.' });
  }

  const rows = parseCsvRows(csvText);
  if (rows.length === 0) {
    return res.status(400).json({ ok: false, error: 'CSV file contains no readable rows.' });
  }

  const firstRowLower = rows[0].map(h => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const headerKeywords = ['name', 'fullname', 'firstname', 'lastname', 'number', 'phone', 'telephone', 'extension', 'ext', 'mobile', 'cell', 'email', 'company', 'department', 'notes'];
  const hasHeader = firstRowLower.some(h => headerKeywords.includes(h));

  const dataRows = hasHeader ? rows.slice(1) : rows;
  const colIndex = (candidates: string[], fallbackIdx: number): number => {
    if (!hasHeader) return fallbackIdx;
    return firstRowLower.findIndex(h => candidates.includes(h));
  };

  const idxName = colIndex(['name', 'fullname', 'contactname', 'displayname'], 0);
  const idxFirstName = hasHeader ? firstRowLower.findIndex(h => ['firstname', 'first', 'givenname'].includes(h)) : -1;
  const idxLastName = hasHeader ? firstRowLower.findIndex(h => ['lastname', 'last', 'surname', 'familyname'].includes(h)) : -1;
  const idxNumber = colIndex(['number', 'phone', 'phonenumber', 'telephone', 'primarynumber', 'tel', 'ddi'], 1);
  const idxExt = colIndex(['extension', 'ext', 'internalextension'], 2);
  const idxMobile = colIndex(['mobile', 'mobilephone', 'cell', 'cellphone'], 3);
  const idxEmail = colIndex(['email', 'emailaddress', 'mail'], 4);
  const idxCompany = colIndex(['company', 'organization', 'organisation', 'business', 'customer'], 5);
  const idxDept = colIndex(['department', 'dept', 'role', 'jobtitle', 'title'], 6);
  const idxNotes = colIndex(['notes', 'note', 'comment', 'comments', 'description'], 7);

  const mode = String(req.body?.mode || 'append').toLowerCase() === 'replace' ? 'replace' : 'append';

  let importedCount = 0;
  let skippedCount = 0;

  const importTx = systemDb.transaction(() => {
    if (mode === 'replace') {
      systemDb.prepare('DELETE FROM address_book_contacts WHERE address_book_id = ?').run(bookId);
    }

    const findExistingStmt = systemDb.prepare(`
      SELECT id FROM address_book_contacts
      WHERE address_book_id = ? AND LOWER(number) = LOWER(?)
      LIMIT 1
    `);
    const updateExistingStmt = systemDb.prepare(`
      UPDATE address_book_contacts
      SET name = ?, extension = ?, mobile = ?, email = ?, company = ?, department = ?, notes = ?
      WHERE id = ?
    `);
    const insertStmt = systemDb.prepare(`
      INSERT INTO address_book_contacts (address_book_id, name, number, extension, mobile, email, company, department, notes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const r of dataRows) {
      let name = idxName >= 0 && idxName < r.length ? r[idxName].trim() : '';
      if (!name && (idxFirstName >= 0 || idxLastName >= 0)) {
        const fn = idxFirstName >= 0 && idxFirstName < r.length ? r[idxFirstName].trim() : '';
        const ln = idxLastName >= 0 && idxLastName < r.length ? r[idxLastName].trim() : '';
        name = `${fn} ${ln}`.trim();
      }

      const ext = idxExt >= 0 && idxExt < r.length ? r[idxExt].trim() : '';
      const mobile = idxMobile >= 0 && idxMobile < r.length ? r[idxMobile].trim() : '';
      let number = idxNumber >= 0 && idxNumber < r.length ? r[idxNumber].trim() : '';
      if (!number) number = ext || mobile;

      if (!name && !number) {
        skippedCount++;
        continue;
      }
      if (!number) {
        skippedCount++;
        continue;
      }
      if (!name) {
        name = ext ? `Ext ${ext}` : number;
      }

      const email = idxEmail >= 0 && idxEmail < r.length ? r[idxEmail].trim() : '';
      const company = idxCompany >= 0 && idxCompany < r.length ? r[idxCompany].trim() : '';
      const department = idxDept >= 0 && idxDept < r.length ? r[idxDept].trim() : '';
      const notes = idxNotes >= 0 && idxNotes < r.length ? r[idxNotes].trim() : '';

      const existing = findExistingStmt.get(bookId, number) as { id: number } | undefined;
      if (existing) {
        updateExistingStmt.run(name, ext, mobile, email, company, department, notes, existing.id);
      } else {
        insertStmt.run(bookId, name, number, ext, mobile, email, company, department, notes);
      }
      importedCount++;
    }

    systemDb.prepare('UPDATE shared_address_books SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').run(bookId);
  });

  importTx();
  logActivity('ADDRESS_BOOK_CSV_IMPORT', `Imported ${importedCount} contact(s) via CSV into Shared Address Book [${book.name}] (#${bookId}, mode=${mode})`, req.ip);

  return res.json({
    ok: true,
    importedCount,
    skippedCount,
    message: `Successfully imported ${importedCount} contact(s) into "${book.name}"${skippedCount > 0 ? ` (${skippedCount} empty/invalid rows skipped)` : ''}.`
  });
});

// GET /api/admin/address-books/:id/export-csv - Export contacts of a Shared Address Book as CSV
router.get('/api/admin/address-books/:id/export-csv', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const bookId = parseInt(String(req.params.id), 10);
  if (isNaN(bookId)) {
    return res.status(400).json({ ok: false, error: 'Invalid address book ID.' });
  }

  const book = systemDb.prepare('SELECT id, name FROM shared_address_books WHERE id = ?').get(bookId) as { id: number; name: string } | undefined;
  if (!book) {
    return res.status(404).json({ ok: false, error: 'Address book not found.' });
  }

  const contacts = systemDb.prepare(`
    SELECT name, number, extension, mobile, email, company, department, notes
    FROM address_book_contacts
    WHERE address_book_id = ?
    ORDER BY name COLLATE NOCASE ASC, id ASC
  `).all(bookId) as Array<{
    name: string;
    number: string;
    extension: string;
    mobile: string;
    email: string;
    company: string;
    department: string;
    notes: string;
  }>;

  const lines = ['Name,Number,Extension,Mobile,Email,Company,Department,Notes'];
  for (const c of contacts) {
    lines.push([
      escapeCsvField(c.name),
      escapeCsvField(c.number),
      escapeCsvField(c.extension),
      escapeCsvField(c.mobile),
      escapeCsvField(c.email),
      escapeCsvField(c.company),
      escapeCsvField(c.department),
      escapeCsvField(c.notes)
    ].join(','));
  }

  const safeFilename = book.name.replace(/[^a-z0-9_-]/gi, '_').toLowerCase() || `address_book_${bookId}`;
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${safeFilename}_contacts.csv"`);
  return res.send(lines.join('\r\n'));
});

// ==============================================================================
// v2.0.0 MSP Operations: Customer Tagging, Safe CSV Import, Email PIN, Backups, Alerts & Softphone Fleet
// ==============================================================================

// 1. Inline MSP Customer Tagging on Extensions
router.put('/api/admin/extensions/:ext/customer', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const ext = String(req.params.ext || '').trim();
  const customerName = String(req.body?.customer_name ?? req.body?.customerName ?? '').trim().substring(0, 120);
  if (!EXTENSION_RE.test(ext)) {
    return res.status(400).json({ ok: false, error: 'Extension must be 2 to 10 digits.' });
  }
  const upd = systemDb.prepare('UPDATE extensions SET customer_name = ? WHERE extension = ?').run(customerName, ext);
  if (upd.changes === 0) {
    return res.status(404).json({ ok: false, error: `Extension ${ext} was not found.` });
  }
  logActivity('EXT_CUSTOMER_UPDATED', `Extension ${ext} assigned to customer "${customerName || 'Unassigned'}"`, req.ip);
  return res.json({ ok: true, message: `Customer for Ext ${ext} updated.` });
});

// 2. Safe Read-Only Yeastar CSV / Pipe-Delimited Password Importer (AES-256-GCM at rest, ZERO PBX writes)
router.post('/api/admin/extensions/import-csv', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const rawText = String(req.body?.csvText || req.body?.text || '').trim();
  if (!rawText) {
    return res.status(400).json({ ok: false, error: 'CSV or extension password list is required.' });
  }

  const lines = rawText.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (lines.length === 0) {
    return res.status(400).json({ ok: false, error: 'No rows found to import.' });
  }

  const parseCsvLine = (line: string): string[] => {
    const out: string[] = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = !inQuotes;
      } else if (ch === ',' && !inQuotes) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };

  let extIdx = -1, nameIdx = -1, passIdx = -1, emailIdx = -1, custIdx = -1;
  let startRow = 0;

  // Detect header row (Yeastar Extensions Export CSV)
  const firstCols = parseCsvLine(lines[0]).map(h => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const hasHeader = firstCols.some(h => h.includes('extension') || h === 'number' || h.includes('registerpassword') || h.includes('password'));
  if (hasHeader) {
    startRow = 1;
    extIdx = firstCols.findIndex(h => h === 'extension' || h === 'extensionnumber' || h === 'number' || h === 'ext' || h === 'callerid');
    nameIdx = firstCols.findIndex(h => h === 'name' || h === 'displayname' || h === 'username' || h === 'fullname');
    passIdx = firstCols.findIndex(h => h === 'registerpassword' || h === 'registrationpassword' || h === 'sippassword' || h === 'password' || h === 'secret');
    emailIdx = firstCols.findIndex(h => h === 'email' || h === 'emailaddress' || h === 'useremail');
    custIdx = firstCols.findIndex(h => h === 'customer' || h === 'customername' || h === 'company' || h === 'organization');
  }

  let updated = 0;
  let created = 0;
  let skipped = 0;

  const getExtStmt = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?');
  const updExtStmt = systemDb.prepare(`
    UPDATE extensions
    SET sip_password = CASE WHEN ? != '' THEN ? ELSE sip_password END,
        display_name = CASE WHEN ? != '' THEN ? ELSE display_name END,
        email = CASE WHEN ? != '' THEN ? ELSE email END,
        customer_name = CASE WHEN ? != '' THEN ? ELSE customer_name END
    WHERE extension = ?
  `);
  const insExtStmt = systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, customer_name, pbx_id)
    VALUES (?, ?, ?, ?, ?, ?, 'default')
  `);

  systemDb.transaction(() => {
    for (let i = startRow; i < lines.length; i++) {
      const line = lines[i];
      let ext: string, name: string, pass: string, email: string, customer: string;

      if (!hasHeader && line.includes('|')) {
        // Pipe-delimited format: 500 | Display Name | Secret [| Email | Customer]
        const parts = line.split('|').map(p => p.trim());
        ext = parts[0] || '';
        name = parts[1] || '';
        pass = parts[2] || '';
        email = parts[3] || '';
        customer = parts[4] || '';
      } else {
        const cols = parseCsvLine(line);
        ext = (extIdx >= 0 ? cols[extIdx] : cols[0]) || '';
        name = (nameIdx >= 0 ? cols[nameIdx] : cols[1]) || '';
        pass = (passIdx >= 0 ? cols[passIdx] : cols[2]) || '';
        email = (emailIdx >= 0 ? cols[emailIdx] : (hasHeader ? '' : cols[3])) || '';
        customer = (custIdx >= 0 ? cols[custIdx] : (hasHeader ? '' : cols[4])) || '';
      }

      ext = ext.trim();
      pass = pass.trim();
      if (!EXTENSION_RE.test(ext)) {
        skipped++;
        continue;
      }
      if (!isUsableSipSecretForExtension(pass, ext)) {
        pass = '';
      }
      const encPass = pass ? encryptSecret(pass) : '';
      const existing = getExtStmt.get(ext);
      if (existing) {
        updExtStmt.run(encPass, encPass, name, name, email, email, customer, customer, ext);
        updated++;
      } else {
        insExtStmt.run(ext, ext, encPass, name || ext, email, customer);
        clearIgnoredExtension(ext);
        if (req.body?.issueLicense !== false && !getLicenseForExtension(ext)) {
          assignUserLicense({
            extension: ext,
            plan: 'standard',
            maxDevices: 0,
            assignedBy: (req as AdminRequest).adminUser?.username || 'csv-import'
          });
        }
        created++;
      }
    }
  })();

  logActivity('CSV_IMPORT', `Imported extension secrets from CSV (read-only to PBX): ${updated} updated, ${created} created, ${skipped} skipped.`, req.ip);
  broadcastDeviceLog('SYSTEM', 'SUCCESS', `[CSV Import] Imported & AES-256-GCM encrypted ${updated + created} extension(s) (${updated} updated, ${created} created; PBX untouched).`, { ipAddress: req.ip });

  return res.json({
    ok: true,
    updated,
    created,
    skipped,
    message: `Imported ${updated + created} extension(s) encrypted at rest (${updated} updated, ${created} created${skipped ? `, ${skipped} skipped` : ''}). PBX was not modified.`
  });
});

// 3. One-Click Email Setup PIN directly from Extensions Row
router.post('/api/admin/extensions/:ext/email-pin', adminAuth, requirePermission('manage_extensions'), async (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Invalid extension number.' });
  }
  const ext = systemDb.prepare('SELECT extension, display_name, email, sip_password FROM extensions WHERE extension = ?').get(cleanExt) as (ExtensionRow & { email?: string }) | undefined;
  if (!ext) return res.status(404).json({ ok: false, error: `Extension ${cleanExt} not found.` });

  const targetEmail = String(req.body?.email || ext.email || '').trim();
  if (!targetEmail || !EMAIL_RE.test(targetEmail)) {
    return res.status(400).json({ ok: false, error: `Extension ${cleanExt} has no registered email address. Click the email field to add one first.` });
  }

  const licenseAuth = authorizeExtensionLicense(cleanExt);
  if (!licenseAuth.authorized) {
    return res.status(403).json({ ok: false, code: licenseAuth.code, error: licenseAuth.message });
  }

  const plainPass = decryptSecret(ext.sip_password || '').trim();
  if (!isUsableSipSecretForExtension(plainPass, cleanExt)) {
    return res.status(400).json({ ok: false, error: `Extension ${cleanExt} has no valid SIP secret stored yet.` });
  }

  // Reuse an active unclaimed PIN, or issue a fresh 72h 8-digit PIN.
  const activePin = getActivePinForExtension(cleanExt);
  const createdNew = !activePin;
  const expiresAt = activePin?.expires_at || new Date(Date.now() + 72 * 3600 * 1000).toISOString();
  const pin = activePin?.code || replacePinForExtension(cleanExt, expiresAt);
  const pinRef = pinLogReference(pin);

  const cfg = systemDb.prepare('SELECT * FROM server_config WHERE id = 1').get() as ServerConfigRow | undefined;
  const brand = cfg?.brand_name || 'MSuite SIP';
  const baseUrl = resolvePublicBaseUrl(cfg?.data_handler_url);
  const smtpCfg: SmtpConfig = {
    host: cfg?.smtp_host || '',
    port: cfg?.smtp_port || 587,
    secure: cfg?.smtp_secure === 1,
    user: cfg?.smtp_user || '',
    pass: decryptSecret(cfg?.smtp_pass || ''),
    from: cfg?.smtp_from || `${brand} <no-reply@${resolveNoReplyHostname(cfg?.data_handler_url)}>`
  };

  const formattedPin = `${pin.slice(0, 4)} ${pin.slice(4)}`;
  const safeBrand = escapeHtml(brand);
  const safeDisplay = escapeHtml(ext.display_name || `Extension ${cleanExt}`);
  const safeExt = escapeHtml(cleanExt);
  const setupUrl = `${baseUrl}/sip/provision/${encodeURIComponent(pin)}`;
  const emailRes = await sendEmail(smtpCfg, {
    to: targetEmail,
    subject: `${brand} Provisioning Code for Extension ${cleanExt}`,
    text: `Hello ${ext.display_name || cleanExt},\n\nYour 8-digit ${brand} provisioning code is: ${formattedPin}\n\nOpen ${brand}, enter this code, and click Activate. This single-use code expires in 72 hours.\n\nSetup instructions: ${setupUrl}\n`,
    html: `<div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:10px;">
      <h2 style="color:#1e293b;margin-top:0;">${safeBrand} Quick Setup</h2>
      <p>Hello <strong>${safeDisplay}</strong>,</p>
      <p>Enter this 8-digit activation code in <strong>${safeBrand}</strong> to automatically configure Extension <strong>${safeExt}</strong>:</p>
      <div style="font-size:28px;font-weight:700;letter-spacing:4px;text-align:center;padding:16px;background:#f0f9ff;color:#0369a1;border-radius:8px;margin:18px 0;">${formattedPin}</div>
      <p style="font-size:12px;color:#64748b;">This single-use code expires in 72 hours.</p>
      <p style="font-size:12px;color:#64748b;">Setup instructions: <a href="${escapeHtml(setupUrl)}">${escapeHtml(setupUrl)}</a></p>
    </div>`
  });

  if (!emailRes.success) {
    if (createdNew) revokePinByPlainCode(pin);
    broadcastDeviceLog('SOFTPHONE', 'WARN', `[Email PIN] Delivery failed for Ext ${cleanExt} (ref ${pinRef}); ${createdNew ? 'unused PIN revoked' : 'existing PIN retained'}.`, {
      deviceIdentifier: `Ext ${cleanExt}`,
      ipAddress: req.ip,
      metadata: { pinRef, createdNew }
    });
    return res.status(502).json({ ok: false, error: emailRes.message || 'SMTP delivery failed. Check Global System Settings -> Outbound SMTP.' });
  }

  broadcastDeviceLog('SOFTPHONE', 'SUCCESS', `[Email PIN] Dispatched 8-digit PIN ref ${pinRef} for Ext ${cleanExt} to ${targetEmail}`, { deviceIdentifier: `Ext ${cleanExt}`, ipAddress: req.ip, metadata: { pinRef } });
  return res.json({ ok: true, message: `Provisioning PIN emailed to ${targetEmail}.`, expiresAt });
});

// 4. Automated WAL-Safe SQLite Backups
router.get('/api/admin/backups', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  return res.json({ ok: true, backups: listBackups() });
});

router.post('/api/admin/backups/run', adminAuth, requirePermission('manage_pbx'), async (req: Request, res: Response) => {
  const result = await runDatabaseBackup('manual-admin');
  return res.status(result.ok ? 200 : 500).json({ ...result, backups: listBackups() });
});

router.get('/api/admin/backups/:filename/download', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const resolved = resolveBackupPath(String(req.params.filename || ''));
  if (!resolved) {
    return res.status(404).json({ ok: false, error: 'Backup file not found.' });
  }
  return res.download(resolved, path.basename(resolved));
});

router.post('/api/admin/backups/:filename/verify', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const filename = String(req.params.filename || '');
  const result = verifyBackupIntegrity(filename);
  return res.status(result.ok ? 200 : 400).json(result);
});

// 5. Offline Extension Alerting Configuration
router.get('/api/admin/alerts/config', adminAuth, (req: Request, res: Response) => {
  const cfg = systemDb.prepare('SELECT alert_offline_enabled, alert_webhook_url, alert_email FROM server_config WHERE id = 1').get() as Record<string, any> | undefined;
  return res.json({
    ok: true,
    alertOfflineEnabled: Boolean(cfg?.alert_offline_enabled),
    alertWebhookUrl: cfg?.alert_webhook_url || '',
    alertEmail: cfg?.alert_email || ''
  });
});

router.post('/api/admin/alerts/config', adminAuth, requirePermission('manage_pbx'), (req: Request, res: Response) => {
  const enabled = req.body?.alertOfflineEnabled ? 1 : 0;
  const webhookUrl = String(req.body?.alertWebhookUrl || '').trim();
  const alertEmail = String(req.body?.alertEmail || '').trim();
  if (webhookUrl && !/^https?:\/\//i.test(webhookUrl)) {
    return res.status(400).json({ ok: false, error: 'Webhook URL must start with http:// or https://' });
  }
  systemDb.prepare('UPDATE server_config SET alert_offline_enabled = ?, alert_webhook_url = ?, alert_email = ? WHERE id = 1').run(enabled, webhookUrl, alertEmail);
  logActivity('ALERTS_UPDATED', `Offline extension alerting ${enabled ? 'enabled' : 'disabled'}`, req.ip);
  return res.json({ ok: true, message: 'Offline alerting configuration saved.' });
});

// 6. Live Connected Softphone Fleet Telemetry
router.get('/api/admin/softphones/active', adminAuth, (req: Request, res: Response) => {
  return res.json({
    ok: true,
    clients: getActiveSoftphones(),
    stats: getSocketStats(),
    version: APP_VERSION
  });
});

// 7. Per-User License Management (authorizes both license & provisioning)
router.post('/api/admin/licenses/bulk-issue', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const adminUser = (req as AdminRequest).adminUser;
  const plan = String(req.body?.plan || 'standard').trim() || 'standard';
  const maxDevices = Math.max(1, Math.min(100, Number(req.body?.maxDevices) || 3));
  const result = bulkIssueLicensesForUnlicensed({
    plan,
    maxDevices,
    assignedBy: adminUser?.username || 'admin'
  });
  logActivity('USER_LICENSE_BULK_ISSUED', `Bulk-issued ${result.issued} user license(s) (${plan})`, req.ip);
  return res.json({ ok: true, ...result, message: `Issued ${result.issued} active license(s) to unlicensed extensions.` });
});

router.post('/api/admin/licenses/sync-accounts', adminAuth, requirePermission('manage_extensions'), async (req: Request, res: Response) => {
  try {
    const result = await syncLicensesFromAccountsServer(
      req.body?.url ? String(req.body.url) : undefined,
      req.body?.apiKey ? String(req.body.apiKey) : undefined
    );
    logActivity('USER_LICENSE_ACCOUNTS_SYNC', result.message, req.ip);
    return res.status(result.ok ? 200 : 400).json(result);
  } catch (err: unknown) {
    return res.status(502).json({ ok: false, error: err instanceof Error ? err.message : String(err) });
  }
});
router.get('/api/admin/licenses', adminAuth, (req: Request, res: Response) => {
  const licenses = systemDb.prepare(`
    SELECT ul.*, e.display_name, e.email, e.is_active as extension_active
    FROM user_licenses ul
    LEFT JOIN extensions e ON ul.extension = e.extension
    ORDER BY ul.id DESC
  `).all();
  return res.json({ ok: true, licenses });
});

router.post('/api/admin/licenses', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const { extension, licenseKey, plan, maxDevices, expiresAt, status, notes } = req.body || {};
  const cleanExt = String(extension || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Valid numeric extension (2-10 digits) is required.' });
  }
  const extExists = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?').get(cleanExt);
  if (!extExists) {
    return res.status(404).json({ ok: false, error: `Extension ${cleanExt} was not found.` });
  }
  const adminUser = (req as AdminRequest).adminUser;
  const license = assignUserLicense({
    extension: cleanExt,
    licenseKey: licenseKey ? String(licenseKey).trim() : undefined,
    plan: plan ? String(plan).trim() : 'standard',
    maxDevices: maxDevices ? Number(maxDevices) : 3,
    expiresAt: expiresAt ? String(expiresAt).trim() : null,
    status: status ? normalizeLicenseStatus(status) : 'active',
    assignedBy: adminUser?.username || 'admin',
    notes: notes ? String(notes).trim() : ''
  });
  logActivity('USER_LICENSE_ASSIGNED', `License [${license.license_key}] (${license.status}) assigned to Ext ${cleanExt}`, req.ip);
  return res.json({ ok: true, license, message: `License assigned to extension ${cleanExt}.` });
});

router.put('/api/admin/extensions/:ext/license', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const cleanExt = String(req.params.ext || '').trim();
  if (!EXTENSION_RE.test(cleanExt)) {
    return res.status(400).json({ ok: false, error: 'Valid numeric extension (2-10 digits) is required.' });
  }
  const extExists = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ?').get(cleanExt);
  if (!extExists) {
    return res.status(404).json({ ok: false, error: `Extension ${cleanExt} was not found.` });
  }
  const { licenseKey, plan, maxDevices, expiresAt, status, notes } = req.body || {};
  const adminUser = (req as AdminRequest).adminUser;
  const license = assignUserLicense({
    extension: cleanExt,
    licenseKey: licenseKey ? String(licenseKey).trim() : undefined,
    plan: plan ? String(plan).trim() : 'standard',
    maxDevices: maxDevices ? Number(maxDevices) : 3,
    expiresAt: expiresAt ? String(expiresAt).trim() : null,
    status: status ? normalizeLicenseStatus(status) : 'active',
    assignedBy: adminUser?.username || 'admin',
    notes: notes ? String(notes).trim() : ''
  });
  logActivity('USER_LICENSE_UPDATED', `License [${license.license_key}] (${license.status}) updated for Ext ${cleanExt}`, req.ip);
  return res.json({ ok: true, license, message: `License updated for extension ${cleanExt}.` });
});

router.put('/api/admin/licenses/:id', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  if (!Number.isFinite(id) || id < 1) {
    return res.status(400).json({ ok: false, error: 'Valid license ID is required.' });
  }
  const existing = systemDb.prepare('SELECT * FROM user_licenses WHERE id = ?').get(id) as Record<string, any> | undefined;
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'License not found.' });
  }
  const { status, plan, maxDevices, expiresAt, notes, resetDevices } = req.body || {};
  const nextStatus = status !== undefined ? normalizeLicenseStatus(status) : existing.status;
  const nextPlan = plan !== undefined ? String(plan).trim() || 'standard' : existing.plan;
  const nextMax = maxDevices !== undefined ? Math.max(0, Math.min(1000, Number(maxDevices) || 0)) : existing.max_devices;
  const nextExpires = expiresAt !== undefined ? (expiresAt ? String(expiresAt).trim() : null) : existing.expires_at;
  const nextNotes = notes !== undefined ? String(notes).trim() : existing.notes;
  const nextDevices = resetDevices ? 0 : existing.active_devices;

  systemDb.prepare(`
    UPDATE user_licenses
    SET status = ?, plan = ?, max_devices = ?, active_devices = ?, expires_at = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(nextStatus, nextPlan, nextMax, nextDevices, nextExpires, nextNotes, id);

  const updated = systemDb.prepare('SELECT * FROM user_licenses WHERE id = ?').get(id);
  logActivity('USER_LICENSE_UPDATED', `License #${id} for Ext ${existing.extension} set to ${nextStatus}`, req.ip);
  return res.json({ ok: true, license: updated, message: 'User license updated.' });
});

router.delete('/api/admin/licenses/:id', adminAuth, requirePermission('manage_extensions'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  if (!Number.isFinite(id) || id < 1) {
    return res.status(400).json({ ok: false, error: 'Valid license ID is required.' });
  }
  const existing = systemDb.prepare('SELECT extension, license_key FROM user_licenses WHERE id = ?').get(id) as { extension: string; license_key: string } | undefined;
  if (!existing) {
    return res.status(404).json({ ok: false, error: 'License not found.' });
  }
  systemDb.prepare('DELETE FROM user_licenses WHERE id = ?').run(id);
  logActivity('USER_LICENSE_DELETED', `License [${existing.license_key}] removed from Ext ${existing.extension}`, req.ip);
  return res.json({ ok: true, message: 'User license deleted.' });
});

// Scoped External & Internal API Keys Management
router.get('/api/admin/api-keys', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  return res.json({ ok: true, keys: listScopedApiKeys(), availableScopes: VALID_API_SCOPES });
});

router.post('/api/admin/api-keys', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  try {
    const created = createScopedApiKey(req.body?.name, req.body?.scopes, req.body?.rateLimitRpm, req.body?.expiresInDays);
    return res.status(201).json({ ok: true, key: created });
  } catch (err: unknown) {
    return res.status(400).json({ ok: false, error: err instanceof Error ? err.message : 'Failed to create API key.' });
  }
});

router.delete('/api/admin/api-keys/:id', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  if (!id || !revokeScopedApiKey(id)) return res.status(404).json({ ok: false, error: 'API key not found.' });
  return res.json({ ok: true, message: `API key #${id} revoked.` });
});

// Outbound Signed Webhooks Management
router.get('/api/admin/webhooks', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  return res.json({ ok: true, webhooks: listWebhooks() });
});

router.post('/api/admin/webhooks', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  try {
    const created = createWebhook(req.body?.name, req.body?.url, req.body?.events);
    return res.status(201).json({ ok: true, webhook: created });
  } catch (err: unknown) {
    return res.status(400).json({ ok: false, error: err instanceof Error ? err.message : 'Invalid webhook configuration.' });
  }
});

router.delete('/api/admin/webhooks/:id', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  if (!id || !deleteWebhook(id)) return res.status(404).json({ ok: false, error: 'Webhook not found.' });
  return res.json({ ok: true, message: `Webhook #${id} deleted.` });
});

router.post('/api/admin/webhooks/:id/test', adminAuth, requirePermission('manage_settings'), async (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  const result = await dispatchWebhookEvent('webhook.test', { message: 'Admin triggered signed webhook test', domain: SERVER_DOMAIN }, id);
  return res.json({ ok: result.delivered > 0, ...result });
});

router.get('/api/admin/webhooks/:id/deliveries', adminAuth, requirePermission('manage_settings'), (req: Request, res: Response) => {
  const id = parseInt(String(req.params.id || ''), 10);
  return res.json({ ok: true, deliveries: listWebhookDeliveries(id) });
});

export default router;
