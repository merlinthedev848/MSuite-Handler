import http from 'http';
import path from 'path';
import fs from 'fs';
import express from 'express';
import cors from 'cors';
import { PORT, SERVER_DOMAIN, APP_VERSION, ALLOWED_ORIGINS, TRUST_PROXY, IS_DEFAULT_SECRET, IS_DEFAULT_ADMIN_PASS } from './config';
import { initializeSocketService } from './services/socketService';
import { startRetentionScheduler, stopRetentionScheduler } from './services/retentionService';
import { licenseGateMiddleware, startLicenseGuardDaemon, stopLicenseGuardDaemon } from './services/licenseGuard';
import { startBackupScheduler, stopBackupScheduler } from './services/backupService';
import systemDb from './database/systemDb';
import vaultDb from './database/vaultDb';

import softphoneProvisionRouter from './routes/softphoneProvision';
import hardwareProvisionRouter from './routes/hardwareProvision';
import directoryRouter from './routes/directory';
import chatFilesRouter from './routes/chatFiles';
import clientCommsRouter from './routes/clientComms';
import gdprRouter from './routes/gdpr';
import adminRouter from './routes/admin';
import integrationApiRouter from './routes/integrationApi';
import apiV2Router from './routes/apiV2';
import internalApiRouter from './routes/internalApi';
import firmwareRouter from './routes/firmwareRoute';
import cwmpRouter from './routes/cwmpRoute';
import selfServicePinRouter from './routes/selfServicePin';
import licenseRouter from './routes/licenseRoute';
import { reconcileFirmwareStorage } from './services/firmwareService';
import { startPbxSyncDaemon, stopPbxSyncDaemon } from './services/pbxSyncService';

const app = express();
const server = http.createServer(app);

// Trust exactly as many proxies as the operator declares. Never trust arbitrary
// X-Forwarded-For values by default, otherwise IP-based rate limits are bypassable.
app.set('trust proxy', TRUST_PROXY);

// 1. Core Middleware & Baseline Security Headers
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: https:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self'"
  ].join('; '));
  if (req.secure) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

// Cross-origin access is denied by default. Deployments that genuinely need a
// browser client on another origin must list it in ALLOWED_ORIGINS.
app.use(cors({
  origin: ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS : false,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'X-CKM-Encryption', 'X-CKM-App-Secret'],
  maxAge: 600
}));
app.use(express.text({ type: ['text/*', 'application/xml', 'text/xml', 'application/soap+xml'] }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 2. Health & Status Probe
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'msuite-handler',
    version: APP_VERSION,
    domain: SERVER_DOMAIN,
    timestamp: new Date().toISOString()
  });
});

// 3. License Guard & IP Protection Middleware
app.use(licenseGateMiddleware);

// 4. Mount Route Engines
app.use(cwmpRouter);
app.use(softphoneProvisionRouter);
app.use(hardwareProvisionRouter);
app.use(firmwareRouter);
app.use(directoryRouter);
app.use(chatFilesRouter);
app.use(clientCommsRouter);
app.use(adminRouter);
app.use(gdprRouter);
app.use(integrationApiRouter);
app.use(apiV2Router);
app.use(internalApiRouter);
app.use(selfServicePinRouter);
app.use(licenseRouter);

// 5. Static Web Admin Portal
const adminStaticPath = path.resolve(__dirname, '../public/admin');
app.use('/admin', express.static(adminStaticPath));
app.get('/admin', (req, res) => {
  res.sendFile(path.resolve(adminStaticPath, 'index.html'));
});

// 5b. Public Customer Self-Service PIN Portal
const pinStaticPath = path.resolve(__dirname, '../public/pin');
app.use('/pin', express.static(pinStaticPath));
app.get('/pin', (req, res) => {
  res.sendFile(path.resolve(pinStaticPath, 'index.html'));
});

// 5c. Softphone Update Manifest Mirror (/updates/merlin-sip/* & /api/updates/*)
const handleUpdateManifest = (req: express.Request, res: express.Response) => {
  const candidatePaths = [
    path.resolve(__dirname, '../../dist/latest.json'),
    path.resolve(__dirname, '../dist/latest.json'),
    path.resolve(process.cwd(), 'dist/latest.json')
  ];
  for (const p of candidatePaths) {
    if (fs.existsSync(p)) {
      res.setHeader('Content-Type', 'application/json');
      return res.sendFile(p);
    }
  }
  res.redirect(302, 'https://updates.chriskendall.media/merlin-sip/latest.json');
};

app.get(['/updates/merlin-sip/latest.json', '/updates/merlin-sip/update.json', '/api/updates/latest.json'], handleUpdateManifest);

// Seamless root redirect to Admin Dashboard
app.get('/', (req, res) => {
  res.redirect(302, '/admin');
});

// Favicon handlers to prevent 404 log noise
app.get('/favicon.ico', (req, res) => {
  const icoPath = path.resolve(adminStaticPath, 'favicon.ico');
  if (fs.existsSync(icoPath)) return res.sendFile(icoPath);
  res.status(204).end();
});

app.get('/favicon.png', (req, res) => {
  const pngPath = path.resolve(adminStaticPath, 'favicon.png');
  if (fs.existsSync(pngPath)) return res.sendFile(pngPath);
  res.status(204).end();
});

// API 404 handler for unknown endpoints
app.use('/api', (req, res) => {
  res.status(404).json({ ok: false, error: `API endpoint ${req.method} ${req.originalUrl} not found` });
});

// Global Error Boundary & Exception Handler
app.use((err: Error & { status?: number }, req: express.Request, res: express.Response, next: express.NextFunction) => {
  console.error('[CKM Handler Internal Error]', err);
  if (res.headersSent) {
    return next(err);
  }
  const status = typeof err.status === 'number' ? err.status : 500;
  res.status(status).json({
    ok: false,
    error: status >= 500 && process.env.NODE_ENV === 'production'
      ? 'Internal Server Error'
      : (err.message || 'Internal Server Error')
  });
});

// 6. Initialize Real-Time Socket.IO Server
const io = initializeSocketService(server);

// 7. Start Automated GDPR Retention Scheduler, Daily WAL Backups & 24h License Guard Daemon
startRetentionScheduler();
startBackupScheduler();
startLicenseGuardDaemon();
reconcileFirmwareStorage();
startPbxSyncDaemon();

if (IS_DEFAULT_SECRET) {
  console.warn('[SECURITY WARNING] Running with default APP_SECRET_KEY. Set DATA_ENCRYPTION_KEY or a unique APP_SECRET_KEY in .env for production hardening.');
}
if (IS_DEFAULT_ADMIN_PASS) {
  console.warn('[SECURITY WARNING] Running with default ADMIN_PASS. Set a strong ADMIN_PASS in .env for production hardening.');
}
if (ALLOWED_ORIGINS.length === 0) {
  console.warn('[SECURITY WARNING] ALLOWED_ORIGINS is not set; cross-origin browser requests are rejected. Set ALLOWED_ORIGINS in .env only if a browser client is hosted on another origin.');
}
if (TRUST_PROXY === false) {
  console.warn('[SECURITY NOTICE] TRUST_PROXY is disabled. If the app runs behind Nginx/Cloudflare, set TRUST_PROXY=1 so client IPs (and IP rate limits) are accurate.');
}

// 8. Start Server Listener
server.listen(PORT, () => {
  console.log(`==============================================================================`);
  console.log(`[CKM Handler] Unified Communications & Provisioning Gateway`);
  console.log(`[Status] Active on port ${PORT} | Domain: https://${SERVER_DOMAIN}`);
  console.log(`[Admin Portal] Access at: http://localhost:${PORT}/admin`);
  console.log(`[Engines Loaded]`);
  console.log(`  - Real-Time Chat & Media Vault (Socket.io + Files)`);
  console.log(`  - Softphone Auto-Provisioning & 10-Min Dynamic Sync`);
  console.log(`  - Physical Handset Provisioning (Yealink / Fanvil / Grandstream)`);
  console.log(`  - Internal Model Firmware Repository (Auto-Download & Option 66 Serving)`);
  console.log(`  - Corporate Directory & Phonebook (XML + JSON)`);
  console.log(`  - GDPR Isolated Storage & Automated Retention Pruner`);
  console.log(`==============================================================================`);
});

// 9. Graceful Shutdown (SIGTERM / SIGINT)
let shuttingDown = false;
function gracefulShutdown(signal: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[CKM Handler] Received ${signal}. Closing background daemons, sockets, and SQLite databases...`);

  stopRetentionScheduler();
  stopBackupScheduler();
  stopLicenseGuardDaemon();
  stopPbxSyncDaemon();

  const forceExitTimer = setTimeout(() => {
    console.warn('[CKM Handler] Graceful shutdown timed out after 8s; forcing exit.');
    process.exit(1);
  }, 8000);
  forceExitTimer.unref();

  try { io.close(); } catch {}
  server.close(() => {
    try { systemDb.close(); } catch {}
    try { vaultDb.close(); } catch {}
    clearTimeout(forceExitTimer);
    console.log('[CKM Handler] Shutdown complete.');
    process.exit(0);
  });
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
