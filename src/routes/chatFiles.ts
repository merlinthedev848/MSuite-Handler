import { Router, Request, Response, NextFunction } from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { UPLOADS_DIR, APP_SECRET_KEY, MSUITE_CLIENT_TOKEN } from '../config';
import systemDb from '../database/systemDb';
import vaultDb from '../database/vaultDb';
import { MediaVaultFileRow } from '../types/models';
import { broadcastDeviceLog } from '../services/telemetryStream';
import { decryptSecret } from '../services/credentialCrypto';
import { isDirectConversationAuthorized } from '../services/presenceService';

interface ChatAuthRequest extends Request {
  authenticatedExtension?: string;
  isPrivilegedClient?: boolean;
}

const router = Router();

function safeEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

/**
 * Authenticates chat media upload/download requests using any valid MSuite credential:
 *   1. Authorization: Basic <extension>:<sip_password>
 *   2. Authorization: Bearer <admin_session_token | api_key | APP_SECRET_KEY | MSuite SIP client token>
 *   3. X-API-Key / X-CKM-App-Secret header
 */
export function chatFileAuth(req: Request, res: Response, next: NextFunction) {
  const authReq = req as ChatAuthRequest;
  const authHeader = String(req.headers.authorization || '');
  const apiKeyHeader = String(req.headers['x-api-key'] || '').trim();
  const appSecretHeader = String(req.headers['x-ckm-app-secret'] || '').trim();
  const headerExt = String(req.headers['x-msuite-extension'] || req.query.extension || '').trim();

  if (appSecretHeader && (safeEqual(appSecretHeader, APP_SECRET_KEY) || safeEqual(appSecretHeader, MSUITE_CLIENT_TOKEN))) {
    authReq.isPrivilegedClient = true;
    if (headerExt && /^\d{2,10}$/.test(headerExt)) authReq.authenticatedExtension = headerExt;
    return next();
  }

  const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
  const token = bearerMatch ? bearerMatch[1].trim() : apiKeyHeader;
  if (token) {
    if (safeEqual(token, APP_SECRET_KEY) || safeEqual(token, MSUITE_CLIENT_TOKEN)) {
      authReq.isPrivilegedClient = true;
      if (headerExt && /^\d{2,10}$/.test(headerExt)) authReq.authenticatedExtension = headerExt;
      return next();
    }
    try {
      const session = systemDb.prepare("SELECT token FROM admin_sessions WHERE token = ? AND datetime(expires_at) > datetime('now')").get(token);
      if (session) {
        authReq.isPrivilegedClient = true;
        return next();
      }
      const cfg = systemDb.prepare('SELECT api_key FROM server_config WHERE id = 1').get() as { api_key?: string } | undefined;
      if (cfg?.api_key && safeEqual(token, cfg.api_key)) {
        authReq.isPrivilegedClient = true;
        return next();
      }
    } catch {}
  }

  const basicMatch = authHeader.match(/^Basic\s+(.+)$/i);
  if (basicMatch) {
    try {
      const decoded = Buffer.from(basicMatch[1], 'base64').toString('utf-8');
      const sep = decoded.indexOf(':');
      if (sep > 0) {
        const user = decoded.slice(0, sep);
        const pass = decoded.slice(sep + 1);
        const row = systemDb.prepare('SELECT extension, sip_password FROM extensions WHERE (sip_username = ? OR extension = ?) AND is_active = 1 LIMIT 1').get(user, user) as { extension: string; sip_password: string } | undefined;
        if (row && safeEqual(pass, decryptSecret(row.sip_password || ''))) {
          authReq.authenticatedExtension = row.extension;
          return next();
        }
      }
    } catch {}
  }

  return res.status(401).json({ success: false, error: 'Authentication required for media vault access.' });
}

// Block dangerous executable, script, and active web content extensions from VoIP media vault
const BLOCKED_EXTENSIONS = new Set([
  '.exe', '.bat', '.cmd', '.sh', '.php', '.phtml', '.dll', '.so', '.vbs', '.com',
  '.ps1', '.psm1', '.js', '.mjs', '.cjs', '.jar', '.scr', '.msi', '.msp', '.reg',
  '.hta', '.cpl', '.wsf', '.wsh', '.inf', '.py', '.rb',
  '.html', '.htm', '.xhtml', '.svg', '.xml', '.swf'
]);

// Configure Multer for encrypted / obfuscated vault storage
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, UPLOADS_DIR);
  },
  filename: (req, file, cb) => {
    const id = crypto.randomUUID();
    const ext = path.extname(file.originalname).toLowerCase();
    if (BLOCKED_EXTENSIONS.has(ext)) {
      broadcastDeviceLog('SECURITY', 'ERROR', `Blocked malicious/unauthorized script or executable file upload attempt: ${ext}`, {
        ipAddress: req.ip
      });
      return cb(new Error(`File type "${ext}" is prohibited for security.`), '');
    }
    cb(null, `${id}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 } // 50MB max file size
});

// 1. File / Voice Note / Recording Upload
router.post('/files/upload', chatFileAuth, (req: Request, res: Response, next: NextFunction) => {
  upload.single('file')(req, res, (err: unknown) => {
    if (err) {
      if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ success: false, error: 'File exceeds the 50 MB maximum upload size.' });
      }
      const message = err instanceof Error ? err.message : 'File upload rejected.';
      return res.status(400).json({ success: false, error: message });
    }
    return next();
  });
}, (req: Request, res: Response) => {
  const authReq = req as ChatAuthRequest;
  if (!req.file) {
    return res.status(400).json({ success: false, error: 'No file was uploaded.' });
  }

  const fileId = path.parse(req.file.filename).name;
  const originalName = req.file.originalname || 'attachment.dat';
  const mimeType = req.file.mimetype || 'application/octet-stream';
  const fileSize = req.file.size;
  const storedPath = req.file.path;
  const conversationId = String(req.body.conversationId || '').trim().slice(0, 160);

  // Bind uploader identity to authenticated extension when using Basic auth
  const uploadedBy = (!authReq.isPrivilegedClient && authReq.authenticatedExtension)
    ? authReq.authenticatedExtension
    : String(req.body.senderId || req.body.extension || authReq.authenticatedExtension || 'anonymous').trim().slice(0, 64);

  if (!authReq.isPrivilegedClient && authReq.authenticatedExtension && conversationId && !isDirectConversationAuthorized(conversationId, authReq.authenticatedExtension)) {
    try { fs.unlinkSync(storedPath); } catch {}
    return res.status(403).json({ success: false, error: 'Not authorized to upload files to this direct conversation.' });
  }

  // Log in GDPR Communications Vault
  vaultDb.prepare(`
    INSERT INTO media_vault_files (file_id, original_name, mime_type, file_size, stored_path, uploaded_by, conversation_id)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(fileId, originalName, mimeType, fileSize, storedPath, uploadedBy, conversationId);

  broadcastDeviceLog('MESSAGING', 'SUCCESS', `File uploaded to vault: ${originalName} (${(fileSize / 1024).toFixed(1)} KB) by ${uploadedBy} in [${conversationId}]`, {
    deviceIdentifier: uploadedBy,
    ipAddress: req.ip
  });

  return res.json({
    success: true,
    fileId,
    fileName: originalName,
    fileSize,
    mimeType,
    url: `/files/${fileId}`
  });
});

// 2. File Download / Media Streaming
router.get('/files/:fileId', chatFileAuth, (req: Request, res: Response) => {
  const authReq = req as ChatAuthRequest;
  const fileId = String(req.params.fileId || '');
  if (!/^[a-zA-Z0-9_-]+$/.test(fileId)) {
    return res.status(400).json({ success: false, error: 'Invalid file ID format.' });
  }

  const record = vaultDb.prepare(`
    SELECT file_id, original_name, mime_type, file_size, stored_path, uploaded_by, conversation_id
    FROM media_vault_files
    WHERE file_id = ?
  `).get(fileId) as MediaVaultFileRow | undefined;

  if (!record || !fs.existsSync(record.stored_path)) {
    return res.status(404).json({ success: false, error: 'File not found or has expired.' });
  }

  if (!authReq.isPrivilegedClient && authReq.authenticatedExtension && record.conversation_id) {
    if (!isDirectConversationAuthorized(record.conversation_id, authReq.authenticatedExtension)) {
      return res.status(403).json({ success: false, error: 'Not authorized to download files from this direct conversation.' });
    }
  }

  res.setHeader('Content-Type', record.mime_type || 'application/octet-stream');
  res.setHeader('Content-Length', record.file_size);
  res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(record.original_name)}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, no-store');

  broadcastDeviceLog('MESSAGING', 'INFO', `Vault media file downloaded: ${record.original_name} (${(record.file_size / 1024).toFixed(1)} KB)`, {
    ipAddress: req.ip
  });

  const stream = fs.createReadStream(record.stored_path);
  stream.on('error', () => {
    if (!res.headersSent) {
      res.status(500).json({ success: false, error: 'Failed to read media file.' });
    }
  });

  // Release file handle immediately if client closes connection prematurely
  res.on('close', () => {
    stream.destroy();
  });

  return stream.pipe(res);
});

export default router;
