import { Router, Request, Response } from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { UPLOADS_DIR } from '../config';
import vaultDb from '../database/vaultDb';
import { MediaVaultFileRow } from '../types/models';
import { broadcastDeviceLog } from '../services/telemetryStream';

const router = Router();

// Block dangerous executable and active-markup extensions from VoIP media vault
const BLOCKED_EXTENSIONS = new Set([
  '.exe', '.bat', '.cmd', '.sh', '.php', '.phtml', '.dll', '.so', '.vbs', '.com',
  '.ps1', '.psm1', '.js', '.mjs', '.cjs', '.jar', '.scr', '.msi', '.msp', '.reg',
  '.hta', '.cpl', '.wsf', '.wsh', '.inf', '.py', '.rb',
  '.svg', '.svgz', '.html', '.htm', '.xhtml', '.xml', '.mhtml', '.swf'
]);

// Configure Multer for encrypted / obfuscated vault storage
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, UPLOADS_DIR);
  },
  filename: (req, file, cb) => {
    // Cryptographically secure UUID-style filename: e.g. "a1b2c3d4-e5f6-7890-..."
    const id = crypto.randomUUID();
    const ext = path.extname(file.originalname).toLowerCase();
    if (BLOCKED_EXTENSIONS.has(ext)) {
      broadcastDeviceLog('SECURITY', 'ERROR', `Blocked malicious/unauthorized script or executable file upload attempt: ${ext}`, {
        ipAddress: req.ip
      });
      return cb(new Error('Executable and script file uploads are prohibited for security.'), '');
    }
    cb(null, `${id}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 50 * 1024 * 1024 } // 50MB max file size
});

// 1. File / Voice Note / Recording Upload
router.post('/files/upload', upload.single('file'), (req: Request, res: Response) => {
  if (!req.file) {
    return res.status(400).json({ success: false, error: 'No file was uploaded.' });
  }

  const fileId = path.parse(req.file.filename).name;
  const originalName = req.file.originalname || 'attachment.dat';
  const mimeType = req.file.mimetype || 'application/octet-stream';
  const fileSize = req.file.size;
  const storedPath = req.file.path;
  const uploadedBy = String(req.body.senderId || req.body.extension || 'anonymous');
  const conversationId = String(req.body.conversationId || '');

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
router.get('/files/:fileId', (req: Request, res: Response) => {
  const fileId = req.params.fileId;
  if (!/^[a-zA-Z0-9_-]+$/.test(fileId)) {
    return res.status(400).json({ success: false, error: 'Invalid file ID format.' });
  }

  const record = vaultDb.prepare(`
    SELECT file_id, original_name, mime_type, file_size, stored_path
    FROM media_vault_files
    WHERE file_id = ?
  `).get(fileId) as MediaVaultFileRow | undefined;

  if (!record) {
    return res.status(404).json({ success: false, error: 'File not found or has expired.' });
  }

  const resolvedUploadsRoot = path.resolve(UPLOADS_DIR);
  const resolvedStoredPath = path.resolve(record.stored_path);
  if (!resolvedStoredPath.startsWith(resolvedUploadsRoot + path.sep) || !fs.existsSync(resolvedStoredPath)) {
    return res.status(404).json({ success: false, error: 'File not found or has expired.' });
  }

  const rawMime = String(record.mime_type || 'application/octet-stream').toLowerCase();
  const isUnsafeActiveMime = /(html|xml|svg|javascript|ecmascript)/i.test(rawMime);
  const safeContentType = isUnsafeActiveMime ? 'application/octet-stream' : rawMime;
  const disposition = isUnsafeActiveMime ? 'attachment' : 'inline';

  res.setHeader('Content-Type', safeContentType);
  res.setHeader('Content-Length', record.file_size);
  res.setHeader('Content-Disposition', `${disposition}; filename="${encodeURIComponent(record.original_name)}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Cache-Control', 'private, no-store');

  broadcastDeviceLog('MESSAGING', 'INFO', `Vault media file downloaded: ${record.original_name} (${(record.file_size / 1024).toFixed(1)} KB)`, {
    ipAddress: req.ip
  });

  const stream = fs.createReadStream(resolvedStoredPath);
  stream.on('error', (err) => {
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
