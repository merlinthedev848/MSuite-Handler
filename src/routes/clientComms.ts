import { Router, Request, Response } from 'express';
import vaultDb, { VaultStore } from '../database/vaultDb';
import { broadcastDeviceLog } from '../services/telemetryStream';
import {
  listAllPresences,
  getPresence,
  setPresence,
  isDirectConversationAuthorized
} from '../services/presenceService';
import { emitPresenceChanged } from '../services/socketService';
import { chatFileAuth } from './chatFiles';

interface CommsAuthRequest extends Request {
  authenticatedExtension?: string;
  isPrivilegedClient?: boolean;
}

const router = Router();

// 1. Live Presence Snapshot (REST for MSuite-SIP / Mac / Android)
router.get('/api/v1/presence', chatFileAuth, (req: Request, res: Response) => {
  const onlyActive = String(req.query.active || '').toLowerCase() === 'true';
  const extFilter = String(req.query.extension || '').trim();
  if (extFilter) {
    const state = getPresence(extFilter);
    return res.json({ ok: true, presence: state });
  }
  const presences = listAllPresences(onlyActive);
  return res.json({ ok: true, count: presences.length, presences });
});

// 2. Update Presence via REST (broadcasts Socket.IO presence_changed + webhook)
router.post('/api/v1/presence', chatFileAuth, (req: Request, res: Response) => {
  const authReq = req as CommsAuthRequest;
  const requestedExt = String(req.body?.extension || '').trim();
  const targetExt = (!authReq.isPrivilegedClient && authReq.authenticatedExtension)
    ? authReq.authenticatedExtension
    : (requestedExt || authReq.authenticatedExtension || '');

  if (!targetExt) {
    return res.status(400).json({ ok: false, error: 'Extension is required.' });
  }

  const rawStatus = req.body?.status ?? req.body?.presence;
  const rawNote = req.body?.note ?? req.body?.displayName ?? '';
  const previous = getPresence(targetExt);
  const state = setPresence(targetExt, rawStatus, rawNote);
  if (!state) {
    return res.status(400).json({ ok: false, error: 'Unknown extension or invalid presence status.' });
  }
  if (previous?.status !== state.status || previous.note !== state.note) {
    emitPresenceChanged(state);
  }
  return res.json({ ok: true, presence: state });
});

// 3. REST Chat Conversations List for an Extension
router.get('/api/v1/chat/conversations', chatFileAuth, (req: Request, res: Response) => {
  const authReq = req as CommsAuthRequest;
  const ext = (!authReq.isPrivilegedClient && authReq.authenticatedExtension)
    ? authReq.authenticatedExtension
    : String(req.query.extension || authReq.authenticatedExtension || '').trim();

  if (!ext || !/^\d{2,10}$/.test(ext)) {
    return res.status(400).json({ ok: false, error: 'Valid extension parameter is required.' });
  }

  const rows = vaultDb.prepare(`
    SELECT conversation_id, MAX(id) AS last_message_id, MAX(timestamp) AS last_message_at, COUNT(*) AS message_count
    FROM messages
    WHERE sender_id = ?
       OR conversation_id LIKE ?
       OR conversation_id LIKE ?
    GROUP BY conversation_id
    ORDER BY last_message_id DESC
    LIMIT 100
  `).all(ext, `dm_${ext}_%`, `dm_%_${ext}`) as Array<{
    conversation_id: string;
    last_message_id: number;
    last_message_at: string;
    message_count: number;
  }>;

  const authorized = rows.filter(r => isDirectConversationAuthorized(r.conversation_id, ext));
  return res.json({ ok: true, count: authorized.length, conversations: authorized });
});

// 4. REST Chat History (DM-Authorized)
router.get('/api/v1/chat/history/:conversationId', chatFileAuth, (req: Request, res: Response) => {
  const authReq = req as CommsAuthRequest;
  const conversationId = String(req.params.conversationId || '').trim();
  if (!conversationId || conversationId.length > 160) {
    return res.status(400).json({ ok: false, error: 'Invalid conversationId.' });
  }
  if (!authReq.isPrivilegedClient && authReq.authenticatedExtension) {
    if (!isDirectConversationAuthorized(conversationId, authReq.authenticatedExtension)) {
      return res.status(403).json({ ok: false, error: 'Not authorized to read this direct conversation.' });
    }
  }
  const limit = Math.min(Math.max(1, parseInt(String(req.query.limit || '50'), 10) || 50), 100);
  const messages = VaultStore.getRecentMessages(conversationId, limit);
  return res.json({ ok: true, conversationId, count: messages.length, messages });
});

// 5. Softphone Client Telemetry Ingest (matches MSuite-SIP ChatConnectorService.SendTelemetryLogAsync)
const handleClientTelemetryPost = (req: Request, res: Response) => {
  const authReq = req as CommsAuthRequest;
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const message = String(body.message || '').trim();
  if (!message) {
    return res.status(400).json({ ok: false, error: 'Telemetry message is required.' });
  }

  const rawCat = String(body.category || 'SOFTPHONE').toUpperCase();
  const validCats = new Set(['DESKPHONE', 'SOFTPHONE', 'MESSAGING', 'SECURITY', 'SOCKET', 'FIRMWARE', 'ROUTER', 'PBX', 'SYSTEM']);
  const category = (validCats.has(rawCat) ? rawCat : 'SOFTPHONE') as 'DESKPHONE' | 'SOFTPHONE' | 'MESSAGING' | 'SECURITY' | 'SOCKET' | 'FIRMWARE' | 'ROUTER' | 'PBX' | 'SYSTEM';

  const rawLvl = String(body.level || 'INFO').toUpperCase();
  const validLvls = new Set(['INFO', 'SUCCESS', 'WARN', 'ERROR']);
  const level = (validLvls.has(rawLvl) ? rawLvl : 'INFO') as 'INFO' | 'SUCCESS' | 'WARN' | 'ERROR';

  const deviceId = authReq.authenticatedExtension
    ? `Ext ${authReq.authenticatedExtension}`
    : String(body.device || 'MSuite Client').slice(0, 64);

  broadcastDeviceLog(category, level, `[MSuite Client] ${message.slice(0, 1000)}`, {
    deviceIdentifier: deviceId,
    ipAddress: String(req.ip || req.socket.remoteAddress || '127.0.0.1'),
    userAgent: req.headers['user-agent'] as string,
    metadata: body.metadata && typeof body.metadata === 'object' ? body.metadata : undefined
  });

  return res.status(202).json({ ok: true, accepted: true });
};

router.post('/api/v1/telemetry', chatFileAuth, handleClientTelemetryPost);
router.post('/api/v1/logs', chatFileAuth, handleClientTelemetryPost);
router.post('/telemetry/log', chatFileAuth, handleClientTelemetryPost);

export default router;
