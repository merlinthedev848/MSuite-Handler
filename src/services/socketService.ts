import { Server as SocketIOServer, Socket } from 'socket.io';
import { Server as HttpServer } from 'http';
import crypto from 'crypto';
import { APP_SECRET_KEY, ALLOWED_ORIGINS, MSUITE_CLIENT_TOKEN } from '../config';
import systemDb from '../database/systemDb';
import { VaultStore } from '../database/vaultDb';
import { broadcastDeviceLog } from './telemetryStream';
import { decryptSecret } from './credentialCrypto';
import { dispatchWebhookEvent } from './webhookService';
import {
  getPresence,
  setPresence,
  listAllPresences,
  isDirectConversationAuthorized,
  getDirectConversationPeer,
  PresenceState
} from './presenceService';

export interface ActiveSoftphoneClient {
  socketId: string;
  extension: string;
  displayName: string;
  appVersion: string;
  platform: string;
  ip: string;
  transport: string;
  connectedAt: string;
  lastSeenAt: string;
}

let activeIo: SocketIOServer | null = null;
const connectedSoftphones = new Map<string, ActiveSoftphoneClient>();

function safeTokenEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function getActiveExtension(extensionValue: unknown): string | null {
  const ext = String(extensionValue || '').trim();
  if (!/^\d{2,10}$/.test(ext)) return null;
  try {
    const row = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ? AND is_active = 1').get(ext) as { extension: string } | undefined;
    return row?.extension || null;
  } catch {
    return null;
  }
}

export interface NormalizedChatMessagePayload {
  conversationId: string;
  senderId: string;
  messageType: string;
  content: string;
  fileName?: string;
  fileSize?: number;
  fileId?: string;
}

function pickPayloadField(payload: Record<string, unknown>, ...names: string[]): unknown {
  for (const name of names) {
    if (payload[name] !== undefined && payload[name] !== null) return payload[name];
  }
  return undefined;
}

/**
 * MSuite SIP serializes chat payloads in snake_case (`conversation_id`,
 * `sender_id`, `message_type`, `file_name`, `file_size`), while legacy clients
 * use camelCase. Normalize both shapes before validation.
 */
export function normalizeChatMessagePayload(payload: unknown): NormalizedChatMessagePayload {
  const record = payload && typeof payload === 'object' ? payload as Record<string, unknown> : {};
  const rawFileSize = pickPayloadField(record, 'fileSize', 'file_size');
  const parsedFileSize = rawFileSize === undefined || rawFileSize === '' ? undefined : Number(rawFileSize);
  const rawFileName = pickPayloadField(record, 'fileName', 'file_name');
  const rawFileId = pickPayloadField(record, 'fileId', 'file_id');
  const rawMessageType = pickPayloadField(record, 'messageType', 'message_type');
  return {
    conversationId: String(pickPayloadField(record, 'conversationId', 'conversation_id') ?? '').trim(),
    senderId: String(pickPayloadField(record, 'senderId', 'sender_id') ?? '').trim(),
    messageType: String(rawMessageType ?? 'text').trim() || 'text',
    content: String(pickPayloadField(record, 'content') ?? ''),
    fileName: rawFileName === undefined ? undefined : (String(rawFileName).trim() || undefined),
    fileSize: parsedFileSize !== undefined && Number.isFinite(parsedFileSize) ? parsedFileSize : undefined,
    fileId: rawFileId === undefined ? undefined : (String(rawFileId).trim() || undefined)
  };
}

function bindTrustedSocketExtension(socket: Socket, requestedExtension: unknown): { extension: string; newlyBound: boolean } {
  const existing = String(socket.data?.authenticatedExtension || '').trim();
  if (existing) return { extension: existing, newlyBound: false };
  if (!socket.data?.trustedAppClient) return { extension: '', newlyBound: false };
  const ext = getActiveExtension(requestedExtension);
  if (!ext) return { extension: '', newlyBound: false };
  socket.data.authenticatedExtension = ext;
  socket.join(`ext_${ext}`);
  const client = connectedSoftphones.get(socket.id);
  if (client) client.extension = ext;
  emitPresenceSnapshotToSocket(socket, ext);
  return { extension: ext, newlyBound: true };
}

export function getSocketStats() {
  return {
    connectedClients: activeIo ? activeIo.engine.clientsCount : 0,
    activeSoftphones: connectedSoftphones.size,
    isOpen: activeIo !== null
  };
}

export function getActiveSoftphones(): ActiveSoftphoneClient[] {
  return Array.from(connectedSoftphones.values()).sort((a, b) => a.extension.localeCompare(b.extension, undefined, { numeric: true }));
}

export function broadcastToSoftphones(eventName: string, payload: Record<string, unknown>, targetExtension?: string): number {
  if (!activeIo) return 0;
  if (targetExtension) {
    let sent = 0;
    for (const client of connectedSoftphones.values()) {
      if (client.extension === targetExtension) {
        activeIo.to(client.socketId).emit(eventName, payload);
        sent++;
      }
    }
    return sent;
  }
  activeIo.emit(eventName, payload);
  return connectedSoftphones.size;
}

export function emitPresenceChanged(state: PresenceState): void {
  if (!activeIo) return;
  activeIo.emit('presence_changed', state);
}

function emitPresenceSnapshotToSocket(socket: Socket, selfExt: string): void {
  try {
    const activePresences = listAllPresences(true);
    socket.emit('presence_snapshot', { presences: activePresences });
    for (const p of activePresences) {
      if (p.extension !== selfExt) {
        socket.emit('presence_changed', p);
      }
    }
  } catch {}
}

export function initializeSocketService(httpServer: HttpServer): SocketIOServer {
  const io = new SocketIOServer(httpServer, {
    cors: {
      origin: ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS : '*',
      methods: ['GET', 'POST']
    },
    transports: ['websocket', 'polling'],
    pingTimeout: 20000,
    pingInterval: 10000
  });

  activeIo = io;

  // Strict Authentication Middleware (rejects unauthenticated WebSocket connections)
  io.use((socket: Socket, next) => {
    const token = String(socket.handshake.auth?.token || socket.handshake.query?.token || '').trim();
    const ext = String(socket.handshake.auth?.extension || socket.handshake.query?.extension || '').trim();
    const sipPass = String(socket.handshake.auth?.password || '').trim();
    const clientIp = socket.handshake.address || '127.0.0.1';

    // 1. Shared App Secret Key or shipped MSuite SIP client token
    if (token && (safeTokenEqual(token, APP_SECRET_KEY) || safeTokenEqual(token, MSUITE_CLIENT_TOKEN))) {
      socket.data.trustedAppClient = true;
      const activeExt = getActiveExtension(ext);
      if (activeExt) socket.data.authenticatedExtension = activeExt;
      return next();
    }

    // 2. Valid Admin Session Token or Integration API Key
    if (token) {
      try {
        const sess = systemDb.prepare(`
          SELECT s.token FROM admin_sessions s
          JOIN admin_users u ON u.id = s.user_id
          WHERE s.token = ? AND datetime(s.expires_at) > datetime('now') AND u.is_active = 1
        `).get(token);
        if (sess) return next();
        const cfg = systemDb.prepare('SELECT api_key FROM server_config WHERE id = 1').get() as { api_key?: string } | undefined;
        if (cfg?.api_key && safeTokenEqual(token, cfg.api_key)) return next();
      } catch {}
    }

    // 3. Valid Extension + SIP Password credentials
    if (ext && sipPass) {
      try {
        const row = systemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ? AND is_active = 1').get(ext) as { sip_password?: string } | undefined;
        if (row && safeTokenEqual(sipPass, decryptSecret(row.sip_password || ''))) {
          socket.data.authenticatedExtension = ext;
          return next();
        }
      } catch {}
    }

    broadcastDeviceLog('SECURITY', 'WARN', `[Socket.IO] Rejected unauthenticated WebSocket connection from ${clientIp}`, {
      deviceIdentifier: ext || socket.id,
      ipAddress: clientIp
    });
    return next(new Error('Authentication required'));
  });

  io.on('connection', (socket: Socket) => {
    const clientIp = String(socket.handshake.headers['x-forwarded-for'] || socket.handshake.address || '127.0.0.1').split(',')[0].trim();
    const initExt = String(socket.data?.authenticatedExtension || '').trim();
    const initVer = String(socket.handshake.auth?.appVersion || socket.handshake.query?.appVersion || 'Unknown').trim();
    const initPlat = String(socket.handshake.auth?.platform || socket.handshake.headers['user-agent'] || 'MSuite Client').substring(0, 64);
    const nowIso = new Date().toISOString();

    connectedSoftphones.set(socket.id, {
      socketId: socket.id,
      extension: initExt || 'Unbound',
      displayName: String(socket.handshake.auth?.displayName || '').trim(),
      appVersion: initVer,
      platform: initPlat,
      ip: clientIp,
      transport: socket.conn.transport.name,
      connectedAt: nowIso,
      lastSeenAt: nowIso
    });

    console.log(`[Socket.IO] Authenticated client connected: ${socket.id}${initExt ? ` (Ext ${initExt})` : ''}`);
    broadcastDeviceLog('SOCKET', 'INFO', `Softphone client WebSocket connected (ID: ${socket.id}${initExt ? `, Ext ${initExt}` : ''}, transport: ${socket.conn.transport.name})`, {
      deviceIdentifier: initExt ? `Ext ${initExt}` : socket.id,
      ipAddress: clientIp,
      userAgent: socket.handshake.headers['user-agent'] as string
    });

    // Auto-join personal inbox room & push initial live presence snapshot to newly connected softphone
    if (initExt) {
      socket.join(`ext_${initExt}`);
      emitPresenceSnapshotToSocket(socket, initExt);
    }

    // Softphone fleet telemetry registration & heartbeat
    socket.on('register_client', (info: { extension?: string; displayName?: string; appVersion?: string; platform?: string }) => {
      if (!info || typeof info !== 'object') return;
      const requestedExt = String(info.extension || '').trim();
      const wasBound = Boolean(socket.data?.authenticatedExtension);
      const { extension: boundExt, newlyBound } = bindTrustedSocketExtension(socket, requestedExt);

      const existing = connectedSoftphones.get(socket.id);
      if (existing) {
        if (boundExt) existing.extension = boundExt;
        if (info.displayName) existing.displayName = String(info.displayName).trim();
        if (info.appVersion) existing.appVersion = String(info.appVersion).trim();
        if (info.platform) existing.platform = String(info.platform).trim().substring(0, 64);
        existing.lastSeenAt = new Date().toISOString();
      }

      if (!wasBound && newlyBound && boundExt) {
        broadcastDeviceLog('SOCKET', 'INFO', `Softphone client bound to Ext ${boundExt} (${info.displayName || 'MSuite Client'}, v${info.appVersion || 'Unknown'})`, {
          deviceIdentifier: `Ext ${boundExt}`,
          ipAddress: clientIp
        });
      }
    });

    // MSuite SIP client telemetry / diagnostic log ingestion (Live Device Shell)
    const handleClientTelemetry = (payload: { category?: string; level?: string; message?: string; device?: string; metadata?: Record<string, unknown> }) => {
      if (!payload || typeof payload !== 'object' || !payload.message) return;
      const boundExt = String(socket.data?.authenticatedExtension || '').trim();
      const rawCat = String(payload.category || 'SOFTPHONE').toUpperCase();
      const validCats = new Set(['DESKPHONE', 'SOFTPHONE', 'MESSAGING', 'SECURITY', 'SOCKET', 'FIRMWARE', 'ROUTER', 'PBX', 'SYSTEM']);
      const cat = (validCats.has(rawCat) ? rawCat : 'SOFTPHONE') as 'DESKPHONE' | 'SOFTPHONE' | 'MESSAGING' | 'SECURITY' | 'SOCKET' | 'FIRMWARE' | 'ROUTER' | 'PBX' | 'SYSTEM';
      const rawLvl = String(payload.level || 'INFO').toUpperCase();
      const validLvls = new Set(['INFO', 'SUCCESS', 'WARN', 'ERROR']);
      const lvl = (validLvls.has(rawLvl) ? rawLvl : 'INFO') as 'INFO' | 'SUCCESS' | 'WARN' | 'ERROR';
      const msg = String(payload.message).slice(0, 1000);
      broadcastDeviceLog(cat, lvl, `[MSuite Client] ${msg}`, {
        deviceIdentifier: boundExt ? `Ext ${boundExt}` : (payload.device ? String(payload.device).slice(0, 64) : socket.id),
        ipAddress: clientIp,
        metadata: payload.metadata && typeof payload.metadata === 'object' ? payload.metadata : undefined
      });
    };
    socket.on('telemetry:log', handleClientTelemetry);
    socket.on('device:log', handleClientTelemetry);

    // MSuite SIP presence updates are tied to the extension authenticated at connect time.
    socket.on('presence_update', (payload: { status?: unknown; presence?: unknown; note?: unknown; displayName?: unknown }, ack?: (result: { success: boolean; error?: string; state?: PresenceState }) => void) => {
      const extension = String(socket.data?.authenticatedExtension || '').trim();
      if (!extension) {
        if (typeof ack === 'function') ack({ success: false, error: 'Connect with extension and SIP credentials before publishing presence.' });
        return;
      }
      const previous = getPresence(extension);
      const rawStatus = payload?.status ?? payload?.presence;
      const rawNote = payload?.note ?? payload?.displayName ?? '';
      const state = setPresence(extension, rawStatus, rawNote);
      if (!state) {
        if (typeof ack === 'function') ack({ success: false, error: 'Unknown extension or invalid presence status.' });
        return;
      }
      if (previous?.status !== state.status || previous.note !== state.note) io.emit('presence_changed', state);
      if (typeof ack === 'function') ack({ success: true, state });
    });

    // Request current presence snapshot on demand
    socket.on('get_presence', (_payload: unknown, ack?: (result: { success: boolean; presences?: PresenceState[]; error?: string }) => void) => {
      if (!socket.data?.authenticatedExtension) {
        if (typeof ack === 'function') ack({ success: false, error: 'An authenticated extension is required.' });
        return;
      }
      if (typeof ack === 'function') {
        ack({ success: true, presences: listAllPresences(false) });
      }
    });

    // Join room for a 1-to-1 or group conversation (with strict DM participant authorization)
    socket.on('join_conversation', (conversationId: string) => {
      if (typeof conversationId !== 'string' || !conversationId.trim() || conversationId.length > 160) return;
      const boundExt = String(socket.data?.authenticatedExtension || '').trim();
      const cleanConv = conversationId.trim();
      if (!boundExt) {
        // MSuite SIP joins its own extension inbox (and non-DM rooms) before its
        // first message binds the shared client token to an extension. Non-DM
        // rooms are already open to any authenticated extension; DM rooms still
        // require a bound extension.
        if (!socket.data?.trustedAppClient || !isDirectConversationAuthorized(cleanConv, '')) {
          broadcastDeviceLog('SECURITY', 'WARN', `[Socket.IO] Blocked unauthorized conversation join for [${cleanConv}]`, {
            deviceIdentifier: boundExt ? `Ext ${boundExt}` : socket.id,
            ipAddress: clientIp
          });
          if (socket.data?.trustedAppClient) socket.emit('error', { message: 'Not authorized to join this direct conversation.' });
          return;
        }
      } else if (!isDirectConversationAuthorized(cleanConv, boundExt)) {
        broadcastDeviceLog('SECURITY', 'WARN', `[Socket.IO] Blocked unauthorized DM room join by Ext ${boundExt} for [${cleanConv}]`, {
          deviceIdentifier: `Ext ${boundExt}`,
          ipAddress: clientIp
        });
        socket.emit('error', { message: 'Not authorized to join this direct conversation.' });
        return;
      }
      const room = `conv_${cleanConv}`;
      socket.join(room);
      console.log(`[Socket.IO] Socket ${socket.id} joined room ${room}`);
      broadcastDeviceLog('SOCKET', 'INFO', `Socket ${socket.id} joined conversation room [${cleanConv}]`, {
        deviceIdentifier: boundExt ? `Ext ${boundExt}` : socket.id,
        ipAddress: clientIp
      });
    });

    // Fetch Decrypted Conversation History (Last 50 messages, DM-authorized)
    socket.on('get_history', (payload: { conversationId: string; limit?: number }, callback?: (res: { success: boolean; messages?: unknown[]; error?: string }) => void) => {
      try {
        const boundExt = String(socket.data?.authenticatedExtension || '').trim();
        if (!boundExt) {
          if (typeof callback === 'function') callback({ success: false, error: 'An authenticated extension is required.' });
          return;
        }
        if (!payload || typeof payload !== 'object' || !payload.conversationId) {
          if (typeof callback === 'function') {
            callback({ success: false, error: 'Invalid history request payload.' });
          }
          return;
        }
        const cleanConv = String(payload.conversationId).trim();
        if (!isDirectConversationAuthorized(cleanConv, boundExt)) {
          if (typeof callback === 'function') {
            callback({ success: false, error: 'Not authorized to read this direct conversation.' });
          }
          return;
        }
        const limit = Math.min(Math.max(1, payload?.limit || 50), 100);
        const messages = VaultStore.getRecentMessages(cleanConv, limit);
        if (typeof callback === 'function') {
          callback({ success: true, messages });
        }
      } catch (err: unknown) {
        if (typeof callback === 'function') {
          callback({ success: false, error: err instanceof Error ? err.message : 'Unknown socket error' });
        }
      }
    });

    // Real-Time WhatsApp-Speed Message Broadcast & Persistence
    socket.on('send_message', (payload: {
      conversationId: string;
      senderId: string;
      messageType?: string;
      content: string;
      fileName?: string;
      fileSize?: number;
      fileId?: string;
      [key: string]: unknown;
    }, ackCallback?: (response: { success: boolean; id?: number; timestamp?: string; error?: string }) => void) => {
      try {
        if (!payload || typeof payload !== 'object') {
          if (typeof ackCallback === 'function') ackCallback({ success: false, error: 'Invalid payload.' });
          return;
        }

        const message = normalizeChatMessagePayload(payload);
        const { conversationId, messageType, content, fileName, fileSize, fileId } = message;
        let boundExt = socket.data?.authenticatedExtension ? String(socket.data.authenticatedExtension).trim() : '';
        if (!boundExt && socket.data?.trustedAppClient && message.senderId) {
          // MSuite SIP authenticates with the shared client token and carries
          // its own extension in the snake_case sender_id field.
          boundExt = bindTrustedSocketExtension(socket, message.senderId).extension;
        }
        if (!boundExt) {
          if (ackCallback) ackCallback({ success: false, error: 'An authenticated extension is required.' });
          return;
        }
        const effectiveSenderId = boundExt;
        const cleanConv = String(conversationId || '').trim();

        if (!cleanConv || cleanConv.length > 160 || !content || typeof content !== 'string' || content.length > 10000) {
          if (ackCallback) ackCallback({ success: false, error: 'Missing required message fields.' });
          return;
        }
        if (!isDirectConversationAuthorized(cleanConv, effectiveSenderId)) {
          broadcastDeviceLog('SECURITY', 'WARN', `[Socket.IO] Blocked unauthorized DM send by Ext ${effectiveSenderId} to [${cleanConv}]`, {
            deviceIdentifier: `Ext ${effectiveSenderId}`,
            ipAddress: clientIp
          });
          if (ackCallback) ackCallback({ success: false, error: 'Not authorized to send messages to this direct conversation.' });
          return;
        }
        if (fileSize !== undefined && (!Number.isFinite(Number(fileSize)) || Number(fileSize) < 0 || Number(fileSize) > 50 * 1024 * 1024)) {
          if (ackCallback) ackCallback({ success: false, error: 'Invalid attachment size.' });
          return;
        }

        // Synchronous SQLite statement execution with AES-256-GCM encryption at rest
        const newRow = VaultStore.insertMessage(
          cleanConv,
          effectiveSenderId,
          messageType || 'text',
          content,
          fileId ? String(fileId) : undefined,
          fileName ? String(fileName) : undefined,
          fileSize ? Number(fileSize) : undefined
        );

        if (!newRow) {
          if (ackCallback) ackCallback({ success: false, error: 'Database write failed.' });
          return;
        }

        const broadcastPayload = {
          id: newRow.id,
          conversation_id: newRow.conversation_id,
          sender_id: newRow.sender_id,
          message_type: newRow.message_type,
          content: newRow.content,
          file_id: newRow.file_id,
          file_name: newRow.file_name,
          file_size: newRow.file_size,
          file_url: newRow.file_id ? `/files/${newRow.file_id}` : null,
          timestamp: newRow.timestamp
        };

        // Broadcast to conversation room AND peer's personal inbox room (Socket.IO deduplicates automatically)
        const room = `conv_${cleanConv}`;
        // MSuite SIP expects the sender's own echo in the conversation room to
        // confirm delivery; make sure it is joined even if the client skipped it.
        socket.join(room);
        const peerExt = getDirectConversationPeer(cleanConv, effectiveSenderId);
        if (peerExt) {
          io.to(room).to(`ext_${peerExt}`).to(`ext_${effectiveSenderId}`).emit('receive_message', broadcastPayload);
          const peerOnline = Array.from(connectedSoftphones.values()).some((c) => c.extension === peerExt);
          if (!peerOnline) {
            dispatchWebhookEvent('chat.offline_message', {
              conversation_id: cleanConv,
              sender_id: effectiveSenderId,
              recipient_extension: peerExt,
              message_id: newRow.id,
              message_type: newRow.message_type,
              timestamp: newRow.timestamp
            }).catch(() => {});
          }
        } else {
          // MSuite SIP addresses 1-to-1 chats by the recipient's plain extension
          // number; also deliver via that extension's bound inbox room.
          const recipientExt = /^\d{2,10}$/.test(cleanConv) ? getActiveExtension(cleanConv) : null;
          if (recipientExt && recipientExt !== effectiveSenderId) {
            io.to(room).to(`ext_${recipientExt}`).emit('receive_message', broadcastPayload);
          } else {
            io.to(room).emit('receive_message', broadcastPayload);
          }
        }

        broadcastDeviceLog('MESSAGING', 'INFO', `Message sent by ${effectiveSenderId} in [${cleanConv}] (${messageType || 'text'}, ${content.length} chars)`, {
          deviceIdentifier: `Ext ${effectiveSenderId}`,
          ipAddress: clientIp
        });

        // Instant ACK to sender with message ID and server timestamp
        if (typeof ackCallback === 'function') {
          ackCallback({
            success: true,
            id: newRow.id,
            timestamp: newRow.timestamp
          });
        }
      } catch (err: unknown) {
        console.error('[Socket.IO] Error persisting message:', err);
        const effectiveSenderId = String(socket.data?.authenticatedExtension || 'unknown');
        broadcastDeviceLog('MESSAGING', 'ERROR', `Message persistence error for ${effectiveSenderId}: ${err instanceof Error ? err.message : 'Unknown socket error'}`, {
          deviceIdentifier: effectiveSenderId,
          ipAddress: clientIp
        });
        if (typeof ackCallback === 'function') {
          ackCallback({ success: false, error: err instanceof Error ? err.message : 'Unknown socket error' });
        }
      }
    });

    // Real-Time Typing Indicator (DM-authorized + inbox push)
    socket.on('typing_indicator', (payload: Record<string, unknown>) => {
      if (!payload || typeof payload !== 'object') return;
      const rawConv = pickPayloadField(payload, 'conversationId', 'conversation_id');
      const rawSender = pickPayloadField(payload, 'senderId', 'sender_id');
      let boundExt = String(socket.data?.authenticatedExtension || '').trim();
      if (!boundExt && socket.data?.trustedAppClient && rawSender) {
        boundExt = bindTrustedSocketExtension(socket, rawSender).extension;
      }
      if (!boundExt || typeof rawConv !== 'string' || !rawConv.trim() || rawConv.length > 160) return;
      const cleanConv = rawConv.trim();
      if (!isDirectConversationAuthorized(cleanConv, boundExt)) return;
      const room = `conv_${cleanConv}`;
      const peerExt = getDirectConversationPeer(cleanConv, boundExt);
      const isTyping = Boolean(pickPayloadField(payload, 'isTyping', 'is_typing'));
      const typingPayload = { conversationId: cleanConv, senderId: boundExt, isTyping };
      if (peerExt) {
        socket.to(room).to(`ext_${peerExt}`).emit('user_typing', typingPayload);
      } else {
        socket.to(room).emit('user_typing', typingPayload);
      }
    });

    socket.on('disconnect', () => {
      const disconnectedExtension = String(socket.data?.authenticatedExtension || '').trim();
      connectedSoftphones.delete(socket.id);
      if (disconnectedExtension && !Array.from(connectedSoftphones.values()).some((client) => client.extension === disconnectedExtension)) {
        const previous = getPresence(disconnectedExtension);
        const state = setPresence(disconnectedExtension, 'offline');
        if (state && previous?.status !== state.status) io.emit('presence_changed', state);
      }
      console.log(`[Socket.IO] Client disconnected: ${socket.id}`);
      broadcastDeviceLog('SOCKET', 'INFO', `Softphone client WebSocket disconnected (ID: ${socket.id})`, {
        deviceIdentifier: socket.id,
        ipAddress: socket.handshake.address || '127.0.0.1'
      });
    });
  });

  return io;
}
