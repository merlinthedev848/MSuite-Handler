import { Server as SocketIOServer, Socket } from 'socket.io';
import { Server as HttpServer } from 'http';
import crypto from 'crypto';
import { APP_SECRET_KEY } from '../config';
import systemDb from '../database/systemDb';
import { VaultStore } from '../database/vaultDb';
import { broadcastDeviceLog } from './telemetryStream';

let activeIo: SocketIOServer | null = null;

function timingSafeMatch(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function isAuthorizedSocketToken(tokenRaw: unknown): boolean {
  const token = typeof tokenRaw === 'string' ? tokenRaw.trim() : '';
  if (!token) return false;
  if (timingSafeMatch(token, APP_SECRET_KEY)) return true;

  try {
    const cfg = systemDb.prepare('SELECT api_key FROM server_config WHERE id = 1').get() as { api_key?: string | null } | undefined;
    if (cfg?.api_key && timingSafeMatch(token, cfg.api_key)) return true;

    const session = systemDb.prepare(`
      SELECT s.token FROM admin_sessions s
      JOIN admin_users u ON s.user_id = u.id
      WHERE s.token = ? AND datetime(s.expires_at) > datetime('now') AND u.is_active = 1
      LIMIT 1
    `).get(token);
    if (session) return true;
  } catch {
    return false;
  }
  return false;
}

export function getSocketStats() {
  return {
    connectedClients: activeIo ? activeIo.engine.clientsCount : 0,
    isOpen: activeIo !== null
  };
}

export function initializeSocketService(httpServer: HttpServer): SocketIOServer {
  const io = new SocketIOServer(httpServer, {
    cors: {
      origin: '*',
      methods: ['GET', 'POST']
    },
    transports: ['websocket', 'polling'],
    pingTimeout: 20000,
    pingInterval: 10000
  });

  activeIo = io;

  // Authentication Middleware (fail closed)
  io.use((socket: Socket, next) => {
    const headerAuth = typeof socket.handshake.headers.authorization === 'string'
      ? socket.handshake.headers.authorization.replace(/^Bearer\s+/i, '').trim()
      : '';
    const token = socket.handshake.auth?.token || socket.handshake.query?.token || socket.handshake.headers['x-api-key'] || headerAuth;
    if (isAuthorizedSocketToken(token)) {
      return next();
    }
    return next(new Error('Unauthorized: Valid API token or session required'));
  });

  io.on('connection', (socket: Socket) => {
    const clientIp = socket.handshake.address || '127.0.0.1';
    console.log(`[Socket.IO] Client connected: ${socket.id}`);
    broadcastDeviceLog('SOCKET', 'INFO', `Softphone client WebSocket connected (ID: ${socket.id}, transport: ${socket.conn.transport.name})`, {
      deviceIdentifier: socket.id,
      ipAddress: clientIp,
      userAgent: socket.handshake.headers['user-agent'] as string
    });

    // Join room for a 1-to-1 or group conversation
    socket.on('join_conversation', (conversationId: string) => {
      const room = `conv_${conversationId}`;
      socket.join(room);
      console.log(`[Socket.IO] Socket ${socket.id} joined room ${room}`);
      broadcastDeviceLog('SOCKET', 'INFO', `Socket ${socket.id} joined conversation room [${conversationId}]`, {
        deviceIdentifier: socket.id,
        ipAddress: clientIp
      });
    });

    // Fetch Decrypted Conversation History (Last 50 messages)
    socket.on('get_history', (payload: { conversationId: string; limit?: number }, callback?: (res: { success: boolean; messages?: unknown[]; error?: string }) => void) => {
      try {
        if (!payload || typeof payload !== 'object' || !payload.conversationId) {
          if (typeof callback === 'function') {
            callback({ success: false, error: 'Invalid history request payload.' });
          }
          return;
        }
        const limit = Math.min(Math.max(1, payload?.limit || 50), 100);
        const messages = VaultStore.getRecentMessages(payload.conversationId, limit);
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

        const { conversationId, senderId, messageType, content, fileName, fileSize, fileId } = payload;

        if (!conversationId || !senderId || !content) {
          if (ackCallback) ackCallback({ success: false, error: 'Missing required message fields.' });
          return;
        }

        // Synchronous SQLite statement execution with AES-256-GCM encryption at rest
        const newRow = VaultStore.insertMessage(
          conversationId,
          senderId,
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
          timestamp: newRow.timestamp
        };

        // Broadcast to all participants in conversation room
        const room = `conv_${conversationId}`;
        io.to(room).emit('receive_message', broadcastPayload);

        broadcastDeviceLog('MESSAGING', 'INFO', `Message sent by ${senderId} in [${conversationId}] (${messageType || 'text'}, ${content.length} chars)`, {
          deviceIdentifier: senderId,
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
        broadcastDeviceLog('MESSAGING', 'ERROR', `Message persistence error for ${payload?.senderId || 'unknown'}: ${err instanceof Error ? err.message : 'Unknown socket error'}`, {
          deviceIdentifier: payload?.senderId,
          ipAddress: clientIp
        });
        if (typeof ackCallback === 'function') {
          ackCallback({ success: false, error: err instanceof Error ? err.message : 'Unknown socket error' });
        }
      }
    });

    // Real-Time Typing Indicator
    socket.on('typing_indicator', (payload: { conversationId: string; senderId: string; isTyping: boolean }) => {
      if (!payload || typeof payload !== 'object' || !payload.conversationId) return;
      const room = `conv_${payload.conversationId}`;
      socket.to(room).emit('user_typing', payload);
    });

    socket.on('disconnect', () => {
      console.log(`[Socket.IO] Client disconnected: ${socket.id}`);
      broadcastDeviceLog('SOCKET', 'INFO', `Softphone client WebSocket disconnected (ID: ${socket.id})`, {
        deviceIdentifier: socket.id,
        ipAddress: socket.handshake.address || '127.0.0.1'
      });
    });
  });

  return io;
}
