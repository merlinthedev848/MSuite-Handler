import systemDb from '../database/systemDb';
import { dispatchWebhookEvent } from './webhookService';

export type PresenceStatus = 'available' | 'busy' | 'away' | 'dnd' | 'ringing' | 'offline';

export interface PresenceState {
  extension: string;
  status: PresenceStatus;
  note: string;
  updatedAt: string;
}

const ALLOWED_STATUSES = new Set<PresenceStatus>(['available', 'busy', 'away', 'dnd', 'ringing', 'offline']);

systemDb.exec(`
  CREATE TABLE IF NOT EXISTS extension_presence (
    extension TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
  )
`);

export function normalizePresenceStatus(statusValue: unknown): PresenceStatus | null {
  const raw = String(statusValue || '').trim().toLowerCase();
  switch (raw) {
    case 'available':
    case 'online':
    case 'ready':
      return 'available';
    case 'busy':
    case 'in a call':
    case 'on a call':
      return 'busy';
    case 'ringing':
      return 'ringing';
    case 'away':
    case 'appear away':
    case 'idle':
      return 'away';
    case 'dnd':
    case 'do not disturb':
    case 'busyhere':
      return 'dnd';
    case 'offline':
    case 'appear offline':
      return 'offline';
    default:
      return ALLOWED_STATUSES.has(raw as PresenceStatus) ? (raw as PresenceStatus) : null;
  }
}

export function setPresence(extensionValue: string, statusValue: unknown, noteValue: unknown = ''): PresenceState | null {
  const extension = String(extensionValue || '').trim();
  const status = normalizePresenceStatus(statusValue);
  if (!/^\d{2,10}$/.test(extension) || !status) return null;

  const user = systemDb.prepare('SELECT extension FROM extensions WHERE extension = ? AND is_active = 1').get(extension);
  if (!user) return null;

  const note = String(noteValue || '').trim().slice(0, 160);
  const updatedAt = new Date().toISOString();
  const previous = systemDb.prepare('SELECT status, note FROM extension_presence WHERE extension = ?').get(extension) as { status: string; note: string } | undefined;
  if (previous?.status === status && previous.note === note) {
    const existingRow = systemDb.prepare('SELECT updated_at FROM extension_presence WHERE extension = ?').get(extension) as { updated_at?: string } | undefined;
    return { extension, status, note, updatedAt: existingRow?.updated_at || updatedAt };
  }

  systemDb.prepare(`
    INSERT INTO extension_presence (extension, status, note, updated_at) VALUES (?, ?, ?, ?)
    ON CONFLICT(extension) DO UPDATE SET status = excluded.status, note = excluded.note, updated_at = excluded.updated_at
  `).run(extension, status, note, updatedAt);

  const state: PresenceState = { extension, status, note, updatedAt };
  dispatchWebhookEvent('presence.changed', state as unknown as Record<string, unknown>).catch((err) => {
    console.error('[Presence] Webhook dispatch failed:', err instanceof Error ? err.message : String(err));
  });
  return state;
}

export function getPresence(extension: string): PresenceState | null {
  return (systemDb.prepare('SELECT extension, status, note, updated_at AS updatedAt FROM extension_presence WHERE extension = ?').get(extension) as PresenceState | undefined) || null;
}

export function listAllPresences(onlyActive = false): PresenceState[] {
  const sql = onlyActive
    ? "SELECT extension, status, note, updated_at AS updatedAt FROM extension_presence WHERE status != 'offline' ORDER BY CAST(extension AS INTEGER) ASC, extension ASC"
    : 'SELECT extension, status, note, updated_at AS updatedAt FROM extension_presence ORDER BY CAST(extension AS INTEGER) ASC, extension ASC';
  return systemDb.prepare(sql).all() as PresenceState[];
}

export function getPresenceMap(): Map<string, PresenceState> {
  const map = new Map<string, PresenceState>();
  for (const row of listAllPresences(false)) {
    map.set(row.extension, row);
  }
  return map;
}

/**
 * Parses a canonical symmetric MSuite DM conversation ID (`dm_<extA>_<extB>`).
 * Returns the two participant extensions if it is a DM room, or null for non-DM/group rooms.
 */
export function parseDirectConversationParticipants(conversationId: string): [string, string] | null {
  const trimmed = String(conversationId || '').trim();
  const m = /^dm_([a-zA-Z0-9_-]+)_([a-zA-Z0-9_-]+)$/i.exec(trimmed);
  if (!m) return null;
  return [m[1], m[2]];
}

/**
 * Enforces that a DM room (`dm_<extA>_<extB>`) can only be accessed by `extA` or `extB`.
 * Non-DM rooms (e.g. group/channel rooms) remain accessible to authenticated extensions.
 */
export function isDirectConversationAuthorized(conversationId: string, extension: string): boolean {
  const participants = parseDirectConversationParticipants(conversationId);
  if (!participants) return true;
  const ext = String(extension || '').trim().toLowerCase();
  if (!ext) return false;
  return participants[0].toLowerCase() === ext || participants[1].toLowerCase() === ext;
}

/**
 * Returns the peer extension in a DM conversation relative to `selfExtension`, or null.
 */
export function getDirectConversationPeer(conversationId: string, selfExtension: string): string | null {
  const participants = parseDirectConversationParticipants(conversationId);
  if (!participants) return null;
  const self = String(selfExtension || '').trim().toLowerCase();
  if (participants[0].toLowerCase() === self) return participants[1];
  if (participants[1].toLowerCase() === self) return participants[0];
  return null;
}
