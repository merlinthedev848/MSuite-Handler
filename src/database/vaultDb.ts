import { MessageRow } from '../types/models';
import { openSqliteDatabase } from './sqliteAdapter';
import fs from 'fs';
import { VAULT_DB_PATH } from '../config';
import { encryptVaultText, decryptVaultText } from './cryptoVault';

const vaultDb = openSqliteDatabase(VAULT_DB_PATH);

// ==============================================================================
// High-Speed Engine & Security Tuning
// ==============================================================================
// 1. WAL Mode: Concurrent non-blocking reads & writes
vaultDb.pragma('journal_mode = WAL');

// 2. Synchronous Normal: In WAL mode, provides 50x write acceleration with full crash safety
vaultDb.pragma('synchronous = NORMAL');

// 3. Memory-Mapped I/O: 16MB mmap (bounded RSS on VPS)
vaultDb.pragma('mmap_size = 16777216');

// 4. Bounded 8MB In-Memory Page Cache
vaultDb.pragma('cache_size = -8000');

// 5. Periodic WAL auto-checkpoint
vaultDb.pragma('wal_autocheckpoint = 1000');

// 5. In-Memory Sorting & Temp Tables
vaultDb.pragma('temp_store = MEMORY');

// 6. Automatic Lock Contention Backoff (5 seconds)
vaultDb.pragma('busy_timeout = 5000');

// 7. Secure Deletion (GDPR Compliance): Overwrites freed disk pages with zeroes
vaultDb.pragma('secure_delete = ON');

// Restrict filesystem permissions (Read/Write owner only)
try {
  if (fs.existsSync(VAULT_DB_PATH)) {
    fs.chmodSync(VAULT_DB_PATH, 0o600);
  }
} catch {
  // ignore on non-POSIX / Windows dev
}

// ==============================================================================
// GDPR Communications Vault Tables (PII Protected)
// ==============================================================================
vaultDb.exec(`
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    message_type TEXT DEFAULT 'text',
    content TEXT NOT NULL, -- Stored as AES-256-GCM authenticated ciphertext
    file_id TEXT,
    file_name TEXT,
    file_size INTEGER,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_vault_messages_conversation 
    ON messages (conversation_id, id DESC);
  CREATE INDEX IF NOT EXISTS idx_vault_messages_sender 
    ON messages (sender_id);
  CREATE INDEX IF NOT EXISTS idx_vault_messages_timestamp
    ON messages (timestamp);

  CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    extension TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT,
    department TEXT,
    mobile TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS media_vault_files (
    file_id TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    stored_path TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    conversation_id TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_vault_media_uploaded_by 
    ON media_vault_files (uploaded_by);
  CREATE INDEX IF NOT EXISTS idx_vault_media_created
    ON media_vault_files (created_at);

  CREATE TABLE IF NOT EXISTS gdpr_retention_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    chat_retention_days INTEGER DEFAULT 90,
    media_retention_days INTEGER DEFAULT 90,
    auto_prune_enabled INTEGER DEFAULT 1,
    last_pruned_at DATETIME
  );

  CREATE TABLE IF NOT EXISTS gdpr_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_type TEXT NOT NULL,
    target_extension TEXT NOT NULL,
    details TEXT,
    certificate_hash TEXT NOT NULL,
    executed_by TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

// Seed default retention policy
const checkPolicy = vaultDb.prepare('SELECT id FROM gdpr_retention_policy WHERE id = 1').get();
if (!checkPolicy) {
  vaultDb.prepare(`
    INSERT INTO gdpr_retention_policy (id, chat_retention_days, media_retention_days, auto_prune_enabled)
    VALUES (1, 90, 90, 1)
  `).run();
}

// Pre-compiled high-speed statements (prepared once, executed repeatedly at C-speed)
const insertMessageStmt = vaultDb.prepare(`
  INSERT INTO messages (conversation_id, sender_id, message_type, content, file_id, file_name, file_size)
  VALUES (?, ?, ?, ?, ?, ?, ?)
`);

const getMessageByIdStmt = vaultDb.prepare(`
  SELECT * FROM messages WHERE id = ?
`);

const getRecentMessagesStmt = vaultDb.prepare(`
  SELECT * FROM messages 
  WHERE conversation_id = ? 
  ORDER BY id DESC LIMIT ?
`);

// Helper methods for transparent AES-256-GCM encryption/decryption
export const VaultStore = {
  insertMessage: (conversationId: string, senderId: string, messageType: string, content: string, fileId?: string, fileName?: string, fileSize?: number) => {
    // Encrypt content at rest using AES-256-GCM
    const encryptedContent = encryptVaultText(content);
    
    const info = insertMessageStmt.run(conversationId, senderId, messageType || 'text', encryptedContent, fileId || null, fileName || null, fileSize || null);
    
    const row = getMessageByIdStmt.get(info.lastInsertRowid) as MessageRow | undefined;
    if (row) {
      row.content = content;
    }
    return row;
  },

  getRecentMessages: (conversationId: string, limit = 50) => {
    const rows = getRecentMessagesStmt.all(conversationId, limit) as MessageRow[];

    // Decrypt content transparently
    return rows.map(r => ({
      ...r,
      content: decryptVaultText(r.content)
    })).reverse();
  }
};

export default vaultDb;
