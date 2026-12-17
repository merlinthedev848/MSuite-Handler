import fs from 'fs';
import path from 'path';
import systemDb, { logActivity } from '../database/systemDb';
import vaultDb from '../database/vaultDb';
import { openSqliteDatabase } from '../database/sqliteAdapter';
import { BACKUPS_DIR } from '../config';
import { broadcastDeviceLog } from './telemetryStream';

export interface BackupEntry {
  filename: string;
  dbType: 'system' | 'vault';
  sizeBytes: number;
  createdAt: string;
}

const RETENTION_DAYS = 14;
let backupTimer: NodeJS.Timeout | null = null;

function formatTimestamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
}

/**
 * Executes a WAL-safe online SQLite backup of both system.db and comms_vault.db
 * using better-sqlite3's native .backup() API (never corrupts active WAL transactions).
 */
export async function runDatabaseBackup(reason: string = 'scheduled'): Promise<{ ok: boolean; files: string[]; error?: string }> {
  try {
    if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });
    const stamp = formatTimestamp(new Date());
    const sysFile = `system-${stamp}.db`;
    const vaultFile = `vault-${stamp}.db`;
    const sysDest = path.join(BACKUPS_DIR, sysFile);
    const vaultDest = path.join(BACKUPS_DIR, vaultFile);

    await systemDb.backup(sysDest);
    await vaultDb.backup(vaultDest);

    try {
      fs.chmodSync(sysDest, 0o600);
      fs.chmodSync(vaultDest, 0o600);
    } catch {}

    pruneOldBackups();

    logActivity('DB_BACKUP', `SQLite WAL-safe backup completed (${reason}): ${sysFile}, ${vaultFile}`, '127.0.0.1');
    broadcastDeviceLog('SYSTEM', 'SUCCESS', `[Backup] Created encrypted SQLite snapshots: ${sysFile} & ${vaultFile} (${reason})`, {
      deviceIdentifier: 'Database Backup'
    });

    return { ok: true, files: [sysFile, vaultFile] };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error('[BackupService] Backup failed:', msg);
    broadcastDeviceLog('SYSTEM', 'ERROR', `[Backup] Database backup failed: ${msg}`, { deviceIdentifier: 'Database Backup' });
    return { ok: false, files: [], error: msg };
  }
}

export function pruneOldBackups(): number {
  if (!fs.existsSync(BACKUPS_DIR)) return 0;
  const cutoffMs = Date.now() - RETENTION_DAYS * 24 * 3600 * 1000;
  let removed = 0;
  for (const name of fs.readdirSync(BACKUPS_DIR)) {
    if (!name.endsWith('.db')) continue;
    const full = path.join(BACKUPS_DIR, name);
    try {
      const stat = fs.statSync(full);
      if (stat.mtimeMs < cutoffMs) {
        fs.unlinkSync(full);
        removed++;
      }
    } catch {}
  }
  return removed;
}

export function listBackups(): BackupEntry[] {
  if (!fs.existsSync(BACKUPS_DIR)) return [];
  const entries: BackupEntry[] = [];
  for (const name of fs.readdirSync(BACKUPS_DIR)) {
    if (!/^(system|vault)-\d{8}-\d{6}\.db$/.test(name)) continue;
    const full = path.join(BACKUPS_DIR, name);
    try {
      const stat = fs.statSync(full);
      entries.push({
        filename: name,
        dbType: name.startsWith('vault-') ? 'vault' : 'system',
        sizeBytes: stat.size,
        createdAt: stat.mtime.toISOString()
      });
    } catch {}
  }
  return entries.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function resolveBackupPath(filename: string): string | null {
  if (!/^(system|vault)-\d{8}-\d{6}\.db$/.test(filename)) return null;
  const full = path.resolve(BACKUPS_DIR, filename);
  if (!full.startsWith(path.resolve(BACKUPS_DIR))) return null;
  return fs.existsSync(full) ? full : null;
}

export function verifyBackupIntegrity(filename: string): { ok: boolean; integrity: string; sizeBytes: number; error?: string } {
  const resolved = resolveBackupPath(filename);
  if (!resolved) {
    return { ok: false, integrity: 'not_found', sizeBytes: 0, error: 'Backup file not found.' };
  }
  try {
    const stat = fs.statSync(resolved);
    const db = openSqliteDatabase(resolved, { readonly: true });
    try {
      const rows = db.pragma('integrity_check') as Array<{ integrity_check?: string }>;
      const status = String(Array.isArray(rows) ? rows?.[0]?.integrity_check || 'unknown' : 'unknown');
      const ok = status.toLowerCase() === 'ok';
      return { ok, integrity: status, sizeBytes: stat.size };
    } finally {
      db.close();
    }
  } catch (err: unknown) {
    return {
      ok: false,
      integrity: 'error',
      sizeBytes: 0,
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

export function stopBackupScheduler(): void {
  if (backupTimer) {
    clearInterval(backupTimer);
    backupTimer = null;
  }
}

export function startBackupScheduler(): void {
  if (backupTimer) return;
  // Run an initial backup 90 seconds after startup if no backup exists from the last 12 hours
  setTimeout(() => {
    const existing = listBackups();
    const twelveHoursAgo = Date.now() - 12 * 3600 * 1000;
    const hasRecent = existing.some(b => new Date(b.createdAt).getTime() > twelveHoursAgo);
    if (!hasRecent) {
      runDatabaseBackup('startup-daily').catch(() => {});
    }
  }, 90_000).unref();

  // Repeat every 24 hours
  backupTimer = setInterval(() => {
    runDatabaseBackup('daily-cron').catch(() => {});
  }, 24 * 3600 * 1000);
  backupTimer.unref();
}
