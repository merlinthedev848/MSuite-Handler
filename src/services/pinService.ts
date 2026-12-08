import systemDb from '../database/systemDb';
import {
  decryptPinCode,
  encryptPinCode,
  generatePinCode,
  hashPinCode,
  isUniqueConstraintError,
  normalizePinCode
} from './pinCrypto';

export interface ActivePinRecord {
  code: string;
  expires_at: string | null;
  created_at?: string;
}

const deleteUnclaimedStmt = systemDb.prepare(
  'DELETE FROM softphone_pins WHERE extension = ? AND claimed = 0'
);

const insertPinStmt = systemDb.prepare(`
  INSERT INTO softphone_pins (code, extension, expires_at, code_enc)
  VALUES (?, ?, ?, ?)
`);

const activePinStmt = systemDb.prepare(`
  SELECT COALESCE(NULLIF(code_enc, ''), code) AS code_enc, expires_at, created_at
  FROM softphone_pins
  WHERE extension = ? AND claimed = 0
    AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))
  ORDER BY datetime(created_at) DESC
  LIMIT 1
`);

const findPinStmt = systemDb.prepare(`
  SELECT COALESCE(NULLIF(code_enc, ''), code) AS code_enc, extension, claimed, expires_at, created_at
  FROM softphone_pins
  WHERE code = ?
`);

const claimPinStmt = systemDb.prepare(
  `UPDATE softphone_pins SET claimed = 1
   WHERE code = ? AND claimed = 0
     AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))`
);

/**
 * Deletes any outstanding unclaimed PIN for an extension and inserts one fresh
 * PIN, all inside a single SQLite transaction. Retries on the (astronomically
 * unlikely) 8-digit primary-key collision without leaving the extension without
 * a PIN.
 */
export const replacePinForExtension = systemDb.transaction(
  (extension: string, expiresAt: string): string => {
    deleteUnclaimedStmt.run(extension);
    for (let attempt = 0; attempt < 8; attempt++) {
      const pin = generatePinCode();
      try {
        insertPinStmt.run(hashPinCode(pin), extension, expiresAt, encryptPinCode(pin));
        return pin;
      } catch (err) {
        if (!isUniqueConstraintError(err)) throw err;
      }
    }
    throw new Error('Unable to allocate a unique provisioning PIN after multiple attempts.');
  }
);

export function revokeUnclaimedPins(extension: string): number {
  return deleteUnclaimedStmt.run(extension).changes;
}

export function expirePin(pin: string): number {
  const hash = hashPinCode(normalizePinCode(pin));
  return systemDb.prepare('DELETE FROM softphone_pins WHERE code = ? AND claimed = 0').run(hash).changes;
}

export function getActivePinForExtension(extension: string): ActivePinRecord | undefined {
  const row = activePinStmt.get(extension) as
    | { code_enc: string; expires_at: string | null; created_at?: string }
    | undefined;
  if (!row) return undefined;
  const code = decryptPinCode(row.code_enc);
  if (!code) return undefined;
  return { code, expires_at: row.expires_at, created_at: row.created_at };
}

export function findPinByPlainCode(code: string):
  | { code: string; extension: string; claimed: number; expires_at: string | null; created_at?: string }
  | undefined {
  const normalized = normalizePinCode(code);
  if (!normalized) return undefined;
  const row = findPinStmt.get(hashPinCode(normalized)) as
    | { code_enc: string; extension: string; claimed: number; expires_at: string | null; created_at?: string }
    | undefined;
  if (!row) return undefined;
  return {
    code: decryptPinCode(row.code_enc),
    extension: row.extension,
    claimed: row.claimed,
    expires_at: row.expires_at,
    created_at: row.created_at
  };
}

export function claimPinByPlainCode(code: string): boolean {
  const normalized = normalizePinCode(code);
  if (!normalized) return false;
  return claimPinStmt.run(hashPinCode(normalized)).changes > 0;
}

export function revokePinByPlainCode(code: string): number {
  const normalized = normalizePinCode(code);
  if (!normalized) return 0;
  return systemDb
    .prepare('DELETE FROM softphone_pins WHERE code = ? AND claimed = 0')
    .run(hashPinCode(normalized)).changes;
}

export function activePinSql(alias = 'p'): string {
  return `(SELECT COALESCE(NULLIF(${alias}.code_enc, ''), ${alias}.code) FROM softphone_pins ${alias}
    WHERE ${alias}.extension = e.extension AND ${alias}.claimed = 0
      AND (${alias}.expires_at IS NULL OR datetime(${alias}.expires_at) > datetime('now'))
    ORDER BY datetime(${alias}.created_at) DESC LIMIT 1)`;
}

export function activePinExpirySql(alias = 'p'): string {
  return `(SELECT ${alias}.expires_at FROM softphone_pins ${alias}
    WHERE ${alias}.extension = e.extension AND ${alias}.claimed = 0
      AND (${alias}.expires_at IS NULL OR datetime(${alias}.expires_at) > datetime('now'))
    ORDER BY datetime(${alias}.created_at) DESC LIMIT 1)`;
}
