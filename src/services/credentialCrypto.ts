import crypto from 'crypto';
import { APP_SECRET_KEY, LEGACY_APP_SECRET_KEY } from '../config';

// ==============================================================================
// CKM Handler Unified Credential Encryption Standard (At-Rest + CKM-ENC-V1)
// ==============================================================================
// 1. At-Rest Storage (system.db):
//    Format: "enc:v1:<iv_base64>:<tag_base64>:<ciphertext_base64>"
//    Cipher: AES-256-GCM (96-bit random IV, 128-bit authentication tag)
//    Key:    HKDF-SHA256(ikm = DATA_ENCRYPTION_KEY || APP_SECRET_KEY,
//                        salt = "ckm-handler-salt-v1",
//                        info = "ckm-handler:at-rest:v1", len = 32)
//
// 2. Client / Development App Transport Envelope ("CKM-ENC-V1"):
//    Cipher: AES-256-GCM (96-bit random IV, 128-bit authentication tag)
//    Key:    SHA-256("CKM-ENC-V1:" + sharedSecret)
//    Format: { version: "CKM-ENC-V1", alg: "AES-256-GCM", kdf: "SHA-256",
//              key_hint: "app_secret_pin" | "app_secret" | "api_key",
//              iv: base64, tag: base64, ciphertext: base64 }
// ==============================================================================

const AT_REST_PREFIX = 'enc:v1:';
const ALGORITHM = 'aes-256-gcm';
const IV_BYTES = 12;
const TAG_BYTES = 16;

const MASTER_SECRET = (process.env.DATA_ENCRYPTION_KEY || '').trim() || APP_SECRET_KEY;

function deriveAtRestKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(secret, 'utf8'),
      Buffer.from('ckm-handler-salt-v1', 'utf8'),
      Buffer.from('ckm-handler:at-rest:v1', 'utf8'),
      32
    )
  );
}

// Derive dedicated 256-bit at-rest key using HKDF-SHA256
const AT_REST_KEY: Buffer = deriveAtRestKey(MASTER_SECRET);

// Existing installations may have data encrypted with a previous key (set
// LEGACY_APP_SECRET_KEY when rotating) or with APP_SECRET_KEY when
// DATA_ENCRYPTION_KEY was added later. Decryption tries these keys in order,
// while all new writes use AT_REST_KEY.
const FALLBACK_AT_REST_KEYS: Buffer[] = [];
for (const secret of [LEGACY_APP_SECRET_KEY, APP_SECRET_KEY]) {
  if (!secret || secret === MASTER_SECRET) continue;
  const key = deriveAtRestKey(secret);
  if (!FALLBACK_AT_REST_KEYS.some(existing => existing.equals(key))) {
    FALLBACK_AT_REST_KEYS.push(key);
  }
}

export interface EncryptedTransportEnvelope {
  version: 'CKM-ENC-V1';
  alg: 'AES-256-GCM';
  kdf: 'SHA-256';
  key_hint: 'app_secret_pin' | 'app_secret' | 'api_key';
  iv: string;
  tag: string;
  ciphertext: string;
}

export function isEncryptedSecret(value: string | null | undefined): boolean {
  return typeof value === 'string' && value.startsWith(AT_REST_PREFIX);
}

export function isWebSha256Hash(value: string | null | undefined): boolean {
  const s = String(value || '').trim();
  return s.length === 64 && /^[a-f0-9]{64}$/i.test(s);
}

/**
 * MSuite SIP explicitly rejects any 64-character hex value as a "web portal
 * hash" before attempting SIP registration. The handler must therefore never
 * store such a value as a provisionable SIP secret and must not return it from
 * provisioning; real plaintext SIP secrets must come from the PBX sync API/AMI.
 */
export function isUsableSipSecret(value: string | null | undefined): boolean {
  const s = String(value ?? '').trim();
  if (!s) return false;
  if (isWebSha256Hash(s)) return false;
  if (/^<.*>$/.test(s)) return false;
  return true;
}

/**
 * Also rejects a PBX placeholder that simply echoes the extension number as
 * the password (e.g. masked/portal values) — not a real SIP credential.
 */
export function isUsableSipSecretForExtension(value: string | null | undefined, extension: string | null | undefined): boolean {
  if (!isUsableSipSecret(value)) return false;
  const ext = String(extension ?? '').trim().toLowerCase();
  if (!ext) return true;
  return String(value ?? '').trim().toLowerCase() !== ext;
}

/**
 * Encrypts a credential string for at-rest storage in system.db.
 * Idempotent: already-encrypted values ("enc:v1:...") are returned unchanged.
 */
export function encryptSecret(plaintext: string | null | undefined): string {
  const raw = String(plaintext ?? '').trim();
  if (!raw) return '';
  if (raw.startsWith(AT_REST_PREFIX)) return raw;

  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, AT_REST_KEY, iv, { authTagLength: TAG_BYTES });
  const encrypted = Buffer.concat([cipher.update(raw, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return `${AT_REST_PREFIX}${iv.toString('base64')}:${tag.toString('base64')}:${encrypted.toString('base64')}`;
}

/**
 * Decrypts an at-rest credential string from system.db.
 * Backwards-compatible: unencrypted legacy values are returned as-is until migrated.
 */
export function decryptSecret(stored: string | null | undefined): string {
  const raw = String(stored ?? '').trim();
  if (!raw) return '';
  if (!raw.startsWith(AT_REST_PREFIX)) return raw;

  const body = raw.slice(AT_REST_PREFIX.length);
  const parts = body.split(':');
  if (parts.length !== 3) return '';

  const iv = Buffer.from(parts[0], 'base64');
  const tag = Buffer.from(parts[1], 'base64');
  const ciphertext = Buffer.from(parts[2], 'base64');

  const attempt = (key: Buffer): string | null => {
    try {
      const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
      decipher.setAuthTag(tag);
      const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      return decrypted.toString('utf8');
    } catch {
      return null;
    }
  };

  const primary = attempt(AT_REST_KEY);
  if (primary !== null) return primary;

  for (const key of FALLBACK_AT_REST_KEYS) {
    const value = attempt(key);
    if (value !== null) return value;
  }

  console.error('[CredentialCrypto] Failed to decrypt at-rest credential (check DATA_ENCRYPTION_KEY / APP_SECRET_KEY, and set LEGACY_APP_SECRET_KEY if this data was encrypted with a previous key).');
  return '';
}

/**
 * Derives a 256-bit transport key for CKM-ENC-V1 cross-platform communication.
 */
export function deriveTransportKey(sharedSecret: string): Buffer {
  return crypto.createHash('sha256').update(`CKM-ENC-V1:${sharedSecret}`, 'utf8').digest();
}

/**
 * Encrypts a JSON-serializable payload into a standardized CKM-ENC-V1 AES-256-GCM envelope
 * for secure exchange with MerlinSIP desktop/mobile and third-party development applications.
 */
export function encryptTransportEnvelope(
  payload: unknown,
  sharedSecret: string,
  keyHint: EncryptedTransportEnvelope['key_hint'] = 'app_secret_pin'
): EncryptedTransportEnvelope {
  const key = deriveTransportKey(sharedSecret);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  const jsonBytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(jsonBytes), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    version: 'CKM-ENC-V1',
    alg: 'AES-256-GCM',
    kdf: 'SHA-256',
    key_hint: keyHint,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
  };
}

/**
 * Decrypts a CKM-ENC-V1 AES-256-GCM envelope back into its original typed JSON object.
 */
export function decryptTransportEnvelope<T = Record<string, unknown>>(
  envelope: EncryptedTransportEnvelope,
  sharedSecret: string
): T {
  if (!envelope || envelope.version !== 'CKM-ENC-V1' || envelope.alg !== 'AES-256-GCM') {
    throw new Error('Unsupported encryption envelope version or algorithm.');
  }
  const key = deriveTransportKey(sharedSecret);
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8')) as T;
}
