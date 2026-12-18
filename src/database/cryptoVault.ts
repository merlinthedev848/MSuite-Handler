import crypto from 'crypto';
import { APP_SECRET_KEY, LEGACY_APP_SECRET_KEY } from '../config';

// Derive a 256-bit AES encryption key using SHA-256 over APP_SECRET_KEY
const VAULT_KEY = crypto.createHash('sha256').update(APP_SECRET_KEY).digest();
// A rotated key can still read data written before the rotation when the
// previous secret is supplied via LEGACY_APP_SECRET_KEY (new writes use VAULT_KEY).
const LEGACY_VAULT_KEY = LEGACY_APP_SECRET_KEY && LEGACY_APP_SECRET_KEY !== APP_SECRET_KEY
  ? crypto.createHash('sha256').update(LEGACY_APP_SECRET_KEY).digest()
  : null;
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96-bit IV recommended for GCM
const AUTH_TAG_LENGTH = 16; // 128-bit authentication tag

/**
 * Encrypts sensitive text using AES-256-GCM with authenticated tags.
 * Output format: "enc:iv:authTag:ciphertext" (Hex encoded)
 */
export function encryptVaultText(plaintext: string): string {
  if (!plaintext) return '';
  
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, VAULT_KEY, iv, { authTagLength: AUTH_TAG_LENGTH });
  
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  
  return `enc:${iv.toString('hex')}:${authTag}:${encrypted}`;
}

/**
 * Decrypts AES-256-GCM encrypted text.
 * Falls back gracefully to raw text if not encrypted (backwards compatibility).
 */
export function decryptVaultText(data: string): string {
  if (!data || !data.startsWith('enc:')) {
    return data || '';
  }

  try {
    const parts = data.split(':');
    if (parts.length !== 4) return data;

    const iv = Buffer.from(parts[1], 'hex');
    const authTag = Buffer.from(parts[2], 'hex');
    const ciphertext = parts[3];

    const attempt = (key: Buffer): string | null => {
      try {
        const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
        decipher.setAuthTag(authTag);
        let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
      } catch {
        return null;
      }
    };

    const primary = attempt(VAULT_KEY);
    if (primary !== null) return primary;
    if (LEGACY_VAULT_KEY) {
      const legacy = attempt(LEGACY_VAULT_KEY);
      if (legacy !== null) return legacy;
    }

    console.error('[Crypto Vault] Decryption failed (check APP_SECRET_KEY, or set LEGACY_APP_SECRET_KEY if the key was rotated).');
    return '[Encrypted Content]';
  } catch (err) {
    console.error('[Crypto Vault] Invalid encrypted payload:', err);
    return '[Encrypted Content]';
  }
}
