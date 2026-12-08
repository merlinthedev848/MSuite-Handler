import crypto from 'crypto';
import { APP_SECRET_KEY } from '../config';
import { decryptSecret, encryptSecret } from './credentialCrypto';

/**
 * One-time provisioning PIN helpers.
 *
 * PINs are still 8 digits (10^8 keyspace) so they can be typed by a human, but
 * they are no longer stored in plaintext:
 *   - `softphone_pins.code` holds a deterministic HMAC used for lookups.
 *   - `softphone_pins.code_enc` holds the AES-256-GCM encrypted original value
 *     for the admin / billing APIs that are allowed to display an active PIN.
 *
 * The HMAC key is derived from APP_SECRET_KEY, so rotating the secret invalidates
 * outstanding PINs (which is desirable) and prevents an offline DB reader from
 * enumerating the 10^8 PIN space directly.
 */
const PIN_PATTERN = /^\d{8}$/;

export function normalizePinCode(value: unknown): string {
  return String(value ?? '').replace(/\D/g, '');
}

export function isPinCode(value: unknown): boolean {
  return PIN_PATTERN.test(normalizePinCode(value));
}

export function hashPinCode(code: string): string {
  const normalized = normalizePinCode(code);
  return crypto
    .createHmac('sha256', `pin-lookup-v1:${APP_SECRET_KEY}`)
    .update(normalized, 'utf8')
    .digest('hex');
}

export function encryptPinCode(code: string): string {
  const normalized = normalizePinCode(code);
  return normalized ? encryptSecret(normalized) : '';
}

export function decryptPinCode(stored: string | null | undefined): string {
  const raw = String(stored ?? '').trim();
  if (!raw) return '';
  // Legacy rows (and a few unit tests) may contain the plaintext 8-digit value.
  if (PIN_PATTERN.test(raw)) return raw;
  return decryptSecret(raw);
}

export function generatePinCode(): string {
  return crypto.randomInt(10000000, 100000000).toString();
}

/**
 * Returns a short, non-reversible reference suitable for logs/telemetry. This
 * lets operators correlate an event without ever writing the actual PIN.
 */
export function pinLogReference(code: string): string {
  return hashPinCode(code).slice(0, 10);
}

export function isUniqueConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err ?? '');
  return /UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(message);
}
