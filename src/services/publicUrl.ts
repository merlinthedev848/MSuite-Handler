import { PUBLIC_BASE_URL, SERVER_DOMAIN } from '../config';

/**
 * Resolve the public base URL used in emails and generated setup links.
 *
 * The Host header is attacker-controlled unless the reverse proxy is correctly
 * configured, so it is never used for security-sensitive links. An explicit
 * PUBLIC_BASE_URL wins, then the configured data_handler_url, then SERVER_DOMAIN.
 */
export function resolvePublicBaseUrl(configuredUrl?: string | null): string {
  const candidates = [PUBLIC_BASE_URL, String(configuredUrl || '').trim()];
  for (const candidate of candidates) {
    const value = candidate.replace(/\/+$/, '');
    if (!value) continue;
    try {
      const parsed = new URL(value);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.origin + parsed.pathname.replace(/\/+$/, '');
      }
    } catch {
      // Ignore malformed values and fall through to the next candidate.
    }
  }
  return SERVER_DOMAIN ? `https://${SERVER_DOMAIN}` : '';
}

/** Extract a safe hostname for use in a generated From: address. */
export function resolvePublicHostname(configuredUrl?: string | null): string {
  const baseUrl = resolvePublicBaseUrl(configuredUrl);
  if (baseUrl) {
    try {
      return new URL(baseUrl).hostname || SERVER_DOMAIN;
    } catch {
      // Fall through to the configured domain.
    }
  }
  return SERVER_DOMAIN;
}

/**
 * Hostname for a generated "no-reply@" sender address. Falls back to
 * "localhost" (matching the alert mailer) when no public URL is configured.
 */
export function resolveNoReplyHostname(configuredUrl?: string | null): string {
  return resolvePublicHostname(configuredUrl) || 'localhost';
}
