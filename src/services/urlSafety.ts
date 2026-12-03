import net from 'net';
import { URL } from 'url';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
]);

/**
 * Checks whether an IPv4 or IPv6 literal is globally routable (not loopback, private, link-local, CGNAT, ULA, or multicast).
 */
export function isPublicIpAddress(ip: string): boolean {
  const clean = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return false;

  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map((n) => parseInt(n, 10));
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 169 && b === 254) return false; // Link-local / Cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 198 && (b === 18 || b === 19)) return false; // Benchmarking
    if (a >= 224) return false; // Multicast / Reserved
    return true;
  }

  if (net.isIPv6(clean)) {
    const bare = clean.split('%')[0];
    if (bare === '::' || bare === '::1') return false;
    if (bare.startsWith('::ffff:')) {
      const mapped = bare.slice(7);
      return net.isIPv4(mapped) ? isPublicIpAddress(mapped) : false;
    }
    const firstWord = parseInt(bare.split(':')[0] || '0', 16);
    if (Number.isNaN(firstWord)) return false;
    if ((firstWord & 0xfe00) === 0xfc00) return false; // ULA fc00::/7
    if ((firstWord & 0xffc0) === 0xfe80) return false; // Link-local fe80::/10
    if ((firstWord & 0xff00) === 0xff00) return false; // Multicast ff00::/8
    return true;
  }

  return false;
}

/**
 * Validates that a download URL uses http/https and does not target local/private/metadata SSRF destinations.
 */
export function assertSafeDownloadUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid download URL syntax.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported download protocol: ${parsed.protocol}`);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error(`Blocked internal/local download hostname: ${hostname}`);
  }

  if (net.isIP(hostname) && !isPublicIpAddress(hostname)) {
    throw new Error(`Blocked non-public download IP address: ${hostname}`);
  }

  if (/^(0x[0-9a-f]+|\d+)$/i.test(hostname)) {
    throw new Error(`Blocked ambiguous numeric IP host: ${hostname}`);
  }

  return parsed;
}
