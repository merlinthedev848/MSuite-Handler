import net from 'net';
import dns from 'dns/promises';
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
    if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return false;
    if (a === 192 && b === 88 && parts[2] === 99) return false;
    if (a === 198 && (b === 18 || b === 19)) return false; // Benchmarking
    if ((a === 198 && b === 51 && parts[2] === 100) || (a === 203 && b === 0 && parts[2] === 113)) return false; // Documentation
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
    if (firstWord < 0x2000 || firstWord > 0x3fff) return false; // Only global-unicast 2000::/3
    if (bare.startsWith('2001:db8:') || bare === '2001:db8') return false; // Documentation
    if (bare.startsWith('2001:0000:') || bare.startsWith('2001:0:')) return false; // Teredo / deprecated transition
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
  if (parsed.username || parsed.password) throw new Error('Download URLs must not contain embedded credentials.');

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

/** Resolve a download host and reject the entire answer if any address is non-public. */
export async function resolvePublicDownloadHost(hostname: string): Promise<Array<{ address: string; family: number }>> {
  const clean = String(hostname || '').replace(/^\[|\]$/g, '');
  if (net.isIP(clean)) {
    if (!isPublicIpAddress(clean)) throw new Error(`Blocked non-public download IP address: ${clean}`);
    return [{ address: clean, family: net.isIP(clean) }];
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await dns.lookup(clean, { all: true, verbatim: true });
  } catch {
    throw new Error(`Could not resolve firmware download hostname: ${clean}`);
  }
  if (addresses.length === 0 || addresses.some((entry) => !isPublicIpAddress(entry.address))) {
    throw new Error(`Blocked firmware hostname resolving to a non-public address: ${clean}`);
  }
  return addresses;
}
