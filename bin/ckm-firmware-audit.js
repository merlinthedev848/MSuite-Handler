#!/usr/bin/env node
/**
 * ckm-firmware-audit - verifies every firmware link in the handset/router catalog.
 *
 * For each catalog entry it reports:
 *   - VERIFIED: the direct download URL resolves and serves a binary
 *   - BROKEN:   the URL is dead, requires auth, or serves an HTML page
 *   - PORTAL:   no direct URL exists (vendor support portal; upload the binary)
 *
 * It never changes anything and never guesses a URL. Exit code 1 when a listed
 * direct URL is broken, so it can run in CI.
 *
 * Usage:
 *   node bin/ckm-firmware-audit.js
 *   node bin/ckm-firmware-audit.js --json
 *   node bin/ckm-firmware-audit.js --only yealink,snom
 *
 * Requires a built app (npm run build) because it reads dist/templates/catalog.js.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');

const APP_DIR = path.resolve(__dirname, '..');
const argv = process.argv.slice(2);
const JSON_OUT = argv.includes('--json');
const ONLY = (() => {
  const idx = argv.indexOf('--only');
  if (idx < 0) return null;
  return new Set(String(argv[idx + 1] || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean));
})();
const TIMEOUT_MS = 20000;
const CONCURRENCY = 8;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';

function loadCatalogs() {
  const catalogPath = path.join(APP_DIR, 'dist', 'templates', 'catalog.js');
  if (!fs.existsSync(catalogPath)) {
    console.error('[-] dist/templates/catalog.js not found. Run "npm run build" first.');
    process.exit(2);
  }
  const { HANDSET_CATALOG, ROUTER_CATALOG } = require(catalogPath);
  return [HANDSET_CATALOG, ROUTER_CATALOG];
}

function probe(url, redirectsLeft = 5) {
  return new Promise((resolve) => {
    let parsed;
    try { parsed = new URL(url); } catch { return resolve({ url, error: 'invalid URL' }); }
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request({
      hostname: parsed.hostname,
      port: parsed.port || undefined,
      path: parsed.pathname + parsed.search,
      method: 'GET',
      timeout: TIMEOUT_MS,
      headers: { 'User-Agent': UA, 'Accept': '*/*', 'Range': 'bytes=0-1023' }
    }, (res) => {
      const status = res.statusCode || 0;
      const location = res.headers.location;
      res.resume();
      if (status >= 300 && status < 400 && location && redirectsLeft > 0) {
        res.on('end', () => resolve(probe(new URL(location, url).toString(), redirectsLeft - 1)));
        return;
      }
      resolve({
        url,
        status,
        contentType: String(res.headers['content-type'] || ''),
        totalSize: String(res.headers['content-range'] || res.headers['content-length'] || '')
      });
    });
    req.on('timeout', () => { req.destroy(); resolve({ url, error: 'timeout' }); });
    req.on('error', (err) => resolve({ url, error: err.code || err.message }));
    req.end();
  });
}

function classify(result) {
  if (!result) return 'UNKNOWN';
  if (result.error) return `BROKEN (${result.error})`;
  if (result.status === 200 || result.status === 206) {
    const ct = String(result.contentType).toLowerCase();
    if (ct.includes('text/html') || ct.includes('application/xhtml')) return 'BROKEN (returns an HTML page)';
    return 'VERIFIED';
  }
  if (result.status === 401 || result.status === 403) return `BROKEN (auth required, HTTP ${result.status})`;
  return `BROKEN (HTTP ${result.status})`;
}

(async () => {
  const catalogs = loadCatalogs();
  const entries = [];
  for (const catalog of catalogs) {
    for (const brand of catalog) {
      if (ONLY && !ONLY.has(String(brand.id).toLowerCase())) continue;
      for (const model of brand.models) {
        entries.push({
          brand: brand.id,
          model: model.id,
          filename: model.firmwareFilename,
          directUrl: model.directDownloadUrl || '',
          portalUrl: model.firmwareUrl || ''
        });
      }
    }
  }

  const uniqueUrls = [...new Set(entries.map(e => e.directUrl).filter(Boolean))];
  const results = new Map();
  for (let i = 0; i < uniqueUrls.length; i += CONCURRENCY) {
    const batch = uniqueUrls.slice(i, i + CONCURRENCY);
    const settled = await Promise.all(batch.map(u => probe(u)));
    for (const r of settled) results.set(r.url, r);
  }

  const rows = entries.map(e => ({
    ...e,
    status: e.directUrl ? classify(results.get(e.directUrl)) : 'PORTAL'
  }));

  const broken = rows.filter(r => r.status.startsWith('BROKEN'));
  const verified = rows.filter(r => r.status === 'VERIFIED');
  const portal = rows.filter(r => r.status === 'PORTAL');

  if (JSON_OUT) {
    console.log(JSON.stringify({ verified: verified.length, broken: broken.length, portal: portal.length, rows }, null, 2));
  } else {
    console.log(`Firmware catalog audit: ${rows.length} model(s) - ${verified.length} verified direct link(s), ${broken.length} broken, ${portal.length} vendor-portal only\n`);
    for (const r of rows) {
      if (r.status === 'PORTAL') continue;
      console.log(`${r.status.padEnd(10)} ${r.brand}/${r.model} [${r.filename}]`);
      console.log(`           ${r.directUrl}`);
    }
    if (portal.length) {
      console.log(`\nVendor-portal only (no public direct link; upload the binary or supply a URL): ${portal.length}`);
      for (const r of portal.slice(0, 20)) console.log(`  ${r.brand}/${r.model} [${r.filename}] ${r.portalUrl}`);
      if (portal.length > 20) console.log(`  ... and ${portal.length - 20} more`);
    }
  }

  if (broken.length > 0) process.exitCode = 1;
})();
