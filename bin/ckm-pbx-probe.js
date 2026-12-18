#!/usr/bin/env node
/**
 * MSuite-Handler PBX API probe (READ-ONLY).
 *
 * Logs into the configured PBX API exactly like the sync does and prints what
 * the PBX returns for extension details. It NEVER prints secret values: each
 * field is classified (empty / 64-hex / equals-extension / equals-username /
 * len=N) so the SIP credential field can be identified safely.
 *
 * It only calls login and query endpoints. It never calls update/add/delete.
 *
 * Usage:
 *   node bin/ckm-pbx-probe.js
 *   node bin/ckm-pbx-probe.js --ext 500
 *   node bin/ckm-pbx-probe.js --pbx pbx_xxx --ext 500
 */
'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const net = require('net');
const crypto = require('crypto');

const APP_DIR = path.resolve(__dirname, '..');
const argv = process.argv.slice(2);
const argValue = (name) => {
  const idx = argv.indexOf(name);
  return idx >= 0 ? String(argv[idx + 1] || '') : '';
};
const TARGET_EXT = argValue('--ext').trim();
const TARGET_PBX = argValue('--pbx').trim();
const AMI_MODE = argv.includes('--ami');
const AMI_PORT = Number(argValue('--ami-port')) || 5038;
const DUMP_MODE = argv.includes('--dump');

/** Shows field names but replaces secret values with their length. */
function redactSecrets(line) {
  return String(line).replace(/((?:password|secret|md5secret)\s*[:=]\s*)(\S+)/gi, (m, prefix, value) => `${prefix}<redacted len=${value.length}>`);
}

function parseEnvFile(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  for (const rawLine of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    } else {
      const hash = value.indexOf('#');
      if (hash >= 0) value = value.slice(0, hash).trim();
    }
    out[key] = value;
  }
  return out;
}

const env = parseEnvFile(path.join(APP_DIR, '.env'));
const dataDir = env.DATA_DIR ? path.resolve(APP_DIR, env.DATA_DIR) : path.join(APP_DIR, 'data');
process.env.DATA_DIR = dataDir;
for (const key of ['APP_SECRET_KEY', 'DATA_ENCRYPTION_KEY', 'LEGACY_APP_SECRET_KEY']) {
  if (env[key] !== undefined) process.env[key] = env[key];
}

function quiet(fn) {
  const origLog = console.log;
  const origWarn = console.warn;
  console.log = () => {};
  console.warn = () => {};
  try {
    return fn();
  } finally {
    console.log = origLog;
    console.warn = origWarn;
  }
}

const distConfig = quiet(() => require(path.join(APP_DIR, 'dist', 'config')));
const { decryptSecret } = quiet(() => require(path.join(APP_DIR, 'dist', 'services', 'credentialCrypto')));
const { openSqliteDatabase } = quiet(() => require(path.join(APP_DIR, 'dist', 'database', 'sqliteAdapter')));

const db = openSqliteDatabase(path.join(dataDir, 'system.db'), { readonly: true });

const instances = db.prepare('SELECT * FROM pbx_instances ORDER BY id').all();
const serverConfig = db.prepare('SELECT * FROM server_config WHERE id = 1').get();

function pickInstance() {
  if (!instances.length) return null;
  if (TARGET_PBX) return instances.find((i) => String(i.id) === TARGET_PBX) || null;
  return instances.find((i) => Number(i.is_default) === 1 && Number(i.is_active) === 1)
    || instances.find((i) => Number(i.is_active) === 1)
    || instances[0];
}

const inst = pickInstance();
const cfg = inst || serverConfig || {};
const host = String(cfg.api_host || cfg.host || serverConfig?.api_host || serverConfig?.pbx_server || '').replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
const port = Number(cfg.api_port || serverConfig?.api_port || 8260);
const protocol = String(cfg.api_protocol || serverConfig?.api_protocol || (port === 8088 ? 'http' : 'https'));
const apiPath = String(cfg.api_path || serverConfig?.api_path || 'api/v2.0.0').trim().replace(/^\/+|\/+$/g, '');
const basePath = `/${apiPath}`;
const username = String(cfg.api_user || serverConfig?.api_user || '').trim();
const rawSecret = decryptSecret(String(cfg.api_secret || serverConfig?.api_secret || '')).trim();
const verifySsl = Boolean(cfg.verify_ssl ?? serverConfig?.verify_ssl ?? 0);
const pbxId = inst ? String(inst.id) : 'default';

function request(method, reqPath, payload, token, tokenParam = 'token', timeoutMs = 5000) {
  return new Promise((resolve) => {
    const isHttps = protocol === 'https';
    const lib = isHttps ? https : http;
    const bodyStr = payload ? JSON.stringify(payload) : '';
    let urlPath = reqPath;
    if (token) urlPath += (urlPath.includes('?') ? '&' : '?') + `${tokenParam}=` + encodeURIComponent(token);
    const req = lib.request({
      hostname: host,
      port,
      path: urlPath,
      method,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'User-Agent': 'OpenAPI',
        ...(token ? { token, Authorization: `Bearer ${token}`, ...(tokenParam !== 'token' ? { access_token: token } : {}) } : {}),
        ...(bodyStr ? { 'Content-Length': Buffer.byteLength(bodyStr) } : {})
      },
      timeout: timeoutMs,
      rejectUnauthorized: verifySsl,
      ...(isHttps ? { ciphers: 'DEFAULT:@SECLEVEL=1:ALL', minVersion: 'TLSv1' } : {})
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        let parsed;
        try { parsed = JSON.parse(data); } catch { parsed = { raw: data.slice(0, 200) }; }
        resolve({ httpStatus: res.statusCode, body: parsed });
      });
    });
    req.on('error', (err) => resolve({ error: err.message }));
    req.on('timeout', () => { req.destroy(); resolve({ error: `timeout after ${timeoutMs}ms` }); });
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

function classify(field, value, extInfo) {
  const text = String(value ?? '');
  if (!text) return 'empty';
  if (/^[a-f0-9]{64}$/i.test(text)) return '64-hex (rejected by MSuite SIP)';
  if (/^<.*>$/.test(text)) return 'placeholder (<...>)';
  const ext = String(extInfo?.number || extInfo?.extnumber || extInfo?.extid || '').trim().toLowerCase();
  if (ext && text.trim().toLowerCase() === ext) return 'equals extension (rejected)';
  for (const key of ['username', 'registername', 'auth_name', 'callerid']) {
    const other = String(extInfo?.[key] || '').trim().toLowerCase();
    if (other && text.trim().toLowerCase() === other) return `equals ${key} (rejected)`;
  }
  return `len=${text.length}`;
}

function summarizeExtension(extInfo) {
  const ext = String(extInfo?.number || extInfo?.extnumber || extInfo?.extid || '').trim();
  console.log(`  Extension ${ext || '(unknown)'} fields:`);
  for (const [key, value] of Object.entries(extInfo || {})) {
    if (value && typeof value === 'object') continue;
    console.log(`    - ${key}: ${classify(key, value, extInfo)}`);
  }
  const explicit = extInfo?.registerpassword ?? extInfo?.register_password;
  console.log(`  => registerpassword present: ${explicit !== undefined && explicit !== null && String(explicit) !== '' ? 'YES' : 'no'}`);
  if (explicit !== undefined) {
    console.log(`  => registerpassword classification: ${classify('registerpassword', explicit, extInfo)}`);
  }
}

/**
 * READ-ONLY AMI probe: Login, then the same read actions the sync uses
 * (SIPshowpeer, sip show peer, pjsip show auth, GetConfig, database show
 * AMPUSER). Secret values are classified, never printed.
 */
function amiProbe({ host, port, username, secret, ext }) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let buffer = '';
    let loggedIn = false;
    let sent = false;
    let done = false;
    let currentExt = '';
    const findings = [];

    const finish = (summary) => {
      if (done) return;
      done = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(summary);
    };

    const classifyAmiValue = (value) => {
      const text = String(value || '').trim();
      if (!text) return 'empty';
      if (/^[a-f0-9]{64}$/i.test(text)) return '64-hex (rejected by MSuite SIP)';
      if (/^<.*>$/.test(text)) return 'placeholder (<...>)';
      if (ext && text.toLowerCase() === ext.toLowerCase()) return 'equals extension (rejected)';
      return `len=${text.length}`;
    };

    const scan = (chunk) => {
      for (const line of chunk.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const owner = trimmed.match(/^\*?\s*(?:Peer|Name|ObjectName)\s*:\s*(\d{2,10})\b/i) || trimmed.match(/^Auth\s*:\s*(\d{2,10})\b/i);
        if (owner) { currentExt = owner[1]; continue; }
        const secretLine = trimmed.match(/^Secret\s*:\s*(\S+)/i) || trimmed.match(/^password\s*:\s*(\S+)/i);
        if (secretLine) {
          findings.push(`${currentExt || '?'} ${secretLine[0].split(':')[0]}: ${classifyAmiValue(secretLine[1])}`);
          continue;
        }
        const cfgLine = trimmed.match(/^Line-\d+-\d+:\s?(.*)$/);
        if (cfgLine) {
          const content = cfgLine[1].trim();
          const header = content.match(/^\[(.+)\]$/);
          if (header) { const digits = header[1].match(/\d{2,10}/); currentExt = digits ? digits[0] : ''; continue; }
          const kv = content.match(/^(?:password|secret)\s*=\s*(.+)$/i);
          if (kv) findings.push(`${currentExt || '?'} config: ${classifyAmiValue(kv[1])}`);
          continue;
        }
        const amp = trimmed.match(/^\/AMPUSER\/(\d{2,10})\/(secret|password)\s*:\s*(.+)/i);
        if (amp) {
          findings.push(`${amp[1]} AMPUSER/${amp[2].toLowerCase()}: ${classifyAmiValue(amp[3])}${amp[2].toLowerCase() === 'password' ? ' (portal password, never used)' : ''}`);
        }
      }
    };

    const sendActions = () => {
      sent = true;
      const actions = [
        'Action: SIPpeers\r\n\r\n',
        'Action: PJSIPShowEndpoints\r\n\r\n',
        'Action: Command\r\nCommand: sip show peers\r\n\r\n',
        'Action: Command\r\nCommand: pjsip show endpoints\r\n\r\n',
        'Action: Command\r\nCommand: database show AMPUSER\r\n\r\n',
        'Action: GetConfig\r\nFilename: sip_additional.conf\r\n\r\n',
        'Action: GetConfig\r\nFilename: sip.conf\r\n\r\n',
        'Action: GetConfig\r\nFilename: pjsip.auth.conf\r\n\r\n',
        'Action: GetConfig\r\nFilename: pjsip.conf\r\n\r\n'
      ];
      if (ext) {
        actions.push(
          `Action: SIPshowpeer\r\nPeer: ${ext}\r\n\r\n`,
          `Action: Command\r\nCommand: sip show peer ${ext}\r\n\r\n`,
          `Action: Command\r\nCommand: pjsip show auth ${ext}\r\n\r\n`
        );
      }
      for (const action of actions) socket.write(action);
    };

    socket.setTimeout(15000, () => finish({ ok: false, error: 'AMI timeout (15s)' }));
    socket.on('error', (err) => finish({ ok: false, error: err.message }));
    socket.on('data', (data) => {
      const chunk = data.toString('utf-8');
      buffer += chunk;
      if (!loggedIn && buffer.includes('Asterisk Call Manager')) {
        socket.write(`Action: Login\r\nUsername: ${username}\r\nSecret: ${secret}\r\nEvents: off\r\n\r\n`);
        buffer = '';
        return;
      }
      if (!loggedIn && /Response:\s*Error/i.test(buffer)) {
        finish({ ok: false, error: 'AMI authentication failed' });
        return;
      }
      if (!loggedIn && /Response:\s*Success/i.test(buffer) && /Authentication accepted/i.test(buffer)) {
        loggedIn = true;
        buffer = '';
        sendActions();
        setTimeout(() => {
          // Ask for the auth objects discovered in the endpoint listing (e.g. 807-auth).
          const authNames = [...new Set([...buffer.matchAll(/^\s*(?:In)?Auths?\s*:\s*([^\s,\/]+)/gim)].map((m) => m[1]))].slice(0, 10);
          for (const authName of authNames) {
            socket.write(`Action: Command\r\nCommand: pjsip show auth ${authName}\r\n\r\n`);
          }
        }, 2500);
        setTimeout(() => {
          // Scan the whole accumulated response: TCP chunks can split AMI lines.
          scan(buffer);
          finish({ ok: true, findings, raw: buffer });
        }, 10000);
        return;
      }
      if (sent) {
        // Keep accumulating (capped); the full response is scanned once at the end.
        if (buffer.length > 4 * 1024 * 1024) buffer = buffer.slice(-4 * 1024 * 1024);
      }
    });
    socket.connect(port, host);
  }).then((summary) => {
    console.log(`AMI probe ${host}:${port} as "${username}" -> ${summary.ok ? 'login accepted' : `FAILED: ${summary.error}`}`);
    const findings = summary.findings || [];
    if (findings.length === 0) {
      console.log('  no Secret/password/config values were returned by the read actions.');
    } else {
      const unique = [...new Set(findings)];
      console.log(`  ${unique.length} secret-shaped field(s) returned (classified, values hidden):`);
      for (const line of unique.slice(0, 60)) console.log(`    - ${line}`);
    }
    if (DUMP_MODE && summary.ok) {
      // Collapse repetitive endpoint blocks so the auth/config replies fit in the dump.
      const compact = [];
      let endpoint = null;
      for (const line of String(summary.raw || '').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (endpoint) {
          if (!trimmed) {
            compact.push(`Event: EndpointList ObjectName=${endpoint.name || '?'} Auths=${endpoint.auths || '-'}`);
            endpoint = null;
          } else {
            const name = trimmed.match(/^ObjectName\s*:\s*(\S+)/i);
            const auths = trimmed.match(/^Auths\s*:\s*(\S+)/i);
            if (name) endpoint.name = name[1];
            if (auths) endpoint.auths = auths[1];
          }
          continue;
        }
        if (/^Event: EndpointList$/i.test(trimmed)) {
          endpoint = { name: '', auths: '' };
          continue;
        }
        if (trimmed) compact.push(line);
      }
      if (endpoint) compact.push(`Event: EndpointList ObjectName=${endpoint.name || '?'} Auths=${endpoint.auths || '-'}`);

      const dumpLines = compact.slice(0, 1500);
      console.log('');
      console.log(`  Raw AMI response (${dumpLines.length} line(s) shown, secret values redacted):`);
      for (const line of dumpLines) console.log(`    ${redactSecrets(line)}`);
    }
    console.log('  Note: AMI reads never modify the PBX. 64-hex and equals-extension values are unusable for MSuite SIP.');
    console.log('');
  });
}

async function main() {
  console.log('MSuite-Handler PBX API probe (READ-ONLY; secret values are never printed)');
  console.log(`PBX instance: ${pbxId}${inst ? ` (${inst.name})` : ' (server_config only)'}`);
  console.log(AMI_MODE ? `Target: ami://${host}:${AMI_PORT}` : `Target: ${protocol}://${host}:${port}${basePath}`);
  console.log(`API user: ${username || '(not configured)'}`);
  console.log(`API secret configured: ${rawSecret ? 'yes' : 'NO'}`);
  console.log('');

  if (!host || !username || !rawSecret) {
    console.log('FAIL: PBX API host, username or secret is not configured in the handler database.');
    process.exitCode = 1;
    return;
  }

  if (AMI_MODE) {
    await amiProbe({ host, port: AMI_PORT, username, secret: rawSecret, ext: TARGET_EXT });
    return;
  }

  const md5Secret = /^[a-f0-9]{32}$/i.test(rawSecret) ? rawSecret.toLowerCase() : crypto.createHash('md5').update(rawSecret).digest('hex');

  const login = await request('POST', `${basePath}/login`, { username, password: md5Secret, port: '8260', version: '2.0.0' });
  console.log(`Login ${basePath}/login -> ${login.error ? `ERROR ${login.error}` : `HTTP ${login.httpStatus}, status=${login.body?.status || '?'}, token=${login.body?.token ? 'received' : 'none'}, errno=${login.body?.errno || '-'} errmsg=${login.body?.errmsg || '-'}`}`);
  const token = login.body?.token;
  if (!token) {
    console.log('FAIL: no API token. Check API enabled on PBX, API user/password, and port/protocol.');
    process.exitCode = 1;
    return;
  }

  const queries = [
    { label: 'bulk {}', payload: {} },
    { label: "bulk {number:'all'}", payload: { number: 'all' } }
  ];
  if (TARGET_EXT) {
    queries.push({ label: `single {number:${TARGET_EXT}}`, payload: { number: TARGET_EXT } });
    queries.push({ label: `single {extid:${TARGET_EXT}}`, payload: { extid: TARGET_EXT } });
  }

  for (const q of queries) {
    const res = await request('POST', `${basePath}/extension/query`, q.payload, token);
    console.log(`extension/query ${q.label} -> ${res.error ? `ERROR ${res.error}` : `HTTP ${res.httpStatus}, status=${res.body?.status || '?'}, errno=${res.body?.errno || '-'} errmsg=${res.body?.errmsg || '-'}`}`);
    const list = res.body?.extinfos || res.body?.extlist || res.body?.data;
    if (Array.isArray(list) && list.length > 0) {
      console.log(`  returned ${list.length} extension(s)`);
      const shown = TARGET_EXT
        ? list.filter((e) => String(e.number || e.extnumber || e.extid || '') === TARGET_EXT).slice(0, 1)
        : list.slice(0, 1);
      for (const item of shown) summarizeExtension(item);
    }
    console.log('');
  }

  // v1.1.0 plaintext fallback (same as the sync)
  if (basePath !== '/api/v1.1.0') {
    const v1Login = await request('POST', '/api/v1.1.0/login', { username, password: md5Secret, port: '8260', version: '2.0.0' });
    console.log(`Login /api/v1.1.0/login -> ${v1Login.error ? `ERROR ${v1Login.error}` : `HTTP ${v1Login.httpStatus}, status=${v1Login.body?.status || '?'}, token=${v1Login.body?.token ? 'received' : 'none'}, errno=${v1Login.body?.errno || '-'}`}`);
    const v1Token = v1Login.body?.token;
    if (v1Token) {
      const v1Query = await request('POST', '/api/v1.1.0/extension/query', TARGET_EXT ? { extid: TARGET_EXT } : {}, v1Token);
      console.log(`extension/query v1.1.0 ${TARGET_EXT ? `{extid:${TARGET_EXT}}` : '{}'} -> ${v1Query.error ? `ERROR ${v1Query.error}` : `HTTP ${v1Query.httpStatus}, status=${v1Query.body?.status || '?'}, errno=${v1Query.body?.errno || '-'}`}`);
      const list = v1Query.body?.extinfos || v1Query.body?.extlist || v1Query.body?.data;
      if (Array.isArray(list) && list.length > 0) {
        console.log(`  returned ${list.length} extension(s)`);
        const shown = TARGET_EXT
          ? list.filter((e) => String(e.extnumber || e.number || e.extid || '') === TARGET_EXT).slice(0, 1)
          : list.slice(0, 1);
        for (const item of shown) summarizeExtension(item);
      }
    }
    console.log('');
  }

  // Credential-reveal endpoint used by the PBX web UI ("eye" icon).
  if (TARGET_EXT) {
    console.log('extension/getpassword variants (read-only):');
    const reportPasswordResponse = (label, res) => {
      if (res.error) {
        console.log(`  ${label} -> ERROR ${res.error}`);
        return;
      }
      const body = res.body || {};
      console.log(`  ${label} -> HTTP ${res.httpStatus}, status=${body.status || '?'}, errno=${body.errno || '-'} errmsg=${body.errmsg || '-'}`);
      for (const key of ['password', 'secret', 'registerpassword', 'register_password', 'sip_password']) {
        if (body[key] !== undefined) {
          console.log(`    - ${key}: ${classify(key, body[key], { number: TARGET_EXT })}`);
        }
      }
    };
    const v2Auth = [{ param: 'token', value: token }];
    const oauthLogin = await request('POST', '/openapi/v1.0/get_token', { username, password: rawSecret });
    const oauthToken = oauthLogin.body?.access_token || oauthLogin.body?.token;
    console.log(`  openapi get_token -> ${oauthLogin.error ? `ERROR ${oauthLogin.error}` : `HTTP ${oauthLogin.httpStatus}, errcode=${oauthLogin.body?.errcode ?? '-'} errmsg=${oauthLogin.body?.errmsg || '-'}, access_token=${oauthToken ? 'received' : 'none'}`}`);
    if (oauthToken) v2Auth.push({ param: 'access_token', value: oauthToken });
    for (const auth of v2Auth) {
      reportPasswordResponse(`GET /openapi/v1.0/extension/getpassword?id=${TARGET_EXT}&type=reg_password (${auth.param})`,
        await request('GET', `/openapi/v1.0/extension/getpassword?id=${encodeURIComponent(TARGET_EXT)}&type=reg_password`, undefined, auth.value, auth.param));
      reportPasswordResponse(`GET /openapi/v1.0/extension/getpassword?id=${TARGET_EXT}&type=register_password (${auth.param})`,
        await request('GET', `/openapi/v1.0/extension/getpassword?id=${encodeURIComponent(TARGET_EXT)}&type=register_password`, undefined, auth.value, auth.param));
      reportPasswordResponse(`POST /openapi/v1.0/extension/getpassword {id,type:reg_password} (${auth.param})`,
        await request('POST', '/openapi/v1.0/extension/getpassword', { id: TARGET_EXT, type: 'reg_password' }, auth.value, auth.param));
    }
    const v1LoginAgain = await request('POST', '/api/v1.1.0/login', { username, password: md5Secret, port: '8260', version: '2.0.0' });
    const v1TokenAgain = v1LoginAgain.body?.token;
    if (v1TokenAgain) {
      reportPasswordResponse('POST /api/v1.1.0/extension/getpassword {extid}',
        await request('POST', '/api/v1.1.0/extension/getpassword', { extid: TARGET_EXT }, v1TokenAgain));
      reportPasswordResponse(`GET /api/v1.1.0/extension/getpassword?extid=${TARGET_EXT}`,
        await request('GET', `/api/v1.1.0/extension/getpassword?extid=${encodeURIComponent(TARGET_EXT)}`, undefined, v1TokenAgain));
    }
    console.log('');
  }

  console.log('Interpretation:');
  console.log('  - registerpassword should be a plaintext value (len=N), not 64-hex, not equals extension/username.');
  console.log('  - vmsecret/loginpassword are voicemail/portal passwords and are never used as the SIP secret.');
}

db.close();
main().catch((err) => {
  console.error('Probe crashed:', err);
  process.exitCode = 2;
});
