const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');

const {
  encryptSecret,
  decryptSecret,
  isEncryptedSecret,
  isWebSha256Hash,
  encryptTransportEnvelope,
  decryptTransportEnvelope
} = require('../dist/services/credentialCrypto');

const {
  isOnlinePbxStatus,
  evaluateOfflineTransitions,
  resetAlertStateForTest
} = require('../dist/services/alertService');

const {
  createScopedApiKey,
  verifyApiKey,
  hasApiScope,
  revokeScopedApiKey
} = require('../dist/services/apiKeyService');

const {
  signWebhookPayload,
  verifyWebhookSignature
} = require('../dist/services/webhookService');

const { assertSafeDownloadUrl, isPublicIpAddress } = require('../dist/services/urlSafety');
const { setPresence, getPresence } = require('../dist/services/presenceService');
const systemDb = require('../dist/database/systemDb').default;

test('credentialCrypto: AES-256-GCM at-rest round-trip & idempotency', () => {
  const secret = 'H~3oTGNGR-@WOT^-';
  const enc = encryptSecret(secret);
  assert.ok(isEncryptedSecret(enc), 'Encrypted value must start with enc:v1:');
  assert.notEqual(enc, secret);
  assert.equal(encryptSecret(enc), enc, 'encryptSecret must be idempotent');
  assert.equal(decryptSecret(enc), secret, 'decryptSecret must recover exact plaintext');
  assert.equal(decryptSecret(secret), secret, 'legacy plaintext fallback must pass through');
});

test('credentialCrypto: CKM-ENC-V1 transport envelope round-trip & tamper rejection', () => {
  const payload = {
    server: 'pbx.example.com',
    port: 5060,
    extension: '503',
    username: '503',
    password: 'rwGXkOb5u9OTEsbrbsRClXAFU'
  };
  const shared = 'test-secret:12345678';
  const env = encryptTransportEnvelope(payload, shared, 'app_secret_pin');
  assert.equal(env.version, 'CKM-ENC-V1');
  assert.equal(env.alg, 'AES-256-GCM');
  const dec = decryptTransportEnvelope(env, shared);
  assert.deepEqual(dec, payload);

  assert.throws(() => decryptTransportEnvelope(env, 'wrong-secret:12345678'), 'Wrong key must fail GCM authentication');
  assert.throws(() => decryptTransportEnvelope({ ...env, tag: Buffer.alloc(16).toString('base64') }, shared), 'Tampered auth tag must fail');
});

test('credentialCrypto: 64-char SHA-256 web hash detection', () => {
  assert.equal(isWebSha256Hash('f2844e41123368345574515f8eaf6595a0a05e50c9d7d16690622ed2ea6965f0'), true);
  assert.equal(isWebSha256Hash('PbH3jcHa6F2R7enfZi'), false);
});

test('pbx sync never rotates existing SIP secrets (write-back is limited to passwordless extensions)', () => {
  const syncSrc = fs.readFileSync(path.resolve(__dirname, '../src/services/pbxSyncService.ts'), 'utf8');
  // Destructive Yeastar calls must never appear.
  for (const forbidden of ['extension/create', 'extension/delete']) {
    assert.equal(syncSrc.includes(forbidden), false, `PBX sync must NEVER call ${forbidden}`);
  }
  // The single write path is guarded: only extensions the PBX returned no password
  // field for, and only when the API exposes password fields at all.
  const guardIndex = syncSrc.indexOf('provablyPasswordless.length > 0');
  const writeIndex = syncSrc.indexOf('extension/update');
  assert.ok(guardIndex > 0, 'write-back must be guarded');
  assert.ok(writeIndex === -1 || writeIndex > guardIndex, 'extension/update may only appear inside the guarded block');
  assert.ok(syncSrc.includes('!pbxHasSecret.has(ext.extension)'), 'extensions with a PBX password field must be excluded');
  assert.ok(syncSrc.includes('pbxHasSecret.size > 0'), 'write-back must require the API to expose password fields');

  // The admin PIN flow never creates or rotates PBX secrets.
  const adminSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/admin.ts'), 'utf8');
  assert.equal(adminSrc.includes('extension/update'), false);
  assert.equal(adminSrc.includes('provisionSecret'), false);
});

test('alertService: detects online -> offline transitions with cooldown deduplication', async () => {
  resetAlertStateForTest();
  assert.equal(isOnlinePbxStatus('Registered'), true);
  assert.equal(isOnlinePbxStatus('Unavailable'), false);

  // Initial baseline: 500 is online
  const first = await evaluateOfflineTransitions([{ extension: '500', displayName: 'Chris', pbxStatus: 'Registered' }]);
  assert.equal(first.length, 0);

  // Drop offline: triggers alert
  const dropped = await evaluateOfflineTransitions([{ extension: '500', displayName: 'Chris', pbxStatus: 'Unavailable' }]);
  assert.equal(dropped.length, 1);
  assert.equal(dropped[0].extension, '500');

  // Stays offline within cooldown: no duplicate alert
  const repeat = await evaluateOfflineTransitions([{ extension: '500', displayName: 'Chris', pbxStatus: 'Unavailable' }]);
  assert.equal(repeat.length, 0);
});

test('apiKeyService: scoped API key create, verify, scope enforcement, and revoke', () => {
  const created = createScopedApiKey('UnitTest External Client', ['read:extensions', 'provision:pins'], 60);
  assert.ok(created.rawKey.startsWith('msk_'));

  const ctx = verifyApiKey(created.rawKey);
  assert.ok(ctx, 'Valid key must verify');
  assert.equal(hasApiScope(ctx, 'read:extensions'), true);
  assert.equal(hasApiScope(ctx, 'provision:pins'), true);
  assert.equal(hasApiScope(ctx, 'write:extensions'), false);
  assert.equal(hasApiScope(ctx, 'internal:bus'), false);

  assert.equal(revokeScopedApiKey(created.id), true);
  assert.equal(verifyApiKey(created.rawKey), null, 'Revoked key must fail verification');
});

test('webhookService: HMAC-SHA256 signing and tamper verification', () => {
  const secret = 'whsec_test_signing_key_123';
  const ts = '1795612800';
  const body = JSON.stringify({ event: 'pin.issued', data: { extension: '503' } });
  const sig = signWebhookPayload(secret, ts, body);

  assert.ok(sig.startsWith('sha256='));
  assert.equal(verifyWebhookSignature(secret, ts, body, sig), true);
  assert.equal(verifyWebhookSignature(secret, ts, body + ' ', sig), false, 'Tampered body must fail');
  assert.equal(verifyWebhookSignature('wrong_secret', ts, body, sig), false, 'Wrong secret must fail');
});

test('licenseService: generates unique per-user license keys and normalizes status', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/services/licenseService.ts'), 'utf8');
  assert.equal(src.includes('authorizeExtensionLicense'), true);
  assert.equal(src.includes('verifyUserLicenseKey'), true);

  const provSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/softphoneProvision.ts'), 'utf8');
  const authIdx = provSrc.indexOf('authorizeExtensionLicense(');
  const claimIdx = provSrc.indexOf('claimPinStmt.run(');
  assert.ok(authIdx > 0 && claimIdx > authIdx, 'softphoneProvision must authorize per-user license before claiming PIN');

  const licRouteSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/licenseRoute.ts'), 'utf8');
  assert.equal(licRouteSrc.includes('isValidFormat'), false, 'licenseRoute must not accept arbitrary 10+ char strings');
  assert.equal(licRouteSrc.includes('verifyUserLicenseKey'), true);
});

test('chatFiles: requires authentication and blocks active web content (.html/.svg)', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/routes/chatFiles.ts'), 'utf8');
  assert.equal(src.includes("router.post('/files/upload', chatFileAuth,"), true);
  assert.equal(src.includes("router.get('/files/:fileId', chatFileAuth,"), true);
  assert.equal(src.includes("'.html'"), true);
  assert.equal(src.includes("'.svg'"), true);
});

test('urlSafety: rejects local, ambiguous, credential-bearing, and documentation IP destinations', () => {
  for (const url of [
    'http://127.0.0.1/firmware.bin',
    'http://169.254.169.254/latest/meta-data/',
    'http://2130706433/firmware.bin',
    'http://user:pass@example.com/firmware.bin'
  ]) {
    assert.throws(() => assertSafeDownloadUrl(url), `Expected unsafe URL to be rejected: ${url}`);
  }
  assert.equal(isPublicIpAddress('192.0.2.1'), false);
  assert.equal(isPublicIpAddress('2001:db8::1'), false);
  assert.equal(isPublicIpAddress('1.1.1.1'), true);
});

test('presenceService: validates extension, persists state, and deduplicates unchanged webhook state', () => {
  const extension = String(1000000000 + Math.floor(Math.random() * 8999999999));
  systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active)
    VALUES (?, ?, '', ?, 1)
  `).run(extension, extension, `Presence Test ${extension}`);
  try {
    assert.equal(setPresence('not-an-extension', 'busy'), null);
    assert.equal(setPresence(extension, 'unsupported'), null);
    const first = setPresence(extension, 'busy', 'In a call');
    assert.equal(first.status, 'busy');
    assert.deepEqual(getPresence(extension), first);
    const duplicate = setPresence(extension, 'busy', 'In a call');
    assert.equal(duplicate.updatedAt, first.updatedAt);
    const next = setPresence(extension, 'available');
    assert.equal(next.status, 'available');
    assert.equal(next.note, '');
  } finally {
    systemDb.prepare('DELETE FROM extension_presence WHERE extension = ?').run(extension);
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(extension);
  }
});

test('apiV2: read:extensions uses server-side filters and never returns active provisioning PINs', async (t) => {
  const express = require('express');
  const { createServer } = require('node:http');
  const apiV2Router = require('../dist/routes/apiV2').default;
  const { createScopedApiKey, revokeScopedApiKey } = require('../dist/services/apiKeyService');
  const extension = String(1000000000 + Math.floor(Math.random() * 8999999999));
  const pin = String(10000000 + Math.floor(Math.random() * 89999999));
  const key = createScopedApiKey(`API test ${extension}`, ['read:extensions']);
  systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, customer_name, pbx_id, pbx_status, is_active)
    VALUES (?, ?, '', ?, 'Review Test', 'default', 'Registered', 1)
  `).run(extension, extension, `Review Test ${extension}`);
  systemDb.prepare('INSERT INTO softphone_pins (code, extension, expires_at) VALUES (?, ?, ?)')
    .run(pin, extension, new Date(Date.now() + 3600_000).toISOString());

  const app = express();
  app.use(apiV2Router);
  const server = createServer(app);
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    systemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(extension);
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(extension);
    revokeScopedApiKey(key.id);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const response = await fetch(`${baseUrl}/api/v2/extensions?customer=Review%20Test&status=registered&search=Review%20Test&limit=1`, {
    headers: { 'X-API-Key': key.rawKey }
  });
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.total, 1);
  assert.equal(body.extensions.length, 1);
  assert.equal(body.extensions[0].extension, extension);
  assert.equal(Object.hasOwn(body.extensions[0], 'active_pin'), false);
});

test('presenceService: supports ringing/busy normalization and enforces DM room authorization', () => {
  const {
    normalizePresenceStatus,
    isDirectConversationAuthorized,
    getDirectConversationPeer
  } = require('../dist/services/presenceService');

  assert.equal(normalizePresenceStatus('Ringing'), 'ringing');
  assert.equal(normalizePresenceStatus('In a call'), 'busy');
  assert.equal(normalizePresenceStatus('Do Not Disturb'), 'dnd');
  assert.equal(normalizePresenceStatus('Appear Away'), 'away');
  assert.equal(normalizePresenceStatus('invalid_status'), null);

  assert.equal(isDirectConversationAuthorized('dm_500_501', '500'), true);
  assert.equal(isDirectConversationAuthorized('dm_500_501', '501'), true);
  assert.equal(isDirectConversationAuthorized('dm_500_501', '502'), false);
  assert.equal(isDirectConversationAuthorized('team_general', '502'), true);

  assert.equal(getDirectConversationPeer('dm_500_501', '500'), '501');
  assert.equal(getDirectConversationPeer('dm_500_501', '501'), '500');
  assert.equal(getDirectConversationPeer('dm_500_501', '502'), null);
});

test('clientComms: /api/v1/telemetry, /api/v1/presence, and DM-scoped /api/v1/chat/history work end-to-end', async () => {
  const http = require('http');
  const express = require('express');
  const systemDb = require('../dist/database/systemDb').default;
  const { encryptSecret } = require('../dist/services/credentialCrypto');
  const clientCommsRouter = require('../dist/routes/clientComms').default;
  const { APP_SECRET_KEY } = require('../dist/config');

  const extA = '9811';
  const extB = '9812';
  const extC = '9813';
  const passA = 'TestSipPassA!98';
  const passC = 'TestSipPassC!98';

  const insertExt = systemDb.prepare(`
    INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active)
    VALUES (?, ?, ?, ?, 1)
    ON CONFLICT(extension) DO UPDATE SET sip_password = excluded.sip_password, is_active = 1
  `);
  insertExt.run(extA, extA, encryptSecret(passA), 'Test Ext A');
  insertExt.run(extB, extB, encryptSecret(passA), 'Test Ext B');
  insertExt.run(extC, extC, encryptSecret(passC), 'Test Ext C');

  const app = express();
  app.use(express.json());
  app.use(clientCommsRouter);

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const basicA = 'Basic ' + Buffer.from(`${extA}:${passA}`).toString('base64');
  const basicC = 'Basic ' + Buffer.from(`${extC}:${passC}`).toString('base64');

  try {
    // 1. Telemetry ingest
    const telRes = await fetch(`${baseUrl}/api/v1/telemetry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${APP_SECRET_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ category: 'SOFTPHONE', level: 'INFO', message: 'Live unit test telemetry ping', device: 'MSuite SIP 1.4.9' })
    });
    assert.equal(telRes.status, 202);
    const telJson = await telRes.json();
    assert.equal(telJson.ok, true);

    // 2. Presence publish & read
    const setRes = await fetch(`${baseUrl}/api/v1/presence`, {
      method: 'POST',
      headers: { Authorization: basicA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'ringing', note: 'Incoming call' })
    });
    assert.equal(setRes.status, 200);
    const setJson = await setRes.json();
    assert.equal(setJson.presence.status, 'ringing');

    const getRes = await fetch(`${baseUrl}/api/v1/presence?extension=${extA}`, {
      headers: { Authorization: basicA }
    });
    assert.equal(getRes.status, 200);
    const getJson = await getRes.json();
    assert.equal(getJson.presence.status, 'ringing');

    // 3. DM history authorization: Ext A allowed, Ext C forbidden (403)
    const okHist = await fetch(`${baseUrl}/api/v1/chat/history/dm_${extA}_${extB}`, {
      headers: { Authorization: basicA }
    });
    assert.equal(okHist.status, 200);

    const deniedHist = await fetch(`${baseUrl}/api/v1/chat/history/dm_${extA}_${extB}`, {
      headers: { Authorization: basicC }
    });
    assert.equal(deniedHist.status, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    systemDb.prepare('DELETE FROM extension_presence WHERE extension IN (?, ?, ?)').run(extA, extB, extC);
    systemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?, ?)').run(extA, extB, extC);
  }
});

test('webhookService: rejects SSRF targets (loopback, private, link-local) on registration', () => {
  const { createWebhook } = require('../dist/services/webhookService');
  assert.throws(() => createWebhook('local', 'http://127.0.0.1:3000/hook'), /Blocked/i);
  assert.throws(() => createWebhook('meta', 'http://169.254.169.254/latest/meta-data/'), /Blocked/i);
  assert.throws(() => createWebhook('lan', 'https://192.168.1.10/hook'), /Blocked/i);
});

test('apiV2: enforces per-user license gate on /api/v2/extensions/:ext/pin', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/routes/apiV2.ts'), 'utf8');
  assert.equal(src.includes('authorizeExtensionLicense(cleanExt)'), true);
});

test('backupService: verifyBackupIntegrity rejects invalid/traversal filenames', () => {
  const { verifyBackupIntegrity } = require('../dist/services/backupService');
  const res = verifyBackupIntegrity('../../etc/passwd');
  assert.equal(res.ok, false);
  assert.equal(res.integrity, 'not_found');
});

test('licenseService: bulkIssueLicensesForUnlicensed issues licenses for unlicensed extensions only', () => {
  const systemDb = require('../dist/database/systemDb').default;
  const { bulkIssueLicensesForUnlicensed, assignUserLicense } = require('../dist/services/licenseService');
  const ext1 = '999901';
  const ext2 = '999902';
  systemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?)').run(ext1, ext2);
  systemDb.prepare('INSERT INTO extensions (extension, sip_username, sip_password, display_name) VALUES (?, ?, ?, ?)').run(ext1, ext1, 'secret1', 'Bulk One');
  systemDb.prepare('INSERT INTO extensions (extension, sip_username, sip_password, display_name) VALUES (?, ?, ?, ?)').run(ext2, ext2, 'secret2', 'Bulk Two');
  try {
    assignUserLicense({ extension: ext1, plan: 'pro', maxDevices: 5 });
    const res = bulkIssueLicensesForUnlicensed({ plan: 'standard', maxDevices: 3 });
    assert.equal(res.extensions.includes(ext2), true);
    assert.equal(res.extensions.includes(ext1), false);
  } finally {
    systemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?)').run(ext1, ext2);
  }
});

test('server & hardwareProvision: graceful shutdown and optional provisioning IP/secret gate', () => {
  const serverSrc = fs.readFileSync(path.resolve(__dirname, '../src/server.ts'), 'utf8');
  assert.equal(serverSrc.includes("process.on('SIGTERM'"), true);
  assert.equal(serverSrc.includes('stopPbxSyncDaemon()'), true);

  const hwSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/hardwareProvision.ts'), 'utf8');
  assert.equal(hwSrc.includes('checkHardwareProvisionAccess'), true);
});

test('licenseService: PIN generation and authorization have no device-count cap', () => {
  const systemDb = require('../dist/database/systemDb').default;
  const { assignUserLicense, authorizeExtensionLicense, recordLicenseActivation } = require('../dist/services/licenseService');
  const ext = '999903';
  systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  systemDb.prepare('INSERT INTO extensions (extension, sip_username, sip_password, display_name) VALUES (?, ?, ?, ?)').run(ext, ext, 'secret3', 'Unlimited Pin');
  try {
    const lic = assignUserLicense({ extension: ext, plan: 'standard', maxDevices: 1 });
    for (let i = 0; i < 5; i++) {
      const auth = authorizeExtensionLicense(ext);
      assert.equal(auth.authorized, true);
      recordLicenseActivation(lic.id);
    }
  } finally {
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  }
});

test('end-to-end: generate and claim multiple PINs sequentially via HTTP /api/v1/provision', async () => {
  const express = require('express');
  const http = require('http');
  const systemDb = require('../dist/database/systemDb').default;
  const { encryptSecret, decryptTransportEnvelope } = require('../dist/services/credentialCrypto');
  const { assignUserLicense } = require('../dist/services/licenseService');
  const { replacePinForExtension } = require('../dist/services/pinService');
  const { APP_SECRET_KEY } = require('../dist/config');
  const softphoneProvisionRouter = require('../dist/routes/softphoneProvision').default;

  const ext = '999904';
  const sipSecret = 'SuperSipSecret99!';
  systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  systemDb.prepare('INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active) VALUES (?, ?, ?, ?, 1)')
    .run(ext, ext, encryptSecret(sipSecret), 'E2E User');
  assignUserLicense({ extension: ext, plan: 'standard', maxDevices: 0 });

  const app = express();
  app.use(express.json());
  app.use(softphoneProvisionRouter);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    for (let attempt = 0; attempt < 4; attempt++) {
      const expiresAt = new Date(Date.now() + 3600 * 1000).toISOString();
      const pin = replacePinForExtension(ext, expiresAt);
      const strictEncrypted = attempt === 3;
      const res = await fetch(`${baseUrl}/api/v1/provision`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(strictEncrypted ? { 'X-CKM-Encryption': 'CKM-ENC-V1' } : {})
        },
        body: JSON.stringify({ code: pin })
      });
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.license.active, true);
      const dec = decryptTransportEnvelope(body.encrypted_sip, `${APP_SECRET_KEY}:${pin}`);
      assert.equal(dec.extension, ext);
      assert.equal(dec.password, sipSecret);
      if (strictEncrypted) {
        assert.equal(body.sip, undefined, 'clients opting into CKM-ENC-V1 must not receive plaintext sip credentials');
      } else {
        assert.equal(body.sip.password, sipSecret, 'MSuite SIP expects the plaintext sip object by default');
        assert.equal(body.sip.extension, ext);
        assert.equal(body.sip.username, ext);
        assert.equal(body.sip.display_name, 'E2E User');
      }
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  }
});

test('pinCrypto & pinService: PINs are hashed at rest, encrypted for display, and expire correctly', () => {
  const {
    hashPinCode,
    decryptPinCode,
    pinLogReference,
    isPinCode
  } = require('../dist/services/pinCrypto');
  const {
    replacePinForExtension,
    getActivePinForExtension,
    claimPinByPlainCode,
    revokePinByPlainCode,
    revokeUnclaimedPins
  } = require('../dist/services/pinService');

  const extension = '999903';
  systemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(extension);
  systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(extension);
  systemDb.prepare('INSERT INTO extensions (extension, sip_username, sip_password, display_name) VALUES (?, ?, ?, ?)')
    .run(extension, extension, encryptSecret('TestSecret123!'), 'PIN Test');

  try {
    const pin = replacePinForExtension(extension, new Date(Date.now() + 3600_000).toISOString());
    assert.ok(isPinCode(pin));

    const stored = systemDb.prepare('SELECT code, code_enc FROM softphone_pins WHERE extension = ?').get(extension);
    assert.notEqual(stored.code, pin, 'lookup key must not be the plaintext PIN');
    assert.equal(stored.code, hashPinCode(pin));
    assert.equal(decryptPinCode(stored.code_enc), pin);
    assert.equal(pinLogReference(pin).includes(pin), false, 'log reference must not contain the PIN');

    const active = getActivePinForExtension(extension);
    assert.equal(active.code, pin);
    assert.equal(claimPinByPlainCode(pin), true);
    assert.equal(claimPinByPlainCode(pin), false, 'PIN must only be claimable once');
    assert.equal(getActivePinForExtension(extension), undefined);

    const revokable = replacePinForExtension(extension, new Date(Date.now() + 3600_000).toISOString());
    assert.equal(revokePinByPlainCode(revokable), 1);

    const expired = replacePinForExtension(extension, new Date(Date.now() - 1000).toISOString());
    assert.ok(isPinCode(expired));
    assert.equal(getActivePinForExtension(extension), undefined, 'expired PINs must never be treated as active');
    assert.ok(revokeUnclaimedPins(extension) >= 1);
  } finally {
    systemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(extension);
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(extension);
  }
});

test('provisioning endpoints: GET preview never claims a PIN and expiry SQL is timezone-safe', () => {
  const provisionSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/softphoneProvision.ts'), 'utf8');
  assert.equal(provisionSrc.includes("router.get('/sip/provision/:code', handlePinPreview)"), true);
  assert.equal(provisionSrc.includes("router.get('/sip/provision/:code', handlePinProvision)"), false);
  assert.equal(provisionSrc.includes('handlePinPreview'), true);
  assert.equal(provisionSrc.includes("req.headers['x-ckm-encryption']"), true);
  assert.equal(provisionSrc.includes('response.sip = sipPayload'), true);

  const files = [
    '../src/routes/integrationApi.ts',
    '../src/routes/admin.ts',
    '../src/services/pinService.ts'
  ];
  for (const relative of files) {
    const src = fs.readFileSync(path.resolve(__dirname, relative), 'utf8');
    assert.equal(src.includes('expires_at > CURRENT_TIMESTAMP'), false, `${relative} must use datetime() comparisons`);
  }
  const pinServiceSrc = fs.readFileSync(path.resolve(__dirname, '../src/services/pinService.ts'), 'utf8');
  assert.equal(pinServiceSrc.includes("datetime(expires_at) > datetime('now')"), true);
  const integrationSrc = fs.readFileSync(path.resolve(__dirname, '../src/routes/integrationApi.ts'), 'utf8');
  assert.equal(integrationSrc.includes('activePinSql('), true, 'billing API must reuse the expiry-aware PIN query');
});

test('self-service PIN portal: responses are uniform to prevent enumeration', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/routes/selfServicePin.ts'), 'utf8');
  assert.equal(src.includes('GENERIC_REQUEST_MESSAGE'), true);
  assert.equal(/return res\.status\((404|403)\)/.test(src), false, 'self-service must not reveal matched/unmatched states');
  assert.equal(src.includes('resolvePublicBaseUrl'), true, 'setup links must not derive from the Host header');
});

test('sqliteAdapter: node:sqlite fallback supports pragma reads, transactions, and backup', async (t) => {
  let hasNodeSqlite = true;
  try {
    require('node:sqlite');
  } catch {
    hasNodeSqlite = false;
  }
  if (!hasNodeSqlite) {
    t.skip('node:sqlite is unavailable on this Node.js version');
    return;
  }

  const os = require('node:os');
  const Module = require('node:module');
  const adapterPath = require.resolve('../dist/database/sqliteAdapter');
  delete require.cache[adapterPath];
  const originalLoad = Module._load;
  let adapter;
  try {
    Module._load = function (request, parent, isMain) {
      if (request === 'better-sqlite3') {
        throw new Error('simulated native better-sqlite3 load failure');
      }
      return originalLoad.call(this, request, parent, isMain);
    };
    adapter = require(adapterPath);
  } finally {
    Module._load = originalLoad;
    delete require.cache[adapterPath];
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'msuite-adapter-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const backupPath = path.join(tmpDir, 'backup.db');
  const db = adapter.openSqliteDatabase(dbPath);
  try {
    db.pragma('journal_mode = WAL');
    db.exec('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)');
    db.prepare('INSERT INTO items (name) VALUES (?)').run('one');
    db.transaction(() => {
      db.prepare('INSERT INTO items (name) VALUES (?)').run('two');
    })();
    assert.equal(db.prepare('SELECT COUNT(*) AS count FROM items').get().count, 2);

    const pageCount = db.pragma('page_count', { simple: true });
    assert.equal(typeof pageCount, 'number');
    assert.ok(pageCount > 0, 'simple pragma must return the scalar value');

    const integrity = db.pragma('integrity_check');
    assert.equal(Array.isArray(integrity), true);
    assert.equal(integrity[0].integrity_check, 'ok');

    await db.backup(backupPath);
    assert.equal(fs.existsSync(backupPath), true);
    assert.ok(fs.statSync(backupPath).size > 0);

    const verified = adapter.openSqliteDatabase(backupPath, { readonly: true });
    try {
      const rows = verified.pragma('integrity_check');
      assert.equal(rows[0].integrity_check, 'ok');
    } finally {
      verified.close();
    }
  } finally {
    try { db.close(); } catch {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('backupService: verifyBackupIntegrity validates a real SQLite backup file', async () => {
  const { verifyBackupIntegrity, resolveBackupPath } = require('../dist/services/backupService');
  const filename = 'system-20990101-000000.db';
  const target = path.resolve(__dirname, '../data/backups', filename);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  try {
    await systemDb.backup(target);
    assert.ok(resolveBackupPath(filename));
    const res = verifyBackupIntegrity(filename);
    assert.equal(res.ok, true);
    assert.equal(res.integrity, 'ok');
    assert.ok(res.sizeBytes > 0);
  } finally {
    try { fs.unlinkSync(target); } catch {}
  }
});

// ==============================================================================
// PBX sync: engine/port consistency and AMI diagnostics
// ==============================================================================

test('pbxSyncService: resolvePbxSyncPort never pairs an engine with a port of the other engine', () => {
  const { resolvePbxSyncPort } = require('../dist/services/pbxSyncService');

  // AMI engines must not dial the Yeastar REST/web ports (the cause of the 10s AMI timeouts)
  assert.equal(resolvePbxSyncPort('asterisk_ami', 8088), 5038);
  assert.equal(resolvePbxSyncPort('yeastar_ami', undefined, { type: 'yeastar_ami', port: 8260 }), 5038);
  assert.equal(resolvePbxSyncPort('freepbx_ami', undefined, { type: 'yeastar_api', port: 8088 }), 5038);

  // Valid AMI ports are kept
  assert.equal(resolvePbxSyncPort('asterisk_ami', 5038), 5038);
  assert.equal(resolvePbxSyncPort('asterisk_ami', 5039), 5039);
  assert.equal(resolvePbxSyncPort('asterisk_ami', undefined, { type: 'asterisk_ami', port: 5039 }), 5039);

  // The REST engine must not dial the AMI port
  assert.equal(resolvePbxSyncPort('yeastar_api', undefined, { type: 'yeastar_api', port: 5038 }), 8260);
  assert.equal(resolvePbxSyncPort('yeastar_api', 8088), 8088);
  assert.equal(resolvePbxSyncPort('yeastar_api', undefined, { type: 'asterisk_ami', port: 5038 }), 8260);

  // Invalid or missing input falls back to the engine default
  assert.equal(resolvePbxSyncPort('asterisk_ami', 'not-a-port', { type: 'asterisk_ami', port: 0 }), 5038);
  assert.equal(resolvePbxSyncPort('yeastar_api'), 8260);
});

/** Starts a TCP server that speaks just enough of the Asterisk Manager Interface for a sync. */
async function startFakeAmiServer(username, secret) {
  const sockets = new Set();
  const actions = [];
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    socket.write('Asterisk Call Manager/1.1\r\n');
    // Like Asterisk, the extension list is only sent once a listing action is received.
    socket.on('data', (chunk) => {
      let listed = false;
      for (const action of chunk.toString('utf-8').split('\r\n\r\n').filter(Boolean)) {
        actions.push(action);
        if (/^Action: Login/m.test(action)) {
          const accepted = action.includes(`Username: ${username}`) && action.includes(`Secret: ${secret}`);
          socket.write(accepted
            ? 'Response: Success\r\nMessage: Authentication accepted\r\n\r\n'
            : 'Response: Error\r\nMessage: Authentication failed\r\n\r\n');
          continue;
        }
        // The secret is only available from the per-peer query, like on a real Asterisk.
        if (/^Action: SIPshowpeer/m.test(action)) {
          const peer = (action.match(/^Peer:\s*(\d+)/m) || [])[1];
          if (peer) socket.write(`Response: Success\r\nPeer: ${peer}\r\nSecret: pw${peer}\r\n\r\n`);
          continue;
        }
        if (/^Action: GetConfig/m.test(action)) {
          // Whole-config pull, as a PJSIP/FreePBX PBX would answer it.
          socket.write('Response: Success\r\nActionID: 1\r\n\r\n');
          socket.write('Line-000000-1: [101]\r\nLine-000000-2: type=auth\r\nLine-000000-3: password=pw101\r\n\r\n');
          continue;
        }
        if (!listed && /^Action: (ExtensionStateList|SIPpeers|PJSIPShowEndpoints)/m.test(action)) {
          listed = true;
          socket.write('Event: EndpointDetail\r\nDescription: Test User\r\nObjectName: 101\r\nAuths: 101-auth\r\n\r\n');
          socket.write('Event: EndpointDetailComplete\r\nEventList: Complete\r\n\r\n');
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const stop = () => new Promise((resolve) => {
    for (const socket of sockets) socket.destroy();
    server.close(() => resolve());
  });
  return { port: server.address().port, actions, stop };
}

test('pbxSyncService: AMI sync reports unconfigured credentials instead of timing out', async () => {
  const { syncExtensionsFromAsterisk } = require('../dist/services/pbxSyncService');
  const res = await syncExtensionsFromAsterisk({ host: '', port: 5038, username: '', secret: '' });
  assert.equal(res.success, false);
  assert.match(res.message, /not all configured/);
});

test('pbxSyncService: AMI sync logs in over the Asterisk Manager Interface and imports extensions', async () => {
  const { syncExtensionsFromAsterisk } = require('../dist/services/pbxSyncService');
  const server = await startFakeAmiServer('admin', 's3cret');
  try {
    const rejected = await syncExtensionsFromAsterisk({ host: '127.0.0.1', port: server.port, username: 'admin', secret: 'wrong' });
    assert.equal(rejected.success, false);
    assert.match(rejected.message, /Authentication failed for user "admin"/);

    const res = await syncExtensionsFromAsterisk({ host: '127.0.0.1', port: server.port, username: 'admin', secret: 's3cret', pbxId: 'default' });
    assert.equal(res.success, true, res.message);
    assert.equal(res.count, 1);

    const row = systemDb.prepare('SELECT extension, display_name, sip_password FROM extensions WHERE extension = ?').get('101');
    assert.ok(row, 'extension 101 should be stored');
    assert.equal(row.display_name, 'Test User');
    assert.equal(decryptSecret(row.sip_password), 'pw101', 'the SIP secret must be pulled from the PBX and stored encrypted at rest');

    assert.ok(server.actions.some((action) => /^Action: Login\r\nUsername: admin/m.test(action)), 'a Login action must be sent');
    assert.ok(server.actions.some((action) => /^Action: SIPshowpeer/m.test(action)), 'a per-peer secret query must be sent when the listing has no secret');
    assert.ok(server.actions.some((action) => /Command: pjsip show auth 101-auth/.test(action)), 'the real PJSIP auth object name from the listing must be queried');
  } finally {
    systemDb.prepare('DELETE FROM extensions WHERE extension = ?').run('101');
    await server.stop();
  }
});

test('pbxSyncService: AMI sync ignores FreePBX /AMPUSER/<ext>/password and stores /secret as SIP credential', async () => {
  const { syncExtensionsFromAsterisk } = require('../dist/services/pbxSyncService');
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    socket.write('Asterisk Call Manager/1.1\r\n');
    socket.on('data', (chunk) => {
      for (const action of chunk.toString('utf-8').split('\r\n\r\n').filter(Boolean)) {
        if (/^Action: Login/m.test(action)) {
          socket.write('Response: Success\r\nMessage: Authentication accepted\r\n\r\n');
        } else if (/^Action: SIPpeers/m.test(action)) {
          // Deliberately emit Secret before Peer to verify field-order independence.
          socket.write('Event: PeerEntry\r\nDescription: Reverse Order\r\nSecret: RealSipSecret557\r\nPeer: 557\r\n\r\n');
        } else if (/database show AMPUSER/i.test(action)) {
          // FreePBX stores the portal/voicemail password here (often the
          // extension number) and the actual SIP credential under /secret.
          socket.write('Response: Follows\r\nPrivilege: Command\r\n');
          socket.write('/AMPUSER/555/password : 555\r\n');
          socket.write('/AMPUSER/555/secret : RealSipSecret555\r\n');
          socket.write('/AMPUSER/556/secret : RealSipSecret556\r\n');
          socket.write('/AMPUSER/556/password : 556\r\n');
          socket.write('--END COMMAND--\r\n\r\n');
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const res = await syncExtensionsFromAsterisk({ host: '127.0.0.1', port: server.address().port, username: 'admin', secret: 's3cret', pbxId: 'default' });
    assert.equal(res.success, true, res.message);
    const expected = {
      '555': 'RealSipSecret555',
      '556': 'RealSipSecret556',
      '557': 'RealSipSecret557'
    };
    for (const [ext, secret] of Object.entries(expected)) {
      const row = systemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?').get(ext);
      assert.ok(row, `extension ${ext} should be imported`);
      assert.equal(decryptSecret(row.sip_password), secret, `extension ${ext} must use its own real SIP secret`);
    }
    const row557 = systemDb.prepare('SELECT display_name FROM extensions WHERE extension = ?').get('557');
    assert.equal(row557.display_name, 'Reverse Order');
  } finally {
    systemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?, ?)').run('555', '556', '557');
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test('pbxSyncService: AMI sync fails fast when the port answers with HTTP instead of AMI', async () => {
  const { syncExtensionsFromAsterisk } = require('../dist/services/pbxSyncService');
  const sockets = new Set();
  // Mimics a web/API port: it replies to anything that connects, but never with an AMI banner.
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.on('close', () => sockets.delete(socket));
    socket.write('HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const startedAt = Date.now();
    const res = await syncExtensionsFromAsterisk({ host: '127.0.0.1', port: server.address().port, username: 'admin', secret: 's3cret' });
    assert.equal(res.success, false);
    assert.match(res.message, /non-AMI response/);
    assert.ok(Date.now() - startedAt < 8000, 'must not wait for the 10 second timeout');
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

test('pbxSyncService: AMI sync names the target and a hint when the connection is refused', async () => {
  const { syncExtensionsFromAsterisk } = require('../dist/services/pbxSyncService');
  // Reserve a free port and release it again so nothing is listening there.
  const probe = net.createServer();
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const port = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));

  const res = await syncExtensionsFromAsterisk({ host: '127.0.0.1', port, username: 'admin', secret: 's3cret' });
  assert.equal(res.success, false);
  assert.ok(res.message.includes(`127.0.0.1:${port}`), 'the message must name host:port');
  assert.match(res.message, /AMI port/);
});

test('pbxSyncService: extensions deleted by an admin stay ignored until re-added', () => {
  const { filterIgnoredExtensions } = require('../dist/services/pbxSyncService');
  const { ignoreExtension, clearIgnoredExtension } = require('../dist/database/systemDb');
  const exts = [
    { extension: '104', username: '104', displayName: '104' },
    { extension: '500', username: '500', displayName: '500' }
  ];
  ignoreExtension('104', 'unit test');
  try {
    assert.deepEqual(filterIgnoredExtensions(exts).map((e) => e.extension), ['500'], 'a deleted extension must not be recreated by sync');
  } finally {
    clearIgnoredExtension('104');
  }
  assert.deepEqual(filterIgnoredExtensions(exts).map((e) => e.extension), ['104', '500'], 're-adding clears the ignore entry');
});

test('firmwareService: firmware paths can never escape the firmware directory', () => {
  const { sanitizeFolder, findFirmwareFile } = require('../dist/services/firmwareService');
  assert.equal(sanitizeFolder('..'), '_');
  assert.equal(sanitizeFolder('.'), '_');
  assert.equal(sanitizeFolder('../..'), '_');
  assert.equal(sanitizeFolder('yealink'), 'yealink');
  assert.equal(findFirmwareFile('..', 'system.db'), null, 'path traversal must be rejected');
  assert.equal(findFirmwareFile('..', '..'), null);
});

test('config: deployment values come from the environment only (no built-in host, account or license key)', () => {
  const cfg = require('../dist/config');
  assert.equal(cfg.SERVER_DOMAIN, (process.env.SERVER_DOMAIN || '').trim());
  assert.equal(cfg.DEFAULT_PBX_SERVER, (process.env.PBX_SERVER || '').trim());
  assert.equal(cfg.LICENSE_KEY, (process.env.LICENSE_KEY || '').trim());

  const { defaultServerConfig } = require('../dist/types/models');
  assert.equal(defaultServerConfig.pbx_server, '');
  assert.equal(defaultServerConfig.data_handler_url, '');
  assert.equal(defaultServerConfig.api_host, '');
  assert.equal(defaultServerConfig.api_user, '');
});

test('socketService: chat payload normalization accepts MSuite SIP snake_case and legacy camelCase', () => {
  const { normalizeChatMessagePayload } = require('../dist/services/socketService');

  const snake = normalizeChatMessagePayload({
    conversation_id: ' 999922 ',
    sender_id: '999921',
    message_type: 'file',
    content: '/files/abc',
    file_name: 'report.pdf',
    file_size: '2048'
  });
  assert.deepEqual(snake, {
    conversationId: '999922',
    senderId: '999921',
    messageType: 'file',
    content: '/files/abc',
    fileName: 'report.pdf',
    fileSize: 2048,
    fileId: undefined
  });

  const camel = normalizeChatMessagePayload({
    conversationId: 'dm_999921_999922',
    senderId: '999921',
    messageType: 'text',
    content: 'hello',
    fileName: 'a.txt',
    fileSize: 12,
    fileId: 'file-1'
  });
  assert.equal(camel.conversationId, 'dm_999921_999922');
  assert.equal(camel.messageType, 'text');
  assert.equal(camel.fileName, 'a.txt');
  assert.equal(camel.fileSize, 12);
  assert.equal(camel.fileId, 'file-1');
});

function connectRawSocketIo(wsUrl, auth) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    const events = [];
    const waiters = new Set();

    const settle = (name, payload) => {
      for (const waiter of Array.from(waiters)) {
        if (waiter.name === name && waiter.predicate(payload)) {
          waiters.delete(waiter);
          clearTimeout(waiter.timer);
          waiter.resolve(payload);
          return true;
        }
      }
      return false;
    };

    const connectTimer = setTimeout(() => reject(new Error('Socket.IO connect timeout')), 5000);
    ws.addEventListener('message', (event) => {
      const text = String(event.data);
      if (text === '2') {
        if (ws.readyState === 1) ws.send('3');
        return;
      }
      if (text.startsWith('0')) {
        if (ws.readyState === 1) ws.send('40' + JSON.stringify(auth));
        return;
      }
      if (text.startsWith('44')) {
        clearTimeout(connectTimer);
        reject(new Error(`Socket.IO rejected connection: ${text}`));
        return;
      }
      if (text.startsWith('40')) {
        clearTimeout(connectTimer);
        resolve({
          emit(name, ...args) {
            if (ws.readyState === 1) ws.send('42' + JSON.stringify([name, ...args]));
          },
          waitFor(name, predicate = () => true, timeoutMs = 4000) {
            const index = events.findIndex((entry) => entry.name === name && predicate(entry.payload));
            if (index >= 0) {
              return Promise.resolve(events.splice(index, 1)[0].payload);
            }
            return new Promise((res, rej) => {
              const waiter = { name, predicate, timer: null };
              waiter.resolve = (payload) => {
                clearTimeout(waiter.timer);
                res(payload);
              };
              waiter.timer = setTimeout(() => {
                waiters.delete(waiter);
                rej(new Error(`Timed out waiting for ${name}; saw ${JSON.stringify(events.map((entry) => entry.name))}`));
              }, timeoutMs);
              waiters.add(waiter);
            });
          },
          close() {
            try { ws.close(); } catch {}
          }
        });
        return;
      }
      if (text.startsWith('42')) {
        try {
          const [name, payload] = JSON.parse(text.slice(2));
          if (name && !settle(name, payload)) {
            events.push({ name, payload });
          }
        } catch {}
      }
    });
    ws.addEventListener('error', () => {
      clearTimeout(connectTimer);
      reject(new Error('Socket.IO WebSocket connection error'));
    });
  });
}

test('end-to-end: stock MSuite SIP token supports socket chat and media upload', async (t) => {
  if (typeof WebSocket === 'undefined') {
    t.skip('Global WebSocket is unavailable on this Node.js version');
    return;
  }

  const express = require('express');
  const http = require('http');
  const { initializeSocketService } = require('../dist/services/socketService');
  const chatFilesRouter = require('../dist/routes/chatFiles').default;
  const { MSUITE_CLIENT_TOKEN } = require('../dist/config');
  const { VaultStore } = require('../dist/database/vaultDb');
  const vaultDb = require('../dist/database/vaultDb').default;
  const localSystemDb = require('../dist/database/systemDb').default;

  const extA = '999921';
  const extB = '999922';
  const cleanup = () => {
    localSystemDb.prepare('DELETE FROM extension_presence WHERE extension IN (?, ?)').run(extA, extB);
    localSystemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?)').run(extA, extB);
    vaultDb.prepare('DELETE FROM messages WHERE conversation_id IN (?, ?)').run(extA, extB);
    const files = vaultDb.prepare('SELECT stored_path FROM media_vault_files WHERE uploaded_by IN (?, ?)').all(extA, extB);
    for (const file of files) {
      try { fs.unlinkSync(file.stored_path); } catch {}
    }
    vaultDb.prepare('DELETE FROM media_vault_files WHERE uploaded_by IN (?, ?)').run(extA, extB);
  };

  cleanup();
  const insertExt = localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active) VALUES (?, ?, ?, ?, 1)'
  );
  insertExt.run(extA, extA, encryptSecret('MSuitePassA!21'), 'MSuite Ext A');
  insertExt.run(extB, extB, encryptSecret('MSuitePassB!22'), 'MSuite Ext B');

  const app = express();
  app.use(chatFilesRouter);
  const server = http.createServer(app);
  const io = initializeSocketService(server);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = `ws://127.0.0.1:${port}/socket.io/?EIO=4&transport=websocket`;
  const sockets = [];

  try {
    assert.equal(MSUITE_CLIENT_TOKEN, 'UClDFZpFu1gj7I8oGmKVsOvzGTqSFwq3jpcgLoC2ApmkyZTjpq1ftIZmJ5EMoshE');
    const sender = await connectRawSocketIo(wsUrl, { token: MSUITE_CLIENT_TOKEN });
    sockets.push(sender);
    const recipient = await connectRawSocketIo(wsUrl, { token: MSUITE_CLIENT_TOKEN });
    sockets.push(recipient);

    // Stock MSuite SIP joins its own extension inbox and the selected chat room before sending.
    recipient.emit('join_conversation', extB);
    await new Promise((resolve) => setTimeout(resolve, 100));
    sender.emit('join_conversation', extA);
    sender.emit('join_conversation', extB);
    await new Promise((resolve) => setTimeout(resolve, 100));

    const content = 'Hello from MSuite SIP snake_case';
    sender.emit('send_message', {
      conversation_id: extB,
      sender_id: extA,
      message_type: 'text',
      content
    });

    const [senderEcho, recipientMessage] = await Promise.all([
      sender.waitFor('receive_message', (payload) => payload?.content === content && payload?.conversation_id === extB),
      recipient.waitFor('receive_message', (payload) => payload?.content === content && payload?.conversation_id === extB)
    ]);
    assert.equal(senderEcho.sender_id, extA);
    assert.equal(senderEcho.message_type, 'text');
    assert.equal(recipientMessage.sender_id, extA);
    assert.equal(recipientMessage.conversation_id, extB);

    const history = VaultStore.getRecentMessages(extB, 1);
    assert.equal(history.length, 1);
    assert.equal(history[0].content, content);
    assert.equal(history[0].sender_id, extA);

    // Two-way chat: the recipient's reply to the sender's extension must be
    // delivered to the sender's own-extension room and echoed to the recipient.
    const reply = 'Reply from MSuite SIP recipient';
    recipient.emit('send_message', {
      conversation_id: extA,
      sender_id: extB,
      message_type: 'text',
      content: reply
    });
    const [replyEcho, replyReceived] = await Promise.all([
      recipient.waitFor('receive_message', (payload) => payload?.content === reply && payload?.conversation_id === extA),
      sender.waitFor('receive_message', (payload) => payload?.content === reply && payload?.conversation_id === extA)
    ]);
    assert.equal(replyEcho.sender_id, extB);
    assert.equal(replyReceived.sender_id, extB);

    // Stock client uploads multipart media using Bearer <DefaultToken>.
    const form = new FormData();
    form.append('file', new Blob(['hello media'], { type: 'text/plain' }), 'hello.txt');
    form.append('conversationId', extB);
    form.append('senderId', extA);
    const uploadResponse = await fetch(`${baseUrl}/files/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${MSUITE_CLIENT_TOKEN}` },
      body: form
    });
    assert.equal(uploadResponse.status, 200);
    const uploadBody = await uploadResponse.json();
    assert.equal(uploadBody.success, true);
    assert.match(uploadBody.url, /^\/files\//);
    const storedFile = vaultDb.prepare(
      'SELECT uploaded_by, conversation_id, original_name FROM media_vault_files WHERE file_id = ?'
    ).get(uploadBody.fileId);
    assert.equal(storedFile.uploaded_by, extA);
    assert.equal(storedFile.conversation_id, extB);
    assert.equal(storedFile.original_name, 'hello.txt');

    // Stock client sends the uploaded URL as a snake_case file message.
    const fileContent = uploadBody.url;
    sender.emit('send_message', {
      conversation_id: extB,
      sender_id: extA,
      message_type: 'file',
      content: fileContent,
      file_name: 'hello.txt',
      file_size: 11
    });
    const fileBroadcast = await recipient.waitFor('receive_message', (payload) => payload?.content === fileContent);
    assert.equal(fileBroadcast.message_type, 'file');
    assert.equal(fileBroadcast.file_name, 'hello.txt');
    assert.equal(fileBroadcast.file_size, 11);

    // Bound extension still cannot join an unrelated direct conversation room.
    sender.emit('join_conversation', `dm_${extB}_999999`);
    const denied = await sender.waitFor('error', (payload) => /Not authorized/.test(payload?.message || ''));
    assert.match(denied.message, /direct conversation/);
  } finally {
    for (const socket of sockets) socket.close();
    await new Promise((resolve) => io.close(() => resolve()));
    try { server.closeAllConnections(); } catch {}
    cleanup();
  }
});

test('MSuite SIP contract: provisioning decrypts with X-CKM-App-Secret on every POST endpoint', async () => {
  const express = require('express');
  const http = require('http');
  const { encryptSecret, decryptTransportEnvelope } = require('../dist/services/credentialCrypto');
  const { assignUserLicense } = require('../dist/services/licenseService');
  const { replacePinForExtension } = require('../dist/services/pinService');
  const { MSUITE_CLIENT_TOKEN } = require('../dist/config');
  const softphoneProvisionRouter = require('../dist/routes/softphoneProvision').default;
  const localSystemDb = require('../dist/database/systemDb').default;

  const ext = '999931';
  const sipSecret = 'MSuiteSipSecret!31';
  const cleanup = () => {
    localSystemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM user_licenses WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  };
  cleanup();
  localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active) VALUES (?, ?, ?, ?, 1)'
  ).run(ext, ext, encryptSecret(sipSecret), 'MSuite Contract');
  assignUserLicense({ extension: ext, plan: 'standard', maxDevices: 0 });

  const app = express();
  app.use(express.json());
  app.use(softphoneProvisionRouter);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const endpoints = [
      (pin) => `/sip/provision/${pin}`,
      (pin) => `/sip/register/${pin}`,
      (pin) => `/sip/autoprovision/${pin}`,
      (pin) => `/sip/details/${pin}`,
      () => '/api/v1/provision'
    ];

    for (const buildPath of endpoints) {
      const pin = replacePinForExtension(ext, new Date(Date.now() + 3600_000).toISOString());
      const pathName = buildPath(pin);
      const res = await fetch(`${baseUrl}${pathName}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'MerlinSIP/1.4.1',
          'X-CKM-Encryption': 'CKM-ENC-V1',
          'X-CKM-App-Secret': MSUITE_CLIENT_TOKEN
        },
        body: JSON.stringify({ code: pin })
      });
      assert.equal(res.status, 200, `${pathName} must provision successfully`);
      const body = await res.json();
      assert.equal(body.ok, true, `${pathName} ok flag`);
      assert.equal(body.success, true, `${pathName} success flag`);
      assert.equal(body.sip, undefined, `${pathName} must honour X-CKM-Encryption strict mode`);

      // Mirror ProvisioningService.TryDecryptEnvelope: key uses the app secret
      // sent in X-CKM-App-Secret plus the 8-digit PIN, not a server-only secret.
      const decrypted = decryptTransportEnvelope(body.encrypted_sip, `${MSUITE_CLIENT_TOKEN}:${pin}`);
      assert.equal(decrypted.extension, ext);
      assert.equal(decrypted.username, ext);
      assert.equal(decrypted.auth_name, ext);
      assert.equal(decrypted.password, sipSecret);
      assert.equal(decrypted.display_name, 'MSuite Contract');
      assert.ok(Number.isInteger(decrypted.port) && decrypted.port > 0, 'decrypted SIP port');
      assert.equal(typeof decrypted.server, 'string');

      assert.equal(body.license.active, true);
      assert.match(body.license.local_key, /^CKM-LOCAL-PIN-/);
      assert.equal(typeof body.license.license_key, 'string');
      assert.equal(typeof body.branding.brand_name, 'string');
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});

test('MSuite SIP contract: config sync, contacts, and presence auth match the desktop client', async () => {
  const express = require('express');
  const http = require('http');
  const { encryptSecret } = require('../dist/services/credentialCrypto');
  const { MSUITE_CLIENT_TOKEN } = require('../dist/config');
  const softphoneProvisionRouter = require('../dist/routes/softphoneProvision').default;
  const directoryRouter = require('../dist/routes/directory').default;
  const clientCommsRouter = require('../dist/routes/clientComms').default;
  const localSystemDb = require('../dist/database/systemDb').default;

  const extA = '999932';
  const extB = '999933';
  const extC = '999934';
  const passA = 'MSuitePassA!32';
  const bookName = `MSuite Contract Book ${Date.now()}`;
  let bookId = null;

  const cleanup = () => {
    localSystemDb.prepare('DELETE FROM extension_presence WHERE extension IN (?, ?, ?)').run(extA, extB, extC);
    if (bookId) {
      localSystemDb.prepare('DELETE FROM address_book_contacts WHERE address_book_id = ?').run(bookId);
      localSystemDb.prepare('DELETE FROM address_book_extensions WHERE address_book_id = ?').run(bookId);
      localSystemDb.prepare('DELETE FROM shared_address_books WHERE id = ?').run(bookId);
    }
    localSystemDb.prepare('DELETE FROM address_book_extensions WHERE extension IN (?, ?, ?)').run(extA, extB, extC);
    localSystemDb.prepare("DELETE FROM pbx_directory_contacts WHERE pbx_id = 'default' AND number = '5557777'").run();
    localSystemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?, ?)').run(extA, extB, extC);
  };
  cleanup();

  const insertExt = localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, email, is_active) VALUES (?, ?, ?, ?, ?, 1)'
  );
  // Deliberately use a SIP auth username that differs from the extension to
  // prove the client's Basic auth works with its provisioned username.
  insertExt.run(extA, 'auth932', encryptSecret(passA), 'MSuite Contact A', 'a@example.com');
  insertExt.run(extB, extB, encryptSecret('MSuitePassB!33'), 'MSuite Contact B', 'b@example.com');
  insertExt.run(extC, extC, encryptSecret('MSuitePassC!34'), 'MSuite Desk C', 'desk@example.com');

  const book = localSystemDb.prepare(
    'INSERT INTO shared_address_books (name, description, include_assigned_extensions) VALUES (?, ?, 1)'
  ).run(bookName, 'Contract test');
  bookId = book.lastInsertRowid;
  localSystemDb.prepare('INSERT INTO address_book_extensions (address_book_id, extension) VALUES (?, ?)').run(bookId, extA);
  localSystemDb.prepare('INSERT INTO address_book_extensions (address_book_id, extension) VALUES (?, ?)').run(bookId, extB);
  localSystemDb.prepare(`
    INSERT INTO address_book_contacts (address_book_id, name, number, extension, mobile, email, company, department, notes)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(bookId, 'Desk Contact', extC, extC, '555-0199', 'desk@example.com', 'ACME', 'Ops', 'Contract note');
  localSystemDb.prepare(`
    INSERT INTO pbx_directory_contacts (pbx_id, external_id, name, number, extension, mobile, email, company, department, notes)
    VALUES ('default', 'pbx-row-1', 'PBX Synced Contact', '5557777', '', '', 'pbx@example.com', 'PBX Co', 'Support', 'From PBX API')
  `).run();

  const app = express();
  app.use(express.json());
  app.use(softphoneProvisionRouter);
  app.use(directoryRouter);
  app.use(clientCommsRouter);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Config sync consumed by MainWindow.CheckRemoteConfigAsync
    const syncRes = await fetch(`${baseUrl}/api/v1/config/sync`, {
      headers: { 'User-Agent': 'MerlinSIP/1.4.1' }
    });
    assert.equal(syncRes.status, 200);
    const syncBody = await syncRes.json();
    assert.equal(syncBody.ok, true);
    assert.equal(typeof syncBody.sip, 'object');
    assert.equal(typeof syncBody.data_handler.socket_url, 'string');
    assert.equal(syncBody.features.chat_enabled, true);
    assert.equal(syncBody.features.presence_enabled, true);
    assert.equal(typeof syncBody.branding.brand_name, 'string');

    // 2. Contacts request exactly as MainWindow.SyncRemoteDirectoryContactsAsync builds it
    const basicA = 'Basic ' + Buffer.from(`auth932:${passA}`).toString('base64');
    const contactsRes = await fetch(`${baseUrl}/api/v1/contacts?extension=${extA}`, {
      headers: {
        Authorization: basicA,
        'X-MerlinSIP-Extension': extA,
        'User-Agent': 'MerlinSIP/1.4.1'
      }
    });
    assert.equal(contactsRes.status, 200);
    const contactsBody = await contactsRes.json();
    assert.equal(Array.isArray(contactsBody.contacts), true);
    const colleague = contactsBody.contacts.find((c) => c.extension === extB);
    assert.ok(colleague, 'assigned colleague extension must be present');
    assert.equal(colleague.number, extB);
    assert.equal(colleague.address_book_name, bookName);
    const desk = contactsBody.contacts.find((c) => c.extension === extC);
    assert.ok(desk, 'address book contact must be present');
    assert.equal(desk.name, 'Desk Contact');
    assert.equal(desk.phone, '555-0199');
    assert.equal(desk.email, 'desk@example.com');
    assert.equal(desk.company, 'ACME');
    const pbxContact = contactsBody.contacts.find((c) => c.number === '5557777');
    assert.ok(pbxContact, 'PBX directory contacts pulled from the PBX API must be served to MSuite SIP');
    assert.equal(pbxContact.name, 'PBX Synced Contact');
    assert.equal(pbxContact.email, 'pbx@example.com');
    assert.equal(pbxContact.company, 'PBX Co');
    assert.equal(pbxContact.department, 'Support');
    assert.equal(pbxContact.address_book_name, 'PBX Directory');

    const noAuth = await fetch(`${baseUrl}/api/v1/contacts?extension=${extA}`);
    assert.equal(noAuth.status, 401);

    // 3. Presence REST auth: Basic for extension writes and the shipped client
    // token for reads.
    const setPresenceRes = await fetch(`${baseUrl}/api/v1/presence`, {
      method: 'POST',
      headers: { Authorization: basicA, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'busy', note: 'On a call' })
    });
    assert.equal(setPresenceRes.status, 200);
    const setPresenceBody = await setPresenceRes.json();
    assert.equal(setPresenceBody.presence.extension, extA);
    assert.equal(setPresenceBody.presence.status, 'busy');

    const getPresenceRes = await fetch(`${baseUrl}/api/v1/presence?extension=${extA}`, {
      headers: { Authorization: `Bearer ${MSUITE_CLIENT_TOKEN}` }
    });
    assert.equal(getPresenceRes.status, 200);
    const getPresenceBody = await getPresenceRes.json();
    assert.equal(getPresenceBody.presence.extension, extA);
    assert.equal(getPresenceBody.presence.status, 'busy');
    assert.equal(getPresenceBody.presence.note, 'On a call');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});

function startJsonContractServer(handler) {
  const http = require('node:http');
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let body = {};
      try { body = raw ? JSON.parse(raw) : {}; } catch {}
      const url = new URL(req.url, 'http://127.0.0.1');
      const result = handler({ method: req.method, path: url.pathname, query: url.searchParams, body });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result ?? {}));
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

test('pbxSyncService: Yeastar sync ignores 64-char web hashes and recovers plaintext SIP secrets', async () => {
  const { syncExtensionsFromYeastarApi } = require('../dist/services/pbxSyncService');
  const { encryptSecret, decryptSecret } = require('../dist/services/credentialCrypto');
  const localSystemDb = require('../dist/database/systemDb').default;

  const ext1 = '999941';
  const ext2 = '999942';
  const ext3 = '999943';
  const ext4 = '999946';
  const ext5 = '999948';
  const hashOne = 'a'.repeat(64);
  const hashTwo = 'b'.repeat(64);
  const hashThree = 'c'.repeat(64);
  const hashFive = 'e'.repeat(64);
  const cleanup = () => {
    localSystemDb.prepare("DELETE FROM pbx_directory_contacts WHERE pbx_id = 'pbx_contract'").run();
    localSystemDb.prepare('DELETE FROM extensions WHERE extension IN (?, ?, ?, ?, ?)').run(ext1, ext2, ext3, ext4, ext5);
  };
  cleanup();

  const insertExt = localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, pbx_id) VALUES (?, ?, ?, ?, ?)'
  );
  insertExt.run(ext1, ext1, encryptSecret(hashOne), 'Hash One', 'pbx_legacy');
  insertExt.run(ext2, ext2, encryptSecret(hashTwo), 'Hash Two', 'pbx_legacy');
  insertExt.run(ext3, ext3, encryptSecret(hashThree), 'Hash Three', 'pbx_legacy');
  insertExt.run(ext4, ext4, encryptSecret(ext4), 'Placeholder Four', 'pbx_legacy');
  insertExt.run(ext5, ext5, encryptSecret(hashFive), 'K2 V1 Five', 'pbx_legacy');

  const bulkItems = [
    { number: ext1, username: 'One', registername: ext1, registerpassword: hashOne, vmsecret: ext1, loginpassword: '1'.repeat(96) },
    { number: ext2, username: 'Two', registername: ext2, password: hashTwo, vmsecret: ext2 },
    { number: ext3, username: 'Three', registername: ext3, registerpassword: hashThree, vmsecret: ext3 },
    { number: ext4, username: 'Four', registername: ext4, registerpassword: 'RealSecretFour4', vmsecret: ext4, loginpassword: '2'.repeat(96) },
    { number: ext5, username: 'Five', registername: ext5, registerpassword: hashFive, vmsecret: ext5 }
  ];
  const singleItems = {
    [ext1]: { number: ext1, username: 'One', registername: ext1, regPassword: 'RealSecretOne1', vmsecret: ext1 },
    [ext2]: { number: ext2, username: 'Two', registername: ext2, password: hashTwo, vmsecret: ext2 },
    [ext3]: { number: ext3, username: 'Three', registername: ext3, password: hashThree, vmsecret: ext3 },
    [ext4]: { number: ext4, username: 'Four', registername: ext4, registerpassword: 'RealSecretFour4', vmsecret: ext4 },
    [ext5]: { number: ext5, username: 'Five', registername: ext5, registerpassword: hashFive, vmsecret: ext5 }
  };
  const openApiSecrets = {
    [ext1]: 'RealSecretOne1',
    [ext2]: 'RealSecretTwo2',
    [ext3]: hashThree,
    [ext4]: 'RealSecretFour4',
    [ext5]: hashFive
  };
  const seenPaths = [];
  const server = await startJsonContractServer(({ path, query, body }) => {
    seenPaths.push(`${path}${query.toString() ? `?${query.toString()}` : ''}`);
    if (path.endsWith('/login')) return { status: 'Success', token: 'tok' };
    // K2 API v1.1 returns the plaintext registerpassword for ext5 while v2 only returns a hash.
    if (path === '/api/v1.1.0/extension/query') {
      return { extinfos: [{ number: ext5, username: 'Five', registername: ext5, registerpassword: 'RealSecretFive5' }] };
    }
    if (path.endsWith('/extension/query')) {
      const single = body.number || body.extid;
      if (single && !String(single).endsWith('all')) {
        return { extinfos: [singleItems[String(single)]].filter(Boolean) };
      }
      return { extinfos: bulkItems };
    }
    if (path === '/openapi/v1.0/extension/getpassword') {
      const id = query.get('id');
      return { password: openApiSecrets[id] ?? '' };
    }
    if (path.endsWith('/phonebook/query')) {
      return {
        contacts: [{
          id: 'pbx-c1',
          name: 'PBX Front Desk',
          number: '5551234',
          email: 'frontdesk@example.com',
          company: 'Acme',
          department: 'Reception',
          notes: 'Pulled from PBX'
        }]
      };
    }
    return {};
  });

  try {
    const res = await syncExtensionsFromYeastarApi({
      pbxId: 'pbx_contract',
      type: 'yeastar_api',
      host: '127.0.0.1',
      port: server.address().port,
      username: 'api',
      secret: 'apipass',
      protocol: 'http',
      apiPath: 'api/v2.0.0',
      verifySsl: false
    });
    assert.equal(res.success, true, res.message);
    assert.match(res.message, /web-hash secret\(s\) replaced/);

    const stored1 = localSystemDb.prepare('SELECT sip_password, pbx_id FROM extensions WHERE extension = ?').get(ext1);
    const stored2 = localSystemDb.prepare('SELECT sip_password, pbx_id FROM extensions WHERE extension = ?').get(ext2);
    const stored3 = localSystemDb.prepare('SELECT sip_password, pbx_id FROM extensions WHERE extension = ?').get(ext3);
    const stored4 = localSystemDb.prepare('SELECT sip_password, pbx_id FROM extensions WHERE extension = ?').get(ext4);
    const stored5 = localSystemDb.prepare('SELECT sip_password, pbx_id FROM extensions WHERE extension = ?').get(ext5);
    assert.equal(decryptSecret(stored1.sip_password), 'RealSecretOne1', 'bulk web hash must be replaced via single query');
    assert.equal(decryptSecret(stored2.sip_password), 'RealSecretTwo2', 'web hash must be replaced via openapi getpassword');
    assert.equal(decryptSecret(stored3.sip_password), '', 'unresolvable web hash must be cleared, never stored/served');
    assert.equal(decryptSecret(stored4.sip_password), 'RealSecretFour4', 'registerpassword must fill the secret field');
    assert.equal(decryptSecret(stored5.sip_password), 'RealSecretFive5', 'K2 v1.1 plaintext registerpassword fallback must be used');
    assert.equal(stored1.pbx_id, 'pbx_contract');
    assert.match(res.message, /PBX directory contact\(s\) synced/);
    const storedContact = localSystemDb.prepare(
      "SELECT name, number, email, company, department, notes FROM pbx_directory_contacts WHERE pbx_id = 'pbx_contract' AND number = '5551234'"
    ).get();
    assert.ok(storedContact, 'PBX directory contacts must be stored locally');
    assert.equal(storedContact.name, 'PBX Front Desk');
    assert.equal(storedContact.email, 'frontdesk@example.com');
    assert.equal(storedContact.company, 'Acme');
    assert.equal(storedContact.department, 'Reception');
    assert.equal(storedContact.notes, 'Pulled from PBX');
    assert.ok(seenPaths.some((p) => p.startsWith('/openapi/v1.0/extension/getpassword')), 'openapi getpassword must be attempted for hash-only extensions');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});

test('pbxSyncService: restores missing SIP secret from local backup without touching the PBX', async () => {
  const { syncExtensionsFromYeastarApi } = require('../dist/services/pbxSyncService');
  const { encryptSecret, decryptSecret } = require('../dist/services/credentialCrypto');
  const { BACKUPS_DIR } = require('../dist/config');
  const localSystemDb = require('../dist/database/systemDb').default;

  const ext = '999947';
  const backupPath = path.join(BACKUPS_DIR, 'system-20991231-235958.db');
  const cleanup = () => {
    try { fs.unlinkSync(backupPath); } catch {}
    localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  };
  cleanup();
  localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, pbx_id, is_active) VALUES (?, ?, ?, ?, ?, 1)'
  ).run(ext, ext, encryptSecret('BackupSecret47'), 'Backup User', 'pbx_backup');
  await localSystemDb.backup(backupPath);
  localSystemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?').run(encryptSecret('f'.repeat(64)), ext);

  const hash = 'f'.repeat(64);
  const server = await startJsonContractServer(({ path: reqPath }) => {
    if (reqPath.endsWith('/login')) return { status: 'Success', token: 'tok' };
    if (reqPath.endsWith('/extension/query')) {
      return { extinfos: [{ number: ext, username: 'Backup User', registername: ext, password: hash }] };
    }
    if (reqPath === '/openapi/v1.0/extension/getpassword') return { password: hash };
    return {};
  });
  try {
    const res = await syncExtensionsFromYeastarApi({
      pbxId: 'pbx_backup',
      type: 'yeastar_api',
      host: '127.0.0.1',
      port: server.address().port,
      username: 'api',
      secret: 'apipass',
      protocol: 'http',
      apiPath: 'api/v2.0.0',
      verifySsl: false
    });
    assert.equal(res.success, true, res.message);
    assert.match(res.message, /recovered from local backup/);
    const row = localSystemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?').get(ext);
    assert.equal(decryptSecret(row.sip_password), 'BackupSecret47');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});

test('provisioning rejects 64-char web-hash secrets without claiming the PIN and succeeds once repaired', async () => {
  const express = require('express');
  const http = require('http');
  const localSystemDb = require('../dist/database/systemDb').default;
  const { encryptSecret, decryptTransportEnvelope } = require('../dist/services/credentialCrypto');
  const { assignUserLicense } = require('../dist/services/licenseService');
  const { replacePinForExtension, getActivePinForExtension } = require('../dist/services/pinService');
  const { MSUITE_CLIENT_TOKEN } = require('../dist/config');
  const softphoneProvisionRouter = require('../dist/routes/softphoneProvision').default;

  const ext = '999944';
  const cleanup = () => {
    localSystemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM user_licenses WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  };
  cleanup();
  localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active) VALUES (?, ?, ?, ?, 1)'
  ).run(ext, ext, encryptSecret('d'.repeat(64)), 'Hash Recovery User');
  assignUserLicense({ extension: ext, plan: 'standard', maxDevices: 0 });

  const app = express();
  app.use(express.json());
  app.use(softphoneProvisionRouter);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const pin = replacePinForExtension(ext, new Date(Date.now() + 3600_000).toISOString());
  const headers = {
    'Content-Type': 'application/json',
    'X-CKM-Encryption': 'CKM-ENC-V1',
    'X-CKM-App-Secret': MSUITE_CLIENT_TOKEN
  };

  try {
    const rejected = await fetch(`${baseUrl}/api/v1/provision`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ code: pin })
    });
    assert.equal(rejected.status, 404, 'web-hash secret must never be returned to the client');
    assert.equal((await rejected.json()).ok, false);
    assert.equal(getActivePinForExtension(ext)?.code, pin, 'invalid secret must not consume the PIN');

    localSystemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?')
      .run(encryptSecret(ext), ext);
    const placeholder = await fetch(`${baseUrl}/api/v1/provision`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ code: pin })
    });
    assert.equal(placeholder.status, 404, 'extension-number placeholder secret must never be returned to the client');
    assert.equal(getActivePinForExtension(ext)?.code, pin, 'placeholder secret must not consume the PIN');

    localSystemDb.prepare('UPDATE extensions SET sip_password = ? WHERE extension = ?')
      .run(encryptSecret('RealRecoverySecret44'), ext);
    const repaired = await fetch(`${baseUrl}/api/v1/provision`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ code: pin })
    });
    assert.equal(repaired.status, 200);
    const body = await repaired.json();
    const decrypted = decryptTransportEnvelope(body.encrypted_sip, `${MSUITE_CLIENT_TOKEN}:${pin}`);
    assert.equal(decrypted.password, 'RealRecoverySecret44');
    assert.equal(decrypted.extension, ext);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});

test('admin PIN flow refuses web-hash secrets without generating or overwriting a PBX secret', async () => {
  const express = require('express');
  const http = require('http');
  const localSystemDb = require('../dist/database/systemDb').default;
  const { encryptSecret, decryptSecret } = require('../dist/services/credentialCrypto');
  const { assignUserLicense } = require('../dist/services/licenseService');
  const adminRouter = require('../dist/routes/admin').default;

  const ext = '999945';
  const webHash = 'e'.repeat(64);
  const sessionToken = `contract-admin-${Date.now()}`;

  const adminUser = localSystemDb.prepare('SELECT id, role, permissions FROM admin_users WHERE is_active = 1 ORDER BY id LIMIT 1').get();
  assert.ok(adminUser, 'test database must have an admin user');

  const cleanup = () => {
    localSystemDb.prepare('DELETE FROM softphone_pins WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM user_licenses WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
    localSystemDb.prepare('DELETE FROM admin_sessions WHERE token = ?').run(sessionToken);
  };
  cleanup();
  localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, is_active) VALUES (?, ?, ?, ?, 1)'
  ).run(ext, ext, encryptSecret(webHash), 'Hash Readonly User');
  assignUserLicense({ extension: ext, plan: 'standard', maxDevices: 0 });
  localSystemDb.prepare('INSERT INTO admin_sessions (token, user_id, expires_at) VALUES (?, ?, ?)')
    .run(sessionToken, adminUser.id, new Date(Date.now() + 3600_000).toISOString());

  const app = express();
  app.use(express.json());
  app.use(adminRouter);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    for (const payload of [
      { extension: ext, expiryHours: 1 },
      { extension: ext, expiryHours: 1, provisionSecret: true }
    ]) {
      const res = await fetch(`${baseUrl}/api/admin/pins`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${sessionToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      assert.equal(res.status, 400);
      const body = await res.json();
      assert.equal(body.code, 'SIP_SECRET_INVALID');
      assert.equal(body.has_web_hash, true);
      assert.equal(body.canProvision, undefined, 'handler must not offer to rotate PBX secrets');
      assert.equal(body.secretAutoProvisioned, undefined);
    }
    const stored = localSystemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?').get(ext);
    assert.equal(decryptSecret(stored.sip_password), webHash, 'stored extension data must be untouched');
    const pin = localSystemDb.prepare('SELECT COUNT(*) AS c FROM softphone_pins WHERE extension = ?').get(ext);
    assert.equal(Number(pin.c), 0, 'no PIN may be issued for an unusable secret');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    cleanup();
  }
});


test('pbxSyncService: Yeastar hash-only response never overwrites an existing valid SIP secret', async () => {
  const { syncExtensionsFromYeastarApi } = require('../dist/services/pbxSyncService');
  const { encryptSecret, decryptSecret } = require('../dist/services/credentialCrypto');
  const localSystemDb = require('../dist/database/systemDb').default;

  const ext = '999949';
  const originalSecret = 'ExistingLiveSipSecret49';
  const yeastarHash = '9'.repeat(64);
  localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  localSystemDb.prepare(
    'INSERT INTO extensions (extension, sip_username, sip_password, display_name, pbx_id) VALUES (?, ?, ?, ?, ?)'
  ).run(ext, ext, encryptSecret(originalSecret), 'Existing Live User', 'pbx_preserve');

  const server = await startJsonContractServer(({ path: reqPath, body }) => {
    if (reqPath.endsWith('/login')) return { status: 'Success', token: 'tok' };
    if (reqPath.endsWith('/extension/query')) {
      if (reqPath === '/api/v1.1.0/extension/query') return { extinfos: [] };
      return { extinfos: [{ number: ext, username: 'Existing Live User', registername: ext, registerpassword: yeastarHash }] };
    }
    if (reqPath === '/openapi/v1.0/extension/getpassword') return { password: yeastarHash };
    return {};
  });

  try {
    const result = await syncExtensionsFromYeastarApi({
      pbxId: 'pbx_preserve',
      type: 'yeastar_api',
      host: '127.0.0.1',
      port: server.address().port,
      username: 'api',
      secret: 'apipass',
      protocol: 'http',
      apiPath: 'api/v2.0.0',
      verifySsl: false
    });
    assert.equal(result.success, true, result.message);
    const stored = localSystemDb.prepare('SELECT sip_password FROM extensions WHERE extension = ?').get(ext);
    assert.equal(decryptSecret(stored.sip_password), originalSecret,
      'hash-like PBX response must not erase or replace an existing valid SIP secret');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    localSystemDb.prepare('DELETE FROM extensions WHERE extension = ?').run(ext);
  }
});
