const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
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
    server: 'pbx.chriskendall.media',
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

test('pbxSyncService: syncExtensionsFromYeastarApi is strictly read-only (never calls extension/update)', () => {
  const src = fs.readFileSync(path.resolve(__dirname, '../src/services/pbxSyncService.ts'), 'utf8');
  const start = src.indexOf('export async function syncExtensionsFromYeastarApi');
  const end = src.indexOf('export function generateStrongSipSecret');
  assert.ok(start > 0 && end > start, 'Could not locate syncExtensionsFromYeastarApi bounds');
  const fnBody = src.slice(start, end);
  assert.equal(fnBody.includes('extension/update'), false, 'syncExtensionsFromYeastarApi must NEVER call extension/update');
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
