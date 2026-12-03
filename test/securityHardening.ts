import assert from 'assert';
import { isPublicIpAddress, assertSafeDownloadUrl } from '../src/services/urlSafety';
import { AdminConfigInputSchema, GdprPolicySchema } from '../src/validators/schemas';

// 1. SSRF public IP checks
assert.strictEqual(isPublicIpAddress('8.8.8.8'), true);
assert.strictEqual(isPublicIpAddress('127.0.0.1'), false);
assert.strictEqual(isPublicIpAddress('10.0.0.1'), false);
assert.strictEqual(isPublicIpAddress('172.16.5.1'), false);
assert.strictEqual(isPublicIpAddress('192.168.1.10'), false);
assert.strictEqual(isPublicIpAddress('100.64.0.1'), false);
assert.strictEqual(isPublicIpAddress('169.254.169.254'), false);
assert.strictEqual(isPublicIpAddress('::1'), false);
assert.strictEqual(isPublicIpAddress('fe80::1'), false);
assert.strictEqual(isPublicIpAddress('fd12::1'), false);
assert.strictEqual(isPublicIpAddress('::ffff:127.0.0.1'), false);

// 2. Download URL SSRF safety checks
assert.doesNotThrow(() => assertSafeDownloadUrl('https://downloads.yealink.com/fw.rom'));
assert.throws(() => assertSafeDownloadUrl('file:///etc/passwd'));
assert.throws(() => assertSafeDownloadUrl('http://localhost:8080/internal'));
assert.throws(() => assertSafeDownloadUrl('http://169.254.169.254/latest/meta-data/'));
assert.throws(() => assertSafeDownloadUrl('http://metadata.google.internal/computeMetadata/v1/'));
assert.throws(() => assertSafeDownloadUrl('http://2130706433/'));

// 3. Schema validators
const badCfg = AdminConfigInputSchema.safeParse({ pbxServer: '', dataHandlerUrl: 'ftp://bad' });
assert.strictEqual(badCfg.success, false);
const goodCfg = AdminConfigInputSchema.safeParse({ pbxServer: 'pbx.example.com', dataHandlerUrl: 'https://handler.example.com' });
assert.strictEqual(goodCfg.success, true);

const badGdpr = GdprPolicySchema.safeParse({ chatDays: -1 });
assert.strictEqual(badGdpr.success, true); // clamped inside schema

console.log('MSuite-Handler security hardening assertions passed.');
