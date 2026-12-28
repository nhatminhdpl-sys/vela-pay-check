import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { validateIban } from '../src/iban.mjs';
import { crc16CcittFalse, validateEmvco } from '../src/emvco.mjs';
import { verifyWebhookHmac } from '../src/hmac.mjs';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'cli.mjs');

function runCli(args) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
    };
  }
}

function buildEmvcoPayload(bodyNoCrc) {
  const withTag63 = `${bodyNoCrc}6304`;
  return `${withTag63}${crc16CcittFalse(withTag63)}`;
}

// --- IBAN tests ---
test('valid German IBAN (with spaces)', () => {
  const res = validateIban('DE89 3704 0044 0532 0130 00');
  assert.equal(res.valid, true);
  assert.equal(res.country, 'DE');
  assert.equal(res.length, 22);
  assert.equal(res.mod97, 1);
});

test('valid UK IBAN', () => {
  const res = validateIban('GB29NWBK60161331926819');
  assert.equal(res.valid, true);
  assert.equal(res.country, 'GB');
  assert.equal(res.length, 22);
});

test('valid French IBAN', () => {
  const res = validateIban('FR7630006000011234567890189');
  assert.equal(res.valid, true);
  assert.equal(res.country, 'FR');
  assert.equal(res.length, 27);
});

test('invalid IBAN checksum fails Mod-97', () => {
  const res = validateIban('DE89370400440532013001');
  assert.equal(res.valid, false);
  assert.match(res.reason, /Mod-97/);
});

test('invalid IBAN length for country', () => {
  const res = validateIban('DE89370400440532013');
  assert.equal(res.valid, false);
  assert.match(res.reason, /length/i);
});

test('invalid IBAN syntax rejected', () => {
  const res = validateIban('1234567890');
  assert.equal(res.valid, false);
  assert.match(res.reason, /syntax/i);
});

// --- EMVCo QR tests ---
test('CRC-16/CCITT-FALSE matches standard 123456789 vector (29B1)', () => {
  assert.equal(crc16CcittFalse('123456789'), '29B1');
});

test('valid EMVCo QR payload parses MAI, currency, amount, country', () => {
  const maiValue = '0010A000000727';
  const body = `00020101021226${String(maiValue.length).padStart(2, '0')}${maiValue}53037045405500005802VN`;
  const qr = buildEmvcoPayload(body);
  const res = validateEmvco(qr);
  assert.equal(res.valid, true);
  assert.equal(res.currency, '704');
  assert.equal(res.amount, '50000');
  assert.equal(res.country, 'VN');
  assert.equal(res.merchantAccounts['26']['00'], 'A000000727');
});

test('tampered EMVCo QR payload fails CRC-16', () => {
  const body = '000201010211530398654041.005802BR';
  const qr = buildEmvcoPayload(body);
  const tampered = qr.replace('1.00', '9.00');
  const res = validateEmvco(tampered);
  assert.equal(res.valid, false);
  assert.match(res.reason, /CRC-16 mismatch/);
});

test('EMVCo QR missing Tag 63 fails', () => {
  const res = validateEmvco('0002010102115802VN');
  assert.equal(res.valid, false);
  assert.match(res.reason, /Tag 63/);
});

// --- Webhook HMAC tests ---
test('valid raw hex HMAC-SHA256 passes', () => {
  const payload = '{"event":"order.paid","amount":1200}';
  const secret = 'test-secret';
  const sig = createHmac('sha256', secret).update(payload).digest('hex');
  const res = verifyWebhookHmac({ secret, payload, sig });
  assert.equal(res.valid, true);
  assert.equal(res.format, 'hex');
});

test('tampered payload fails raw hex HMAC-SHA256', () => {
  const secret = 'test-secret';
  const sig = createHmac('sha256', secret).update('{"amount":100}').digest('hex');
  const res = verifyWebhookHmac({ secret, payload: '{"amount":999}', sig });
  assert.equal(res.valid, false);
  assert.match(res.reason, /mismatch/i);
});

test('valid Stripe-style t=...,v1=... signature passes inside replay window', () => {
  const now = 1766880100;
  const ts = 1766880000;
  const secret = 'wh_test_stripe';
  const payload = '{"id":"evt_1"}';
  const mac = createHmac('sha256', secret).update(`${ts}.${payload}`).digest('hex');
  const res = verifyWebhookHmac({
    secret,
    payload,
    sig: `t=${ts},v1=${mac}`,
    tolerance: 300,
    now,
  });
  assert.equal(res.valid, true);
  assert.equal(res.format, 'stripe');
  assert.equal(res.skewSeconds, 100);
});

test('expired Stripe-style timestamp fails replay window', () => {
  const now = 1766881000;
  const ts = 1766880000;
  const secret = 'wh_test_stripe';
  const payload = '{"id":"evt_1"}';
  const mac = createHmac('sha256', secret).update(`${ts}.${payload}`).digest('hex');
  const res = verifyWebhookHmac({
    secret,
    payload,
    sig: `t=${ts},v1=${mac}`,
    tolerance: 300,
    now,
  });
  assert.equal(res.valid, false);
  assert.match(res.reason, /tolerance/i);
});

test('valid Standard Webhooks whsec_ signature passes', () => {
  const now = 1766880050;
  const ts = 1766880000;
  const rawKey = Buffer.from('0123456789abcdef0123456789abcdef', 'utf8');
  const secret = `whsec_${rawKey.toString('base64')}`;
  const webhookId = 'msg_abc123';
  const payload = '{"type":"payment.succeeded"}';
  const mac = createHmac('sha256', rawKey).update(`${webhookId}.${ts}.${payload}`).digest('base64');
  const res = verifyWebhookHmac({
    secret,
    payload,
    sig: `v1,${mac}`,
    ts,
    webhookId,
    tolerance: 300,
    now,
  });
  assert.equal(res.valid, true);
  assert.equal(res.format, 'standard-webhooks');
});

// --- CLI exit code tests ---
test('CLI returns exit 0 on valid IBAN --json', () => {
  const r = runCli(['iban', 'DE89370400440532013000', '--json']);
  assert.equal(r.status, 0);
  const out = JSON.parse(r.stdout);
  assert.equal(out.valid, true);
  assert.equal(out.country, 'DE');
});

test('CLI returns exit 1 on invalid IBAN', () => {
  const r = runCli(['iban', 'DE89370400440532013001']);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^INVALID/);
});

test('CLI returns exit 2 on missing args or unknown subcommand', () => {
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli(['bogus']).status, 2);
  assert.equal(runCli(['hmac', '--secret', 'x']).status, 2);
});
