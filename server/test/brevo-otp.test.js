'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { createBrevoOtpSender } = require('../notifications/brevo-otp');
// Mock transport only. No requests to an email service, no actual mailboxes used.
const key = () => randomBytes(32).toString('hex');
const input = () => ({ email: 'mock-user@grs-fixture.net', purpose: 'student-email-verification', otp: '012345', expiresAt: Date.now() + 120000 });
const config = () => ({ apiKey: key(), senderEmail: 'mock-sender@grs-fixture.net', testRecipient: 'mock-user@grs-fixture.net' });
test('uses fixed HTTPS endpoint, verified sender config, text-only fixed template and one recipient', async () => {
  const cfg = config(), msg = input(); let called = 0;
  const sender = createBrevoOtpSender(cfg, async (url, opts) => {
    called++; assert.equal(url, 'https://api.brevo.com/v3/smtp/email'); assert.equal(opts.method, 'POST');
    assert.equal(opts.redirect, 'error'); assert.equal(opts.headers['api-key'], cfg.apiKey);
    const body = JSON.parse(opts.body); assert.deepEqual(body.to, [{ email: msg.email }]);
    assert.equal(body.sender.email, cfg.senderEmail); assert.deepEqual(body.headers, { 'X-Sib-Sandbox': 'drop' }); assert.match(body.textContent, /012345/);
    assert.equal(Object.hasOwn(body, 'htmlContent'), false); assert.ok(opts.signal);
    return { status: 201 };
  });
  assert.deepEqual(await sender.send(msg), { status: 'sandbox_validated' }); assert.equal(called, 1);
});
test('does not send invalid, expired, synthetic, or unsupported input', async () => {
  const sender = createBrevoOtpSender(config(), async () => { assert.fail('Unexpected network'); });
  for (const patch of [{ email: 'other@grs-fixture.net' }, { email: 'student@example.invalid' }, { email: 'nobody@example.com' }, { email: 'x@y.net\nBcc: z@y.net' }, { purpose: 'login' }, { otp: 'ABCDEF' }, { expiresAt: Date.now() - 1 }]) {
    await assert.rejects(sender.send({ ...input(), ...patch }), /Invalid or expiring/);
  }
});
test('returns sanitized categories, never retries ambiguous outcomes', async () => {
  for (const [status, category] of [[201, 'sandbox_validated'], [429, 'throttled'], [401, 'configuration_error'], [403, 'configuration_error'], [400, 'rejected'], [503, 'unknown'], [null, 'unknown']]) {
    let called = 0;
    const sender = createBrevoOtpSender(config(), async () => { called++; if (status === null) throw Error('sensitive raw error'); return { status, json: () => assert.fail('Provider body must not be read') }; });
    assert.deepEqual(await sender.send(input()), { status: category }); assert.equal(called, 1);
  }
});

test('controlled delivery cannot be enabled without a quota reservation and never sends when denied', async () => {
  assert.throws(() => createBrevoOtpSender({ ...config(), mode: 'controlled-test' }), /Invalid transactional/);
  const reject = async () => { assert.fail('Unexpected provider call'); };
  for (const [reserveSlot, status] of [[async () => false, 'test_quota_exhausted'], [async () => { throw Error('private'); }, 'test_quota_unavailable']]) {
    const sender = createBrevoOtpSender({ ...config(), mode: 'controlled-test', reserveSlot }, reject);
    assert.deepEqual(await sender.send({...input(), purpose:'staging-email-test'}), { status });
  }
  let reserved = false;
  const sender = createBrevoOtpSender({ ...config(), mode: 'controlled-test', reserveSlot: async ({ limit, day }) => { assert.equal(limit, 3); assert.match(day, /^\d{4}-\d{2}-\d{2}$/); reserved = true; return true; } }, async (url, opts) => {
    assert.equal(reserved, true); assert.equal(Object.hasOwn(JSON.parse(opts.body), 'headers'), false); return { status: 201 };
  });
  assert.deepEqual(await sender.send({...input(), purpose:'staging-email-test'}), { status: 'accepted' });
});
