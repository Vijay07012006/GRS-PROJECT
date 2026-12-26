'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { createEmailChallenge, matchesEmailChallenge, TTL_MS, MAX_ATTEMPTS } = require('../identity/email-challenge');
const id = () => randomBytes(12).toString('hex');
function fixture() {
  const context = { institutionId: id(), pendingId: id(), email: 'student@example.invalid', purpose: 'student-email-verification' };
  const now = Date.now(), key = randomBytes(32);
  return { context, now, key, ...createEmailChallenge(key, context, now) };
}
test('email ownership challenge uses distinct random IDs, six digits and keyed digest only', () => {
  const { context, now, key, record, otp } = fixture();
  assert.match(otp, /^\d{6}$/); assert.equal(record.expiresAt - now, TTL_MS);
  assert.equal(Object.hasOwn(record, 'otp'), false); assert.match(record.digest, /^[a-f0-9]{64}$/);
  assert.notEqual(createEmailChallenge(key, context, now).record.challengeId, record.challengeId);
  assert.equal(matchesEmailChallenge(key, context, record, otp, now), true);
  assert.equal(matchesEmailChallenge(key, context, record, String((Number(otp) + 1) % 1000000).padStart(6, '0'), now), false);
});
test('proof is bound to tenant, pending subject, email, purpose, key, and challenge ID', () => {
  const { context, now, key, record, otp } = fixture();
  const changes = { institutionId: id(), pendingId: id(), email: 'other@example.invalid', purpose: 'staff-invite-email-verification' };
  for (const [field, value] of Object.entries(changes)) assert.equal(matchesEmailChallenge(key, { ...context, [field]: value }, record, otp, now), false);
  assert.equal(matchesEmailChallenge(randomBytes(32), context, record, otp, now), false);
  assert.equal(matchesEmailChallenge(key, context, { ...record, challengeId: randomBytes(24).toString('hex') }, otp, now), false);
});
test('expired, tampered, consumed, malformed and exhausted challenges fail closed', () => {
  const { context, now, key, record, otp } = fixture();
  assert.equal(matchesEmailChallenge(key, context, record, otp, now + TTL_MS - 1), true);
  assert.equal(matchesEmailChallenge(key, context, record, otp, now + TTL_MS), false);
  assert.equal(matchesEmailChallenge(key, context, record, otp, now - 1), false);
  for (const patch of [{ consumedAt: now }, { attempts: MAX_ATTEMPTS }, { attempts: -1 }, { digest: 'wrong' }, { expiresAt: record.expiresAt + 1 }, { expiresAt: record.expiresAt + 1, issuedAt: now + 1 }]) {
    assert.equal(matchesEmailChallenge(key, context, { ...record, ...patch }, otp, now + 2), false);
  }
  for (const malformed of [null, '12345', 123456, '１２３４５６']) assert.equal(matchesEmailChallenge(key, context, record, malformed, now), false);
  assert.throws(() => createEmailChallenge(Buffer.alloc(1), context, now), /Invalid email challenge configuration/);
  assert.throws(() => createEmailChallenge(key, { ...context, purpose: 'login' }, now), /Invalid email challenge configuration/);
});
