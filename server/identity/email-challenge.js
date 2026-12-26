'use strict';
// Email ownership proof only; never a login, MFA reset, or institution enrollment approval.
const { randomBytes, randomInt, createHmac, timingSafeEqual } = require('node:crypto');
const { id, normalizeStaffEmail } = require('./policy');
const TTL_MS = 10 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const PURPOSES = new Set(['student-email-verification', 'staff-invite-email-verification', 'staging-email-test']);
const contextOK = c => c && id(c.institutionId) && id(c.pendingId) && PURPOSES.has(c.purpose) &&
  typeof c.email === 'string' && normalizeStaffEmail(c.email) === c.email;
const validKey = k => Buffer.isBuffer(k) && k.length === 32;
const validTime = t => Number.isSafeInteger(t) && t >= 0;
const challengeIdOK = t => typeof t === 'string' && /^[a-f0-9]{48}$/.test(t);
const codeOK = t => typeof t === 'string' && /^\d{6}$/.test(t);
function digest(key, context, challengeId, expiresAt, otp) {
  return createHmac('sha256', key).update(JSON.stringify([
    'grs:email-ownership:v1', context.institutionId, context.pendingId, context.purpose,
    context.email, challengeId, expiresAt, otp
  ]), 'utf8').digest();
}
function createEmailChallenge(key, context, now) {
  if (!validKey(key) || !contextOK(context) || !validTime(now) || !validTime(now + TTL_MS)) {
    throw new Error('Invalid email challenge configuration');
  }
  const challengeId = randomBytes(24).toString('hex');
  const otp = String(randomInt(0, 1000000)).padStart(6, '0');
  const expiresAt = now + TTL_MS;
  return {
    // Return only to the private delivery path; never persist, log, or return from an API.
    otp,
    record: { challengeId, expiresAt, issuedAt: now, attempts: 0, consumedAt: null,
      digest: digest(key, context, challengeId, expiresAt, otp).toString('hex') }
  };
}
function matchesEmailChallenge(key, context, record, supplied, now) {
  if (!validKey(key) || !contextOK(context) || !record || !challengeIdOK(record.challengeId) ||
      !validTime(record.issuedAt) || !validTime(record.expiresAt) || record.expiresAt - record.issuedAt !== TTL_MS ||
      !validTime(now) || now < record.issuedAt || now >= record.expiresAt || record.consumedAt !== null ||
      !Number.isSafeInteger(record.attempts) || record.attempts < 0 || record.attempts >= MAX_ATTEMPTS ||
      typeof record.digest !== 'string' || !/^[a-f0-9]{64}$/.test(record.digest) || !codeOK(supplied)) return false;
  return timingSafeEqual(Buffer.from(record.digest, 'hex'), digest(key, context, record.challengeId, record.expiresAt, supplied));
}
// A caller must use an atomic compare-and-set on the exact pending identity, challenge ID,
// digest, attempt count, and unconsumed/expiry state to consume success or increment failure.
// The predicate does NOT mutate or consume anything and is not itself a replay/rate-limit defense.
module.exports = { createEmailChallenge, matchesEmailChallenge, TTL_MS, MAX_ATTEMPTS };
