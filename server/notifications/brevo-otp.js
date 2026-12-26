'use strict';
const { normalizeStaffEmail } = require('../identity/policy');
const STAGING_DAILY_LIMIT = 3;
const ENDPOINT = 'https://api.brevo.com/v3/smtp/email';
const purposes = Object.freeze({
  'student-email-verification': 'Verify your GRS student email',
  'staff-invite-email-verification': 'Verify your GRS staff invitation email',
  'staging-email-test': 'GRS private email delivery test'
});
function actualEmail(value) {
  return typeof value === 'string' && normalizeStaffEmail(value) === value &&
    !/\.(?:invalid|test|example|localhost)$/.test(value) &&
    !/@example\.(?:com|net|org)$/.test(value);
}
function createBrevoOtpSender({ apiKey, senderEmail, testRecipient, mode = 'sandbox', reserveSlot } = {}, fetchImpl = fetch) {
  if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 256 ||
      !/^[\x21-\x7e]+$/.test(apiKey) || !actualEmail(senderEmail) || !actualEmail(testRecipient) ||
      !['sandbox', 'controlled-test'].includes(mode) || (mode === 'controlled-test' && typeof reserveSlot !== 'function') || typeof fetchImpl !== 'function') {
    throw new Error('Invalid transactional email configuration');
  }
  async function send({ email, purpose, otp, expiresAt } = {}) {
    if (!actualEmail(email) || email !== testRecipient || !Object.hasOwn(purposes, purpose) || typeof otp !== 'string' ||
        !/^\d{6}$/.test(otp) || !Number.isSafeInteger(expiresAt) || expiresAt - Date.now() < 60000 ||
        expiresAt - Date.now() > 600000) throw new Error('Invalid or expiring email delivery');
    if (mode === 'controlled-test') {
      if (purpose !== 'staging-email-test') throw new Error('Invalid or expiring email delivery');
      // Reserve BEFORE any provider call. A failed or ambiguous call still counts.
      // The caller must implement a durable atomic quota reservation shared across replicas.
      try {
        if (await reserveSlot({ limit: STAGING_DAILY_LIMIT, day: new Date().toISOString().slice(0, 10) }) !== true) return { status: 'test_quota_exhausted' };
      } catch { return { status: 'test_quota_unavailable' }; }
    }
    const textContent = purpose === 'staging-email-test' ? `Your GRS private staging test code is ${otp}.\n\nThis code expires shortly and can only be used once in the protected staging email test panel. It does not grant a login, change a password, or create an account. Do not share it.` : `Your GRS email verification code is ${otp}.\n\nThe code expires shortly and can only be used once. It verifies email ownership, not institutional enrollment. If you did not request this code, ignore this message. Never share this code.`;
    try {
      const response = await fetchImpl(ENDPOINT, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
        headers: { 'accept': 'application/json', 'api-key': apiKey, 'content-type': 'application/json' },
        body: JSON.stringify({ sender: { email: senderEmail, name: 'GRS Notifications' }, to: [{ email }],
          subject: purposes[purpose], textContent, tags: ['grs-staging-verification'],
          ...(mode === 'sandbox' ? { headers: { 'X-Sib-Sandbox': 'drop' } } : {}) })
      });
      // Never read or propagate provider bodies: they might contain recipient data.
      if (response.status === 201) return { status: mode === 'sandbox' ? 'sandbox_validated' : 'accepted' }; // not proof of delivery
      if (response.status === 429) return { status: 'throttled' };
      if (response.status === 401 || response.status === 403) return { status: 'configuration_error' };
      if (response.status >= 400 && response.status < 500) return { status: 'rejected' };
      return { status: 'unknown' };
    } catch { return { status: 'unknown' }; } // ambiguous, do not automatically resend
  }
  return Object.freeze({ send });
}
module.exports = { createBrevoOtpSender, STAGING_DAILY_LIMIT };
