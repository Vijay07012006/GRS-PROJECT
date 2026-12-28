'use strict';
// A one-shot, no-send credential check. Never mounts an HTTP route or sends real mail.
const { randomInt, createHmac } = require('node:crypto');
const { hostedStagingConfig } = require('../config/hosted-staging');
const { assertRateLimitIndexes } = require('../middleware/mongoRateLimitStore');
const { createBrevoOtpSender } = require('./brevo-otp');
const Bucket = require('../model/RateLimitBucket');
const DAY_MS = 86400000;
const MAX_MS = 1500;
const SANDBOX_LIMIT = 3;
function createDailyProbeReservation({ collection = Bucket.collection, signingSecret, clock = Date.now, kind = 'sandbox' } = {}) {
  if (typeof signingSecret !== 'string' || Buffer.byteLength(signingSecret) < 32 || !['sandbox','controlled-test'].includes(kind)) throw Error('Probe quota unavailable');
  const keyHash = createHmac('sha256', signingSecret).update(kind === 'sandbox' ? 'grs:email-sandbox-probe:v1' : 'grs:email-controlled-test:v1').digest('hex');
  return async function reserve() {
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 0) return false;
    await assertRateLimitIndexes(collection);
    const day = Math.floor(now / DAY_MS) * DAY_MS;
    const filter = { keyHash, windowStart: new Date(day) };
    const expiresAt = new Date(day + 2 * DAY_MS);
    const update = [{ $set: { keyHash, windowStart: filter.windowStart, expiresAt,
      hits: { $min: [SANDBOX_LIMIT + 1, { $add: [{ $ifNull: ['$hits', 0] }, 1] }] } } }];
    const opts = { upsert: true, returnDocument: 'after', projection: { hits: 1 }, maxTimeMS: MAX_MS, writeConcern: { w: 'majority' } };
    let row;
    try { row = await collection.findOneAndUpdate(filter, update, opts); }
    catch (e) { if (e?.code !== 11000) throw e; row = await collection.findOneAndUpdate(filter, update, { ...opts, upsert: false }); }
    return !!row && Number.isSafeInteger(row.hits) && row.hits > 0 && row.hits <= SANDBOX_LIMIT;
  };
}
async function runHostedEmailProbe(env = process.env, { fetchImpl = fetch, makeReservation = createDailyProbeReservation } = {}) {
  if (env.GRS_BREVO_MODE === undefined || env.GRS_BREVO_MODE === 'off') return { status: 'disabled' };
  // Even an accidental controlled-test or production mode cannot send from this startup path.
  if (env.GRS_BREVO_MODE === 'controlled-test') return { status: 'manual_test_only' };
  if (env.GRS_BREVO_MODE !== 'sandbox') return { status: 'configuration_error' };
  try {
    hostedStagingConfig(env);
    // Use only the one dedicated sender mailbox as recipient for this no-send check.
    const email = env.GRS_BREVO_SENDER_EMAIL;
    if (email !== env.GRS_BREVO_TEST_RECIPIENT) return { status: 'configuration_error' };
    const sender = createBrevoOtpSender({ apiKey: env.GRS_BREVO_API_KEY, senderEmail: email,
      testRecipient: email, mode: 'sandbox' }, fetchImpl);
    const reserve = makeReservation({ signingSecret: env.JWT_SECRET });
    if (await reserve() !== true) return { status: 'test_quota_exhausted' };
    const otp = String(randomInt(0, 1000000)).padStart(6, '0');
    return await sender.send({ email, purpose: 'student-email-verification', otp, expiresAt: Date.now() + 120000 });
  } catch { return { status: 'configuration_or_quota_unavailable' }; }
}
module.exports = { runHostedEmailProbe, createDailyProbeReservation };
