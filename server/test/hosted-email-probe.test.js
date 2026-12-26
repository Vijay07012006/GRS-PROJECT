'use strict';
const test = require('node:test'), assert = require('node:assert/strict'), { randomBytes } = require('node:crypto');
const { runHostedEmailProbe, createDailyProbeReservation } = require('../notifications/hosted-email-probe');
const f = () => randomBytes(32).toString('hex');
function env() {
 const host='cluster-fixture.example.mongodb.net', origin='https://grs-staging-fixture.onrender.com', email='mock@grs-fixture.net';
 return { NODE_ENV:'production', GRS_HOSTED_STAGING_ENABLED:'true', GRS_WORKFLOW_ENABLED:'true', PUBLIC_REGISTRATION_ENABLED:'false', GRS_DISTRIBUTED_RATE_LIMIT:'true', GRS_REQUIRE_STAFF_MFA:'true', GRS_REQUIRE_STUDENT_MFA:'true', RENDER:'true', TRUST_PROXY:'1', FRONTEND_URL:origin, RENDER_EXTERNAL_URL:origin, GRS_MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url'), GRS_STUDENT_MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url'), JWT_SECRET:f(), GRS_STAGING_MARKER:f(), GRS_STAGING_ACCESS_KEY:f(), GRS_STAGING_ATLAS_HOST:host, MONGO_URI:`mongodb+srv://grs_staging_app:${f()}@${host}/grs_staging?retryWrites=true&w=majority`, GRS_BREVO_MODE:'sandbox', GRS_BREVO_SENDER_EMAIL:email, GRS_BREVO_TEST_RECIPIENT:email, GRS_BREVO_API_KEY:f() };
}
test('hosted probe default disabled, no-send only, exact fixed recipient; refuses unsafe mode or target', async () => {
 const cfg=env(); let requests=0, reservations=0;
 const deps={makeReservation:()=>async()=>{reservations++;return true;},fetchImpl:async(url,opts)=>{requests++;const body=JSON.parse(opts.body);assert.equal(url,'https://api.brevo.com/v3/smtp/email');assert.deepEqual(body.headers,{'X-Sib-Sandbox':'drop'});assert.deepEqual(body.to,[{email:cfg.GRS_BREVO_TEST_RECIPIENT}]);return {status:201};}};
 for(const delta of [{GRS_BREVO_MODE:'off'},{GRS_BREVO_MODE:'controlled-test'},{GRS_HOSTED_STAGING_ENABLED:'false'},{PUBLIC_REGISTRATION_ENABLED:'true'},{GRS_BREVO_TEST_RECIPIENT:'other@grs-fixture.net'},{GRS_BREVO_API_KEY:'short'}]) {
  assert.notEqual((await runHostedEmailProbe({...cfg,...delta},deps)).status,'sandbox_validated');
 }
 assert.equal(requests,0);assert.equal(reservations,0);assert.deepEqual(await runHostedEmailProbe(cfg,deps),{status:'sandbox_validated'});assert.equal(requests,1);assert.equal(reservations,1);
 assert.deepEqual(await runHostedEmailProbe(cfg,{...deps,makeReservation:()=>async()=>false}),{status:'test_quota_exhausted'});assert.equal(requests,1);
});
test('daily reservation shares capped atomic buckets across instances and resets only at UTC day boundary',async()=>{
 let now=Date.UTC(2026,11,26,6),secret=f();const counts=new Map();
 const collection={indexes:async()=>[{key:{keyHash:1,windowStart:1},unique:true},{key:{expiresAt:1},expireAfterSeconds:0}],findOneAndUpdate:async(filter,update,opts)=>{
   assert.match(filter.keyHash,/^[a-f0-9]{64}$/);assert.equal(opts.writeConcern.w,'majority');assert.equal(update[0].$set.hits.$min[0],4);
   const key=filter.keyHash+filter.windowStart.toISOString();const hits=Math.min(4,(counts.get(key)||0)+1);counts.set(key,hits);return {hits};}};
 const a=createDailyProbeReservation({collection,signingSecret:secret,clock:()=>now}),b=createDailyProbeReservation({collection,signingSecret:secret,clock:()=>now});
 const outcomes=await Promise.all([a(),b(),a(),b(),a()]);assert.equal(outcomes.filter(Boolean).length,3);assert.equal(counts.size,1);now+=86400000;assert.equal(await a(),true);assert.equal(counts.size,2);
});
