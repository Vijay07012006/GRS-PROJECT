'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createAccountSecurityCapture,isAccountSecurityCapture,createPilotAccountSecurity}=require('../identity/production-account-security');
const {validatorFor}=require('../identity/production-identity-schema');
const {CATALOG,runtimeActions}=require('../config/production-preflight');
test('account lifecycle transport is branded, purpose-limited, and synthetic only',async()=>{
 const captures=[],delivery=createAccountSecurityCapture(m=>{captures.push(m);return true;});
 const m={email:'fixture@example.invalid',purpose:'canonical-email-change-old',otp:'012345',expiresAt:123456789,requestId:randomBytes(12).toString('hex')};
 assert(isAccountSecurityCapture(delivery));assert(!isAccountSecurityCapture({...delivery}));
 assert.deepEqual(await delivery.send(m),{status:'accepted'});
 for(const bad of [{...m,email:'fixture@example.org'},{...m,purpose:'mailbox-owner-possession'},{...m,otp:'123'}])assert.deepEqual(await delivery.send(bad),{status:'rejected'});
 assert.equal(captures.length,1);
 assert.throws(()=>createPilotAccountSecurity({material:randomBytes(32),delivery:{send(){}}}),/unavailable/i);
});
test('v8 lifecycle validators strictly close dual proof, exact session binding and scoped pending reissue',()=>{
 const v=validatorFor('pilot_email_changes');assert(v.$jsonSchema.required.includes('sessionId'));assert.equal(v.$or.length,5);
 assert(CATALOG.pilot_email_changes.some(x=>x.key.sessionId===1&&x.key.open===1));
 assert(CATALOG.pilot_pending.filter(x=>x.unique).every(x=>x.partialFilterExpression.state.$in.includes('review_approved')&&!x.partialFilterExpression.state.$in.includes('revoked')));
 assert.deepEqual(runtimeActions('pilot_email_changes'),['find','insert','update']);
 assert.deepEqual(validatorFor('pilot_migration_marker').$jsonSchema.properties.schemaVersion.enum,[8]);
});
test('lost-credential recovery has no mutation or account lookup capability',()=>{
 const service=createPilotAccountSecurity({collection(){throw Error('not allowed');}});
 assert.equal(service.emailEnabled,false);
 assert.deepEqual(service.recoveryPolicy(),{status:'manual_review_required',automaticRecovery:false,reason:'INDEPENDENT_IDENTITY_AND_SECURITY_REVIEW_REQUIRED'});
 assert.equal(service.recover,undefined);assert.equal(service.resetPassword,undefined);service.dispose();
});
