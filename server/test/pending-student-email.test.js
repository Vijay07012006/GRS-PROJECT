'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {createPendingStudentEmailService}=require('../identity/pending-student-email-service');
const {createPendingStudentEmailRepository}=require('../identity/pending-student-email-repository');
const {MAX_ATTEMPTS,TTL_MS}=require('../identity/email-challenge');
const Pending=require('../model/PendingStudentEmail');
const oid=()=>randomBytes(12).toString('hex');
const key=()=>randomBytes(32);
const input=()=>({institutionId:oid(),departmentId:oid(),email:'pending@example.invalid'});
const denied=code=>e=>e?.code===code;
test('pending service rejects real mail, unknown fields, malformed IDs and missing independent key',async()=>{
 let called=0;const repo={prepare(){called++;}};
 assert.throws(()=>createPendingStudentEmailService(repo),/configuration unavailable/);
 const service=createPendingStudentEmailService(repo,{key:key()});
 for(const body of [{...input(),email:'real@example.org'},{...input(),role:'InstitutionAdmin'},{...input(),departmentId:'invalid'}, {...input(),email:'Pending@example.invalid'}]){
  await assert.rejects(service.prepare(body),denied('INVALID_INPUT'));
 }
 assert.equal(called,0);
});
test('challenge record is private and proof is tied to pending ID, institution and email',async()=>{
 let record,scope;const now=Date.now();
 const repo={async prepare(s,r){scope=s;record=r;},async verify(s,c,matches){return matches(record,c());},async settle(){return true;}};
 const service=createPendingStudentEmailService(repo,{key:key(),clock:()=>now});
 const outcome=await service.prepare(input());
 assert.deepEqual(outcome.scope,scope);
 assert.equal(record.expiresAt-now,TTL_MS);
 assert.equal(record.attempts,0);assert.equal(record.consumedAt,null);
 assert.match(record.digest,/^[a-f0-9]{64}$/);assert.match(outcome.delivery.otp,/^\d{6}$/);
 assert.equal(Object.hasOwn(record,'otp'),false);
 for(const other of [{...scope,institutionId:oid()},{...scope,pendingId:oid()},{...scope,email:'other@example.invalid'}]){
  await assert.rejects(service.verify(other,outcome.delivery.otp),denied('EMAIL_CODE_INVALID'));
 }
 const bad=outcome.delivery.otp==='000000'?'000001':'000000';
 await assert.rejects(service.verify(scope,bad),denied('EMAIL_CODE_INVALID'));
 assert.deepEqual(await service.verify(scope,outcome.delivery.otp),{state:'email_verified'});
 assert.deepEqual(Object.keys(service).sort(),['prepare','settle','verify']);
});
test('settle accepts only categorical mock outcomes and complete scoped identity',async()=>{
 let calls=0;
 const service=createPendingStudentEmailService({async settle(){calls++;return true;}},{key:key()});
 const scope={...input(),pendingId:oid()},cid=randomBytes(24).toString('hex');
 await assert.rejects(service.settle({...scope,role:'Admin'},cid,'accepted'),denied('INVALID_INPUT'));
 await assert.rejects(service.settle(scope,cid,'raw provider response'),denied('INVALID_INPUT'));
 await assert.rejects(service.settle(scope,'bad','accepted'),denied('INVALID_INPUT'));
 assert.equal(calls,0);assert.equal(await service.settle(scope,cid,'accepted'),true);assert.equal(calls,1);
});
test('pending proof model excludes private fields and rejects non-synthetic email and bad state',async()=>{
 const at=Date.now(),base={...input(),state:'prepared',challenge:{challengeId:randomBytes(24).toString('hex'),issuedAt:at,expiresAt:at+TTL_MS,attempts:0,consumedAt:null,digest:randomBytes(32).toString('hex')}};
 assert.equal(Pending.schema.path('email').options.select,false);
 assert.equal(Pending.schema.path('challenge').options.select,false);
 assert.ok(Pending.schema.indexes().some(([idx,opts])=>JSON.stringify(idx)===JSON.stringify({institutionId:1,email:1})&&opts.unique));
 await new Pending(base).validate();
 await assert.rejects(new Pending({...base,email:'real@example.org'}).validate(),e=>Boolean(e?.errors?.email));
 await assert.rejects(new Pending({...base,state:'enrolled'}).validate(),e=>Boolean(e?.errors?.state));
 await assert.rejects(new Pending({...base,challenge:{...base.challenge,attempts:MAX_ATTEMPTS+1}}).validate(),e=>Boolean(e?.errors?.['challenge.attempts']));
});
test('real storage repository refuses disconnected/non-isolated connection before writes',async()=>{
 assert.throws(()=>createPendingStudentEmailRepository(),/expected disposable marker/);
 assert.throws(()=>createPendingStudentEmailRepository({marker:'invalid'}),/expected disposable marker/);
 const repo=createPendingStudentEmailRepository({marker:randomBytes(16).toString('hex')}),service=createPendingStudentEmailService(repo,{key:key()});
 await assert.rejects(service.prepare(input()),/requires isolated test database/);
});
