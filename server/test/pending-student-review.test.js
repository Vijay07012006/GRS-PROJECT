'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),bcrypt=require('bcrypt');
const {createPendingStudentReviewService}=require('../identity/pending-student-review-service');
const {createPendingStudentReviewRepository,sameProof}=require('../identity/pending-student-review-repository');
const {reviewable,reviewDTO,sameDecisionSnapshot,REVIEW_WINDOW_MS}=require('../identity/pending-student-review-policy');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const {TTL_MS}=require('../identity/email-challenge');
const Pending=require('../model/PendingStudentEmail');
const oid=()=>randomBytes(12).toString('hex');
const denied=code=>e=>e?.code===code;
const now=Date.now();
function row(){return {_id:oid(),institutionId:oid(),departmentId:oid(),email:'review@example.invalid',state:'email_verified',revision:2,emailVerifiedAt:new Date(now),
 challenge:{challengeId:randomBytes(24).toString('hex'),issuedAt:now-1000,expiresAt:now-1000+TTL_MS,attempts:1,consumedAt:now}};}
const auth=()=>({id:oid(),role:'Admin',sessionVersion:3});
async function fixture(){
 const a=auth(),r=row(),mfaMaterial=randomBytes(32),secret=randomBytes(20),passphrase=randomBytes(24).toString('base64url'),hash=await bcrypt.hash(passphrase,4),grant=oid();
 const proof={_id:a.id,loginKey:'owner@example.invalid',email:'owner@example.invalid',sessionVersion:a.sessionVersion,password:hash,mfaCipher:encryptSecret(secret,mfaMaterial,a.id),mfaLastStep:-1};
 const code=totp(secret,Math.floor(now/30000));
 const body={departmentId:r.departmentId,expectedRevision:r.revision,decision:'approve',reason:'enrollment_verified',eligibilityConfirmed:true,currentPassword:passphrase,authenticatorCode:code};
 return {a,r,mfaMaterial,proof,body,grant};
}
test('reviewable proof is exact, fresh, consumed, synthetic, digest-free, and revision-bound',()=>{
 const r=row();assert.equal(reviewable(r,now),true);assert.equal(reviewable(r,now+REVIEW_WINDOW_MS-1),true);
 assert.equal(reviewable(r,now+REVIEW_WINDOW_MS),false);assert.equal(reviewable(r,now-1),false);
 for(const bad of [{...r,email:'real@example.org'},{...r,state:'locked'},{...r,revision:0},{...r,review:{}},{...r,challenge:{...r.challenge,consumedAt:null}},{...r,challenge:{...r.challenge,digest:randomBytes(32).toString('hex')}},{...r,challenge:{...r.challenge,consumedAt:r.challenge.expiresAt}}])assert.ok(!reviewable(bad,now));
 assert.equal(sameDecisionSnapshot(r,structuredClone(r)),true);
 for(const bad of [{...r,institutionId:oid()},{...r,departmentId:oid()},{...r,revision:3},{...r,email:'other@example.invalid'},{...r,challenge:{...r.challenge,challengeId:randomBytes(24).toString('hex')}}])assert.equal(sameDecisionSnapshot(r,bad),false);
});
test('review DTO is minimal and rejects corrupted or mismatched closed decisions',()=>{
 const r=row(),review={reviewerId:oid(),authorityGrantId:oid(),actorRole:'InstitutionAdmin',decision:'approve',reason:'enrollment_verified',reviewedRevision:r.revision,reviewedEmailVerifiedAt:r.emailVerifiedAt,decidedAt:new Date(now)};
 const pending=reviewDTO(r,now,true);assert.equal(pending.reviewable,true);
 assert.equal(reviewDTO(r,now,false).reviewable,false);
 const closed={...r,state:'review_approved',revision:r.revision+1,review};
 const dto=reviewDTO(closed,now,true);assert.equal(dto.reviewable,false);assert.equal(dto.decision,'approve');
 for(const field of ['email','challenge','review','reviewerId','authorityGrantId','password','mfaCipher'])assert.equal(Object.hasOwn(dto,field),false);
 assert.equal(reviewDTO({...closed,revision:r.revision+2},now,true),null);
 assert.equal(reviewDTO({...closed,review:{...review,reason:'ineligible'}},now,true),null);
 assert.equal(reviewDTO({...closed,review:{...review,decidedAt:new Date(now+REVIEW_WINDOW_MS)}},now,true),null);
 assert.equal(reviewDTO({...closed,review:{...review,actorRole:'Supervisor'}},now,true),null);
});
test('service requires safe owner actor, exact decision payload and fresh password plus authenticator',async()=>{
 const f=await fixture();let reads=0,commits=0;
 const repo={async read(){reads++;return {row:f.r,departmentActive:true,proof:f.proof,authorityGrantId:f.grant};},async decide(){commits++;throw Error('unexpected decision');}};
 const service=createPendingStudentReviewService(repo,{mfaMaterial:f.mfaMaterial,clock:()=>now});
 await assert.rejects(service.decide({...f.a,role:'Student'},f.r.institutionId,f.r._id,f.body),denied('FORBIDDEN'));
 for(const bad of [{...f.body,eligibilityConfirmed:false},{...f.body,reason:'ineligible'},{...f.body,role:'InstitutionAdmin'},{...f.body,decision:'approve',reason:'arbitrary'},{...f.body,currentPassword:'\u0000'}])await assert.rejects(service.decide(f.a,f.r.institutionId,f.r._id,bad),denied('INVALID_INPUT'));
 assert.equal(reads,0);
 for(const bad of [{...f.body,departmentId:oid()},{...f.body,expectedRevision:f.body.expectedRevision+1}])await assert.rejects(service.decide(f.a,f.r.institutionId,f.r._id,bad),denied('REVIEW_UNAVAILABLE'));
 const wrongPassword=randomBytes(20).toString('base64url');
 await assert.rejects(service.decide(f.a,f.r.institutionId,f.r._id,{...f.body,currentPassword:wrongPassword}),denied('REVIEW_PROOF_FAILED'));
 f.proof.mfaLastStep=Math.floor(now/30000)+1;
 await assert.rejects(service.decide(f.a,f.r.institutionId,f.r._id,f.body),denied('REVIEW_PROOF_FAILED'));
 assert.equal(commits,0);
});
test('service returns decision only, passes no raw proof fields into decision metadata, and exposes no activation',async()=>{
 const f=await fixture();let commits=0;
 const repo={async read(){return {row:f.r,departmentActive:true,proof:f.proof,authorityGrantId:f.grant};},async decide(a,org,pendingId,snapshot,metadata,step,clock){
  commits++;assert.deepEqual(Object.keys(metadata).sort(),['decision','departmentId','expectedRevision','reason']);assert.ok(Number.isSafeInteger(step));
  return {row:{...f.r,state:metadata.decision==='approve'?'review_approved':'review_denied',revision:f.r.revision+1,review:{reviewerId:a.id,authorityGrantId:snapshot.authorityGrantId,actorRole:'InstitutionAdmin',decision:metadata.decision,reason:metadata.reason,reviewedRevision:f.r.revision,reviewedEmailVerifiedAt:f.r.emailVerifiedAt,decidedAt:new Date(clock())}}};}};
 const service=createPendingStudentReviewService(repo,{mfaMaterial:f.mfaMaterial,clock:()=>now});
 assert.equal((await service.status(f.a,f.r.institutionId,f.r._id)).reviewable,true);
 const approved=await service.decide(f.a,f.r.institutionId,f.r._id,f.body);
 assert.equal(approved.state,'review_approved');assert.equal(approved.reviewable,false);
 const deniedResult=await service.decide(f.a,f.r.institutionId,f.r._id,{...f.body,decision:'deny',reason:'enrollment_unconfirmed',eligibilityConfirmed:false});
 assert.equal(deniedResult.state,'review_denied');assert.equal(commits,2);
 assert.deepEqual(Object.keys(service).sort(),['decide','status']);
 for(const field of ['email','review','challenge','password','mfaCipher','accountId','session'])assert.equal(Object.hasOwn(approved,field),false);
});
test('repository proof comparison rejects every changed field; disposable guard refuses missing marker and disconnected DB',async()=>{
 const f=await fixture();assert.equal(sameProof(f.proof,{...f.proof}),true);
 for(const k of ['loginKey','email','sessionVersion','password','mfaCipher','mfaLastStep'])assert.equal(sameProof(f.proof,{...f.proof,[k]:null}),false);
 assert.throws(()=>createPendingStudentReviewRepository(),/expected disposable marker/);
 const repo=createPendingStudentReviewRepository({marker:randomBytes(16).toString('hex')});
 await assert.rejects(repo.read(f.a,f.r.institutionId,f.r._id),/requires isolated test database/);
});
test('review schema hides audit receipt and requires safe categorical decision state',async()=>{
 const r=row(),valid={...r,state:'review_denied',revision:3,review:{reviewerId:oid(),authorityGrantId:oid(),actorRole:'InstitutionAdmin',decision:'deny',reason:'ineligible',reviewedRevision:2,reviewedEmailVerifiedAt:r.emailVerifiedAt,decidedAt:new Date(now)}};
 assert.equal(Pending.schema.path('review').options.select,false);
 await new Pending(valid).validate();
 await assert.rejects(new Pending({...valid,review:{...valid.review,actorRole:'Resolver'}}).validate(),e=>Boolean(e?.errors?.['review.actorRole']));
 await assert.rejects(new Pending({...valid,review:{...valid.review,reason:'arbitrary'}}).validate(),e=>Boolean(e?.errors?.['review.reason']));
});
