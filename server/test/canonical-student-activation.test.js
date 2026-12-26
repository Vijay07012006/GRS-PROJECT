'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const Pending=require('../model/PendingStudentEmail'),Enrollment=require('../model/CanonicalStudentEnrollment');
const {eligibleActivation,studentContext}=require('../identity/canonical-student-activation-policy');
const {reviewDTO,ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy');
const {createCanonicalStudentActivationService}=require('../identity/canonical-student-activation-service');
const {createCanonicalStudentActivationRepository}=require('../identity/canonical-student-activation-repository');
const {createCanonicalFixtureProofBoundary}=require('../identity/canonical-fixture-proof-boundary');
const {TTL_MS}=require('../identity/email-challenge');
const oid=()=>randomBytes(12).toString('hex'),now=Date.now(),denied=code=>e=>e?.code===code;
function fixture(){
 const emailVerifiedAt=new Date(now-1000),r={reviewerId:oid(),authorityGrantId:oid(),authorityGrantVerifiedAt:new Date(now-5000),reviewerMembershipId:oid(),reviewerMembershipVerifiedAt:new Date(now-5000),reviewerSessionVersion:3,actorRole:'InstitutionAdmin',decision:'approve',reason:'enrollment_verified',reviewedRevision:2,reviewedEmailVerifiedAt:emailVerifiedAt,decidedAt:new Date(now-500)};
 const row={_id:oid(),institutionId:oid(),departmentId:oid(),email:'student@example.invalid',state:'review_approved',revision:3,emailVerifiedAt,review:r,
 challenge:{challengeId:randomBytes(24).toString('hex'),issuedAt:now-2000,expiresAt:now-2000+TTL_MS,attempts:1,consumedAt:emailVerifiedAt.valueOf()}};
 const identity={_id:oid(),canonicalEmail:row.email,emailVerifiedAt:new Date(now-3000),emailRevision:0,sessionVersion:0,disabled:false};
 const request={institutionId:row.institutionId,departmentId:row.departmentId,pendingId:row._id,expectedRevision:row.revision};
 return {row,identity,request};
}
test('activation requires exact complete approved receipt, current first verified canonical address, and bounded decision window',()=>{
 const f=fixture();assert.equal(eligibleActivation(f.row,f.identity,f.request,now),true);
 for(const row of [{...f.row,state:'email_verified'},{...f.row,state:'review_denied'},{...f.row,revision:4},{...f.row,activationReceipt:{}},{...f.row,challenge:{...f.row.challenge,digest:randomBytes(32).toString('hex')}},{...f.row,review:{...f.row.review,reviewerMembershipId:undefined}},{...f.row,review:{...f.row.review,reviewerSessionVersion:undefined}},{...f.row,review:{...f.row.review,authorityGrantVerifiedAt:new Date(now)}}])assert.ok(!eligibleActivation(row,f.identity,f.request,now));
 for(const identity of [{...f.identity,disabled:true},{...f.identity,canonicalEmail:'wrong@example.invalid'},{...f.identity,emailRevision:1},{...f.identity,emailVerifiedAt:new Date(now)},{...f.identity,canonicalEmail:'real@example.org'}])assert.ok(!eligibleActivation(f.row,identity,f.request,now));
 for(const request of [{...f.request,role:'InstitutionAdmin'},{...f.request,institutionId:oid()},{...f.request,departmentId:oid()},{...f.request,pendingId:oid()},{...f.request,expectedRevision:2}])assert.ok(!eligibleActivation(f.row,f.identity,request,now));
 assert.equal(eligibleActivation(f.row,f.identity,f.request,f.row.review.decidedAt.valueOf()+ACTIVATION_WINDOW_MS),false);
});
test('terminal activation review DTO retains approval and timestamp but hides private IDs',()=>{
 const f=fixture(),receipt={identityId:f.identity._id,enrollmentId:oid(),approvedRevision:f.row.revision,activatedAt:new Date(now)};
 const row={...f.row,state:'enrollment_activated',revision:4,activationReceipt:receipt};
 const dto=reviewDTO(row,now,true);assert.equal(dto.state,'enrollment_activated');assert.equal(dto.decision,'approve');assert.equal(dto.reviewable,false);assert.equal(dto.activatedAt.valueOf(),now);
 for(const field of ['activationReceipt','identityId','enrollmentId','email','review','challenge','reviewerMembershipId'])assert.equal(Object.hasOwn(dto,field),false);
 assert.equal(reviewDTO({...row,activationReceipt:{...receipt,approvedRevision:1}},now,true),null);
 assert.ok(!eligibleActivation(row,f.identity,f.request,now));
});
test('canonical student enrollment is unique, separate, inactive default and role/credential-free',async()=>{
 const f=fixture(),data={institutionId:f.row.institutionId,departmentId:f.row.departmentId,identityId:f.identity._id,sourcePendingId:f.row._id,
 reviewerId:f.row.review.reviewerId,reviewAuthorityGrantId:f.row.review.authorityGrantId,reviewerMembershipId:f.row.review.reviewerMembershipId,approvedRevision:3,verifiedAt:new Date(now),active:true};
 const row=new Enrollment(data);await row.validate();
 for(const field of ['role','password','mfaCipher','email'])assert.throws(()=>new Enrollment({...data,[field]:true}),/not in schema/);
 assert.ok(Enrollment.schema.indexes().some(([k,o])=>JSON.stringify(k)===JSON.stringify({institutionId:1,identityId:1})&&o.unique));
 assert.ok(Enrollment.schema.indexes().some(([k,o])=>JSON.stringify(k)===JSON.stringify({sourcePendingId:1})&&o.unique));
 const inactive={...data};delete inactive.active;assert.equal(new Enrollment(inactive).active,false);
 assert.equal(Pending.schema.path('activationReceipt').options.select,false);
 const dto=studentContext(f.identity,row.toObject(),f.row.institutionId,now);
 assert.equal(dto.role,'Student');assert.equal(dto.identityId,f.identity._id);assert.equal(dto.email,undefined);
 for(const bad of [{...row.toObject(),active:false},{...row.toObject(),revokedAt:new Date(now)},{...row.toObject(),institutionId:oid()},{...row.toObject(),identityId:oid()}])assert.equal(studentContext(f.identity,bad,f.row.institutionId,now),null);
});
test('service only passes opaque repository capability and closed requests',async()=>{
 const f=fixture(),cap=Object.freeze({}),credential={fixture:true};let calls=0;
 const service=createCanonicalStudentActivationService({async authenticate(c){assert.equal(c,credential);calls++;return cap;},async activate(token,b){assert.equal(token,cap);assert.deepEqual(b,f.request);return {state:'enrollment_activated'};},async context(token,b){assert.equal(token,cap);assert.deepEqual(b,{institutionId:f.request.institutionId});return {role:'Student'};}});
 await assert.rejects(service.activate(credential,{...f.request,role:'Admin'}),denied('INVALID_INPUT'));assert.equal(calls,0);
 assert.equal((await service.activate(credential,f.request)).state,'enrollment_activated');
 assert.equal((await service.context(credential,{institutionId:f.request.institutionId})).role,'Student');
});
test('shared fixture proof boundary and activation repository reject forged claim and disconnected guard',async()=>{
 const f=fixture(),mfaMaterial=randomBytes(32);
 const boundary=createCanonicalFixtureProofBoundary({marker:randomBytes(16).toString('hex'),ready:async()=>{},scoped:{},mfaMaterial});
 assert.throws(()=>boundary.take({auth:{identityId:f.identity._id,mfaVerified:true}}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(boundary.consumeProof({auth:{identityId:f.identity._id,mfaVerified:true}},null,now),denied('AUTH_PROOF_FAILED'));
 assert.throws(()=>createCanonicalStudentActivationRepository(),/expected disposable marker/);
 const repo=createCanonicalStudentActivationRepository({marker:randomBytes(16).toString('hex'),mfaMaterial});
 await assert.rejects(repo.activate({},f.request),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.context({auth:{identityId:f.identity._id,mfaVerified:true}},{institutionId:f.request.institutionId}),denied('AUTH_PROOF_FAILED'));
 const credential={identityId:f.identity._id,sessionVersion:0,currentPassword:randomBytes(16).toString('hex'),authenticatorCode:'000000'};
 await assert.rejects(repo.authenticate({...credential,mfaVerified:true}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.authenticate(credential),/requires isolated test database/);
});
