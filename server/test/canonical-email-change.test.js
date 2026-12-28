'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const Change=require('../model/CanonicalEmailChangeRequest'),Invite=require('../model/CanonicalStaffInvitation');
const {createEmailChallenge,matchesEmailChallenge,TTL_MS}=require('../identity/email-challenge');
const {context,validStart,validVerify,validDecision,canCommit,dto}=require('../identity/canonical-email-change-policy');
const {createCanonicalEmailChangeRepository}=require('../identity/canonical-email-change-repository');
const {createCanonicalEmailChangeService}=require('../identity/canonical-email-change-service');
const oid=()=>randomBytes(12).toString('hex'),now=Date.now(),denied=code=>e=>e?.code===code;
test('global old/new mailbox challenges are exact identity, request, purpose and address bound; tenant domain preserved',()=>{
 const key=randomBytes(32),identityId=oid(),requestId=oid(),email='old@example.invalid',old=context(identityId,requestId,'old',email);
 const {otp,record}=createEmailChallenge(key,old,now);
 assert.equal(matchesEmailChallenge(key,old,record,otp,now),true);
 for(const different of [context(identityId,requestId,'new',email),context(oid(),requestId,'old',email),context(identityId,oid(),'old',email),context(identityId,requestId,'old','other@example.invalid'),{institutionId:identityId,pendingId:requestId,purpose:'staff-invite-email-verification',email}])assert.equal(matchesEmailChallenge(key,different,record,otp,now),false);
 assert.throws(()=>createEmailChallenge(key,{...old,institutionId:identityId},now),/Invalid email challenge/);
 assert.throws(()=>createEmailChallenge(key,{...old,email:'real@example.org'},now),/Invalid email challenge/);
 assert.equal(matchesEmailChallenge(key,old,record,otp,now+TTL_MS),false);
 const tenant={institutionId:identityId,pendingId:requestId,purpose:'student-email-verification',email};
 const tenantProof=createEmailChallenge(key,tenant,now);assert.equal(matchesEmailChallenge(key,tenant,tenantProof.record,tenantProof.otp,now),true);
});
function fixture(){
 const identity={_id:oid(),canonicalEmail:'old@example.invalid',emailRevision:2,sessionVersion:4,emailVerifiedAt:new Date(now-3000),disabled:false};
 const proof=()=>({challengeId:randomBytes(24).toString('hex'),issuedAt:now-1000,expiresAt:now-1000+TTL_MS,attempts:1,consumedAt:now-500});
 const row={_id:oid(),identityId:identity._id,oldEmail:identity.canonicalEmail,newEmail:'new@example.invalid',oldEmailRevision:identity.emailRevision,oldSessionVersion:identity.sessionVersion,oldEmailVerifiedAt:identity.emailVerifiedAt,requestedAt:new Date(now-1000),expiresAt:new Date(now-1000+TTL_MS),
  state:'verified',open:true,revision:3,consumedAt:null,oldProof:proof(),newProof:proof(),oldVerifiedAt:new Date(now-500),newVerifiedAt:new Date(now-500)};
 return {identity,row};
}
test('commit requires two independent consumed proofs, current exact address and revisions, and fresh request',()=>{
 const {row,identity}=fixture();assert.equal(canCommit(row,identity,row.revision,now),true);
 for(const bad of [{...row,state:'awaiting_codes'},{...row,oldVerifiedAt:null},{...row,newProof:{...row.newProof,consumedAt:null}},{...row,newProof:{...row.newProof,challengeId:row.oldProof.challengeId}},{...row,oldProof:{...row.oldProof,digest:randomBytes(32).toString('hex')}},{...row,consumedAt:new Date(now)},{...row,open:false},{...row,newEmail:row.oldEmail},{...row,changeReceipt:{}}])assert.ok(!canCommit(bad,identity,row.revision,now));
 for(const bad of [{...identity,emailRevision:3},{...identity,sessionVersion:5},{...identity,canonicalEmail:'other@example.invalid'},{...identity,emailVerifiedAt:new Date(now)},{...identity,disabled:true},{...identity,_id:oid()}])assert.ok(!canCommit(row,bad,row.revision,now));
 assert.equal(canCommit(row,identity,row.revision+1,now),false);assert.equal(canCommit(row,identity,row.revision,row.expiresAt.valueOf()),false);
 const safe=dto(row);assert.equal(safe.oldVerified,true);assert.equal(safe.newVerified,true);
 for(const field of ['oldEmail','newEmail','oldProof','newProof','identityId','changeReceipt'])assert.equal(Object.hasOwn(safe,field),false);
});
test('request schema private proofs and unique open scope; rejects admin/identity override inputs',async()=>{
 const {row}=fixture();await new Change(row).validate();
 for(const field of ['oldEmail','newEmail','oldProof','newProof','changeReceipt'])assert.equal(Change.schema.path(field).options.select,false);
 assert.ok(Change.schema.indexes().some(([idx,opt])=>JSON.stringify(idx)===JSON.stringify({identityId:1})&&opt.unique&&opt.partialFilterExpression?.open===true));
 assert.ok(Invite.schema.indexes().some(([idx])=>JSON.stringify(idx)===JSON.stringify({targetIdentityId:1,open:1})));
 assert.equal(validStart({newEmail:'new@example.invalid'}),true);
 for(const b of [{newEmail:'real@example.org'},{newEmail:'new@example.invalid',identityId:oid()},{newEmail:'new@example.invalid',role:'InstitutionAdmin'},{newEmail:'new@example.invalid',oldEmail:'old@example.invalid'}])assert.equal(validStart(b),false);
 assert.equal(validVerify({requestId:oid(),side:'other',code:'000000'}),false);
 assert.equal(validDecision({requestId:oid(),expectedRevision:3,approvedBy:oid()}),false);
});
test('both mock deliveries follow guarded persistence; one failure closes instead of accepting',async()=>{
 const token=Object.freeze({}),transportToken=Object.freeze({}),credential={fixture:true};let started=false,sends=0,settled;
 const repo={async authenticate(c){assert.equal(c,credential);return token;},async start(cap,b){assert.equal(cap,token);assert.deepEqual(b,{newEmail:'new@example.invalid'});started=true;return {transportToken,deliveries:[{side:'old',email:'old@example.invalid'},{side:'new',email:'new@example.invalid'}]};},async settle(cap,outcome){assert.equal(cap,transportToken);assert.equal(sends,2);settled=outcome;return {state:'delivery_failed'};}};
 const svc=createCanonicalEmailChangeService(repo,{mockTransport:async d=>{assert.ok(started);sends++;return d.side==='old'?'accepted':'unknown';}});
 await assert.rejects(svc.start(credential,{newEmail:'new@example.invalid',identityId:oid()}),denied('INVALID_INPUT'));
 assert.equal((await svc.start(credential,{newEmail:'new@example.invalid'})).state,'delivery_failed');assert.equal(settled,'failed');
});
test('repository rejects forged proof/transport capability, reused key and non-disposable database',async()=>{
 const emailKey=randomBytes(32),mfaMaterial=randomBytes(32),opts={marker:randomBytes(16).toString('hex'),emailKey,mfaMaterial};
 assert.throws(()=>createCanonicalEmailChangeRepository(),/expected disposable marker/);
 assert.throws(()=>createCanonicalEmailChangeRepository({...opts,mfaMaterial:emailKey}),/configuration unavailable/);
 const repo=createCanonicalEmailChangeRepository(opts),forged={auth:{identityId:oid(),mfaVerified:true}};
 await assert.rejects(repo.start(forged,{newEmail:'new@example.invalid'}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.verify(forged,{requestId:oid(),side:'old',code:'000000'}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.commit(forged,{requestId:oid(),expectedRevision:3}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.settle({},'accepted'),denied('EMAIL_CHANGE_UNAVAILABLE'));
 const credential={identityId:oid(),sessionVersion:0,currentPassword:randomBytes(16).toString('hex'),authenticatorCode:'000000'};
 await assert.rejects(repo.authenticate({...credential,mfaVerified:true}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.authenticate(credential),/requires isolated test database/);
});
