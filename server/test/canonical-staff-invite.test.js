'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),bcrypt=require('bcrypt');
const {createCanonicalStaffInviteService}=require('../identity/canonical-staff-invite-service');
const {createCanonicalStaffInviteRepository,sameCredential,sameAccount}=require('../identity/canonical-staff-invite-repository');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const {verifyFixtureCredential}=require('../identity/canonical-invite-proof');
const {OwnerGrantFixture,OwnerAuthorityFixture}=require('../model/CanonicalOwnerFixture');
const Credential=require('../model/CanonicalCredentialFixture'),Invite=require('../model/CanonicalStaffInvitation');
const oid=()=>randomBytes(12).toString('hex'),now=Date.now(),denied=code=>e=>e?.code===code;
async function fixture(){
 const identityId=oid(),emailKey=randomBytes(32),mfaMaterial=randomBytes(32),secret=randomBytes(20),phrase=randomBytes(24).toString('hex');
 const account={_id:identityId,canonicalEmail:'owner@example.invalid',emailRevision:1,sessionVersion:3,disabled:false,emailVerifiedAt:new Date(now-1000)};
 const credential={_id:oid(),identityId,active:true,passwordHash:await bcrypt.hash(phrase,4),mfaCipher:encryptSecret(secret,mfaMaterial,identityId),lastStep:-1};
 const proof={identityId,sessionVersion:3,currentPassword:phrase,authenticatorCode:totp(secret,Math.floor(now/30000))};
 return {emailKey,mfaMaterial,account,credential,proof,body:{institutionId:oid(),targetEmail:'staff@example.invalid',role:'Resolver'}};
}
test('independent fixture credential proof verifies own password and TOTP, never injected MFA assurance',async()=>{
 const f=await fixture(),snapshot={account:f.account,credential:f.credential},options={mfaMaterial:f.mfaMaterial,clock:()=>now};
 const proof=await verifyFixtureCredential(f.proof,snapshot,options);
 assert.equal(proof.auth.mfaVerified,true);assert.equal(proof.auth.identityId,f.proof.identityId);assert.equal(Object.hasOwn(proof,'currentPassword'),false);
 await assert.rejects(verifyFixtureCredential({...f.proof,mfaVerified:true},snapshot,options),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(verifyFixtureCredential({...f.proof,currentPassword:randomBytes(32).toString('hex')},snapshot,options),denied('AUTH_PROOF_FAILED'));
 f.credential.lastStep=Math.floor(now/30000)+1;
 await assert.rejects(verifyFixtureCredential(f.proof,snapshot,options),denied('AUTH_PROOF_FAILED'));
});
test('service validates closed payloads, uses only opaque capabilities, and sends mock OTP after persistence',async()=>{
 const f=await fixture(),token=Object.freeze({}),transportToken=Object.freeze({});let issued=false,delivery,settled=false,calls=0;
 const inviteId=oid(),otp=String(require('node:crypto').randomInt(0,1000000)).padStart(6,'0');
 const repo={async authenticate(body){calls++;assert.equal(body,f.proof);return token;},async issue(cap,body){assert.equal(cap,token);assert.deepEqual(body,f.body);issued=true;return {transportToken,delivery:{email:f.body.targetEmail,purpose:'staff-invite-email-verification',otp,expiresAt:now+600000}};},
  async settle(cap,outcome){assert.equal(cap,transportToken);assert.ok(issued&&delivery);assert.equal(outcome,'accepted');settled=true;return {invitationId:inviteId,institutionId:f.body.institutionId,state:'awaiting_code',revision:1};},
  async verify(cap,body){assert.equal(cap,token);return body.code===otp?{state:'email_verified',revision:2}:false;},
  async accept(cap){assert.equal(cap,token);return {state:'accepted',revision:3};}};
 const service=createCanonicalStaffInviteService(repo,{mockTransport:async x=>{assert.ok(issued);delivery=x;return 'accepted';}});
 assert.throws(()=>createCanonicalStaffInviteService(repo),/configuration unavailable/);
 for(const body of [{...f.body,role:'InstitutionAdmin'},{...f.body,targetEmail:'real@example.org'},{...f.body,targetIdentityId:oid()}])await assert.rejects(service.issue(f.proof,body),denied('INVALID_INPUT'));
 assert.equal(calls,0);
 const result=await service.issue(f.proof,f.body);
 assert.equal(settled,true);assert.match(delivery.otp,/^\d{6}$/);assert.equal(Object.hasOwn(result,'otp'),false);
 const scope={institutionId:f.body.institutionId,invitationId:result.invitationId},wrong=otp==='000000'?'000001':'000000';
 await assert.rejects(service.verify(f.proof,{...scope,code:wrong}),denied('EMAIL_CODE_INVALID'));
 assert.equal((await service.verify(f.proof,{...scope,code:otp})).state,'email_verified');
 await assert.rejects(service.accept(f.proof,{...scope,expectedRevision:2,role:'InstitutionAdmin'}),denied('INVALID_INPUT'));
 assert.equal((await service.accept(f.proof,{...scope,expectedRevision:2})).state,'accepted');
});
test('fixture authority is independent, sensitive fields private and exact proof snapshots fail closed',async()=>{
 const f=await fixture();
 assert.ok(OwnerGrantFixture.schema.indexes().some(([key,opt])=>JSON.stringify(key)===JSON.stringify({institutionId:1})&&opt.unique===true));
 assert.ok(OwnerAuthorityFixture.schema.indexes().some(([key,opt])=>JSON.stringify(key)===JSON.stringify({institutionId:1,identityId:1})&&opt.unique===true));
 assert.equal(Credential.schema.path('passwordHash').options.select,false);assert.equal(Credential.schema.path('mfaCipher').options.select,false);
 for(const field of ['targetEmail','challenge','verifiedIdentityId','emailProofChallengeId','acceptanceReceipt'])assert.equal(Invite.schema.path(field).options.select,false);
 await assert.rejects(new OwnerAuthorityFixture({institutionId:oid(),identityId:oid(),role:'Resolver',verifiedAt:new Date(now)}).validate(),e=>Boolean(e?.errors?.role));
 assert.equal(sameCredential(f.credential,{...f.credential}),true);
 for(const k of ['identityId','active','passwordHash','mfaCipher','lastStep'])assert.equal(sameCredential(f.credential,{...f.credential,[k]:null}),false);
 assert.equal(sameAccount(f.account,{...f.account}),true);assert.equal(sameAccount(f.account,{...f.account,emailRevision:2}),false);
});
test('repository refuses forged capabilities, identical keys, missing marker and disconnected replica',async()=>{
 const f=await fixture(),options={marker:randomBytes(16).toString('hex'),emailKey:f.emailKey,mfaMaterial:f.mfaMaterial,clock:()=>now};
 assert.throws(()=>createCanonicalStaffInviteRepository(),/expected disposable marker/);
 assert.throws(()=>createCanonicalStaffInviteRepository({...options,mfaMaterial:f.emailKey}),/configuration unavailable/);
 const repo=createCanonicalStaffInviteRepository(options);
 await assert.rejects(repo.authenticate({...f.proof,mfaVerified:true}),denied('AUTH_PROOF_FAILED'));
 const forged={auth:{identityId:f.proof.identityId,sessionVersion:3,mfaVerified:true},snapshot:{account:f.account,credential:f.credential},step:Math.floor(now/30000)};
 const scope={institutionId:oid(),invitationId:oid()};
 await assert.rejects(repo.accept(forged,{...scope,expectedRevision:2}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.issue(forged,f.body),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.verify(forged,{...scope,code:'000000'}),denied('AUTH_PROOF_FAILED'));
 await assert.rejects(repo.settle({},'accepted'),denied('INVITE_UNAVAILABLE'));
 await assert.rejects(repo.authenticate(f.proof),/requires isolated test database/);
});
