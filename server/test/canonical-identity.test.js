'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const Account=require('../model/CanonicalAccount'),Membership=require('../model/CanonicalStaffMembership');
const {validCanonicalAuth,isAuthenticatedIdentity,membershipContext,planStaffMembershipBinding,INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
const {createCanonicalIdentityFixtureRepository}=require('../identity/canonical-identity-fixture-repository');
const oid=()=>randomBytes(12).toString('hex'),now=Date.now(),denied=code=>e=>e?.code===code;
function fixture(){
 const identity={_id:oid(),canonicalEmail:'member@example.invalid',emailVerifiedAt:new Date(now-2000),emailRevision:3,sessionVersion:7,disabled:false};
 const auth={identityId:identity._id,sessionVersion:7,mfaVerified:true};
 const issuer={identityId:oid(),institutionId:oid(),grantId:oid(),grantRevision:4,grantActive:true,accountActive:true,membershipId:oid(),membershipRevision:2,membershipActive:true,membershipRole:'InstitutionAdmin',grantVerifiedAt:new Date(now-3000),membershipVerifiedAt:new Date(now-3000)};
 const invitation={_id:oid(),institutionId:issuer.institutionId,role:'Resolver',targetEmail:identity.canonicalEmail,state:'email_verified',revision:5,consumedAt:null,issuedAt:new Date(now-1500),expiresAt:new Date(now+60000),emailVerifiedAt:new Date(now-1000),emailProofChallengeId:randomBytes(24).toString('hex'),emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:new Date(now-1000),verifiedIdentityId:identity._id,verifiedEmailRevision:identity.emailRevision,verifiedSessionVersion:identity.sessionVersion,issuerIdentityId:issuer.identityId,issuerGrantId:issuer.grantId,issuerGrantRevision:issuer.grantRevision,issuerMembershipId:issuer.membershipId,issuerMembershipRevision:issuer.membershipRevision};
 const request={institutionId:issuer.institutionId,invitationId:invitation._id,expectedRevision:invitation.revision};
 return {identity,auth,invitation,issuer,request,now};
}
test('canonical account is globally unique, synthetic, role-free and credential-free',async()=>{
 const f=fixture();
 assert.ok(Account.schema.indexes().some(([key,opts])=>JSON.stringify(key)===JSON.stringify({canonicalEmail:1})&&opts.unique===true));
 assert.equal(Account.schema.path('canonicalEmail').options.select,false);
 await new Account(f.identity).validate();
 await assert.rejects(new Account({...f.identity,canonicalEmail:'real@example.org'}).validate(),e=>Boolean(e?.errors?.canonicalEmail));
 await assert.rejects(new Account({...f.identity,canonicalEmail:'Member@example.invalid'}).validate(),e=>Boolean(e?.errors?.canonicalEmail));
 await assert.rejects(new Account({...f.identity,emailRevision:-1}).validate(),e=>Boolean(e?.errors?.emailRevision));
 for(const field of ['role','institutionId','password','mfaCipher','passkeys'])assert.throws(()=>new Account({...f.identity,[field]:true}),/not in schema/);
});
test('staff relationship requires scoped stable ID and invitation provenance; no owner or student role',async()=>{
 const f=fixture(),{membership}=planStaffMembershipBinding(f);
 await new Membership(membership).validate();
 for(const role of ['InstitutionAdmin','Owner','Student','Admin'])await assert.rejects(new Membership({...membership,role}).validate(),e=>Boolean(e?.errors?.role));
 for(const field of ['sourceInvitationId','issuerGrantId','issuerGrantRevision','issuerMembershipId','issuerMembershipRevision']){const row={...membership};delete row[field];await assert.rejects(new Membership(row).validate(),e=>Boolean(e?.errors?.[field]));}
 assert.ok(Membership.schema.indexes().some(([key,opts])=>JSON.stringify(key)===JSON.stringify({institutionId:1,identityId:1})&&opts.unique===true));
 assert.ok(Membership.schema.indexes().some(([key,opts])=>JSON.stringify(key)===JSON.stringify({sourceInvitationId:1})&&opts.unique===true));
 const inactive={...membership};delete inactive.active;assert.equal(new Membership(inactive).active,false);
 assert.throws(()=>new Membership({...membership,canonicalEmail:f.identity.canonicalEmail}),/not in schema/);
});
test('current canonical context derives role from verified membership, not address or client scope',()=>{
 const f=fixture(),m={_id:oid(),...planStaffMembershipBinding(f).membership,revokedAt:null};
 assert.equal(isAuthenticatedIdentity(f.auth,f.identity,now),true);
 assert.equal(validCanonicalAuth({...f.auth,role:'InstitutionAdmin'}),false);
 assert.equal(isAuthenticatedIdentity({...f.auth,sessionVersion:6},f.identity,now),false);
 assert.equal(isAuthenticatedIdentity({...f.auth,mfaVerified:false},f.identity,now),false);
 const context=membershipContext(f.auth,f.identity,m,f.request.institutionId,now);
 assert.deepEqual(context,{identityId:f.auth.identityId,institutionId:f.request.institutionId,role:'Resolver',membershipId:m._id,membershipRevision:0});
 assert.equal(Object.hasOwn(context,'canonicalEmail'),false);
 assert.equal(membershipContext(f.auth,f.identity,m,oid(),now),null);
 for(const bad of [{...m,role:'InstitutionAdmin'},{...m,identityId:oid()},{...m,active:false},{...m,revokedAt:new Date(now)},{...m,verifiedAt:new Date(now+1)},{...m,sourceInvitationId:null},{...m,issuerMembershipRevision:null}])assert.equal(membershipContext(f.auth,f.identity,bad,f.request.institutionId,now),null);
 assert.equal(membershipContext(f.auth,{...f.identity,disabled:true},m,f.request.institutionId,now),null);
});
test('pure invite binding fixes exact verified recipient, operational role and current issuer authority',()=>{
 const f=fixture(),plan=planStaffMembershipBinding(f);
 assert.equal(plan.membership.identityId,f.auth.identityId);assert.equal(plan.membership.institutionId,f.request.institutionId);assert.equal(plan.membership.role,'Resolver');
 assert.equal(plan.consume.expectedRevision,f.invitation.revision);assert.equal(plan.consume.expectedSessionVersion,f.identity.sessionVersion);
 assert.equal(plan.consume.verifiedEmailRevision,f.identity.emailRevision);assert.equal(plan.consume.issuerMembershipId,f.issuer.membershipId);
 for(const bad of [
  {...f,auth:{...f.auth,mfaVerified:false}},{...f,auth:{...f.auth,sessionVersion:6}},{...f,auth:{...f.auth,role:'InstitutionAdmin'}},
  {...f,identity:{...f.identity,disabled:true}},{...f,identity:{...f.identity,canonicalEmail:'other@example.invalid'}},{...f,identity:{...f.identity,emailRevision:4}},
  {...f,request:{...f.request,role:'InstitutionAdmin'}},{...f,request:{...f.request,institutionId:oid()}},{...f,request:{...f.request,expectedRevision:6}},
  ...[{state:'pending'},{state:'revoked'},{consumedAt:new Date(now)},{role:'InstitutionAdmin'},{role:'Student'},{verifiedIdentityId:oid()},{verifiedEmailRevision:2},{verifiedSessionVersion:6},{emailProofPurpose:'student-email-verification'},{emailProofChallengeId:'bad'},{emailProofConsumedAt:null},{emailProofConsumedAt:new Date(now-999)},{issuerIdentityId:f.identity._id},{targetEmail:'other@example.invalid'},{expiresAt:new Date(now)},{expiresAt:new Date(now+INVITE_MAX_MS)},{emailVerifiedAt:new Date(now-2500)}].map(x=>({...f,invitation:{...f.invitation,...x}})),
  ...[{grantActive:false},{accountActive:false},{membershipActive:false},{membershipRole:'Supervisor'},{grantRevision:5},{membershipRevision:3},{membershipId:oid()},{institutionId:oid()},{grantId:oid()},{membershipVerifiedAt:new Date(now+1)},{grantVerifiedAt:new Date(now-1000)}].map(x=>({...f,issuer:{...f.issuer,...x}}))
 ])assert.throws(()=>planStaffMembershipBinding(bad),denied('INVITE_UNAVAILABLE'));
});
test('canonical fixture storage refuses missing marker, real addresses, extra authority fields and disconnected DB',async()=>{
 assert.throws(()=>createCanonicalIdentityFixtureRepository(),/expected disposable marker/);
 const repo=createCanonicalIdentityFixtureRepository({marker:randomBytes(16).toString('hex')});
 await assert.rejects(repo.provisionSyntheticFixture({canonicalEmail:'real@example.org'}),denied('INVALID_INPUT'));
 await assert.rejects(repo.provisionSyntheticFixture({canonicalEmail:'member@example.invalid',role:'InstitutionAdmin'}),denied('INVALID_INPUT'));
 await assert.rejects(repo.provisionSyntheticFixture({canonicalEmail:'member@example.invalid'}),/requires isolated test database/);
 assert.deepEqual(Object.keys(repo).sort(),['context','contexts','provisionSyntheticFixture']);
});
