'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),mongoose=require('mongoose');
const Account=require('../model/CanonicalAccount'),Membership=require('../model/CanonicalStaffMembership'),College=require('../model/collage');
const {createCanonicalIdentityFixtureRepository}=require('../identity/canonical-identity-fixture-repository');
const {planStaffMembershipBinding}=require('../identity/canonical-identity-policy');
const oid=()=>String(new mongoose.Types.ObjectId()),denied=code=>e=>e?.code===code;
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
test('disposable canonical identity global uniqueness and stable cross-school operational relationships',async()=>{
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');let owned=false;
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal(mongoose.connection.name,name);
  assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');
  assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
  for(const model of [Account,Membership,College]){await model.createCollection();await model.createIndexes();}
  const orgA=oid(),orgB=oid(),orgC=oid(),missingOrg=oid();
  await College.insertMany([{_id:orgA,name:'Synthetic school A',code:'CAN-A'},{_id:orgB,name:'Synthetic school B',code:'CAN-B'},{_id:orgC,name:'Synthetic school C',code:'CAN-C'}]);
  let now=Date.now();
  const repo=()=>createCanonicalIdentityFixtureRepository({marker,clock:()=>now}),a=repo(),b=repo();
  const wrongMarker=marker==='0'.repeat(32)?'1'.repeat(32):'0'.repeat(32);
  const wrongRepo=createCanonicalIdentityFixtureRepository({marker:wrongMarker,clock:()=>now});
  await assert.rejects(wrongRepo.provisionSyntheticFixture({canonicalEmail:'wrong@example.invalid'}),/owned disposable replica/);
  await assert.rejects(a.provisionSyntheticFixture({canonicalEmail:'real@example.org'}),denied('INVALID_INPUT'));
  assert.equal(await Account.countDocuments({}),0);
  const results=await Promise.allSettled([a.provisionSyntheticFixture({canonicalEmail:'shared@example.invalid'}),b.provisionSyntheticFixture({canonicalEmail:'shared@example.invalid'})]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(results.filter(r=>r.status==='rejected'&&r.reason?.code==='IDENTITY_UNAVAILABLE').length,1);
  const identityId=results.find(r=>r.status==='fulfilled').value.identityId;
  const otherIdentityId=(await a.provisionSyntheticFixture({canonicalEmail:'other@example.invalid'})).identityId;
  assert.equal(await Account.countDocuments({}),2);
  const identityDefault=await Account.findById(identityId).lean();
  for(const key of ['canonicalEmail','password','mfaCipher','passkeys','role','institutionId'])assert.equal(Object.hasOwn(identityDefault,key),false);
  const identity=await Account.findById(identityId).select('+canonicalEmail').lean();
  const auth={identityId,sessionVersion:0,mfaVerified:true},otherAuth={identityId:otherIdentityId,sessionVersion:0,mfaVerified:true};
  assert.deepEqual(await a.contexts(auth),[]);
  await assert.rejects(a.context(auth,orgA),denied('FORBIDDEN'));
  await assert.rejects(a.context({...auth,role:'InstitutionAdmin'},orgA),denied('FORBIDDEN'));
  now+=1000;
  const fixtureLink=(org,role)=>{
   const issuer={identityId:oid(),institutionId:org,grantId:oid(),grantRevision:2,grantActive:true,accountActive:true,membershipId:oid(),membershipRevision:1,membershipActive:true,membershipRole:'InstitutionAdmin',grantVerifiedAt:new Date(now-1000),membershipVerifiedAt:new Date(now-1000)};
   const invitation={_id:oid(),institutionId:org,role,targetEmail:identity.canonicalEmail,state:'email_verified',revision:1,consumedAt:null,issuedAt:new Date(now-500),expiresAt:new Date(now+60000),emailVerifiedAt:new Date(now-100),emailProofChallengeId:randomBytes(24).toString('hex'),emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:new Date(now-100),verifiedIdentityId:identityId,verifiedEmailRevision:identity.emailRevision,verifiedSessionVersion:identity.sessionVersion,issuerIdentityId:issuer.identityId,issuerGrantId:issuer.grantId,issuerGrantRevision:issuer.grantRevision,issuerMembershipId:issuer.membershipId,issuerMembershipRevision:issuer.membershipRevision};
   return planStaffMembershipBinding({auth,identity,issuer,invitation,request:{institutionId:org,invitationId:invitation._id,expectedRevision:1},now}).membership;
  };
  // These are inert synthetic fixture inserts only; no canonical grant or acceptance
  // service exists. A future persisted acceptance must verify actual issuer/invite records.
  const linkA=fixtureLink(orgA,'Resolver'),linkB=fixtureLink(orgB,'Auditor');
  const [memberA,memberB]=await Membership.create([linkA,linkB]);
  assert.equal(String(memberA.identityId),identityId);assert.equal(String(memberB.identityId),identityId);
  const contextA=await a.context(auth,orgA),contextB=await b.context(auth,orgB);
  assert.equal(contextA.role,'Resolver');assert.equal(contextB.role,'Auditor');assert.equal(contextA.identityId,contextB.identityId);
  assert.equal(contextA.canonicalEmail,undefined);assert.deepEqual(new Set((await a.contexts(auth)).map(c=>c.institutionId)),new Set([orgA,orgB]));
  await assert.rejects(a.context(otherAuth,orgA),denied('FORBIDDEN'));
  await assert.rejects(a.context(auth,orgC),denied('FORBIDDEN'));
  await assert.rejects(a.context({...auth,sessionVersion:1},orgA),denied('FORBIDDEN'));
  await assert.rejects(a.context({...auth,mfaVerified:false},orgA),denied('FORBIDDEN'));
  await assert.rejects(Membership.create({...fixtureLink(orgA,'Triage')}),e=>e?.code===11000);
  await assert.rejects(Membership.create({...fixtureLink(orgC,'Triage'),identityId:otherIdentityId,sourceInvitationId:linkA.sourceInvitationId}),e=>e?.code===11000);
  await assert.rejects(Membership.create({...fixtureLink(orgC,'Triage'),identityId:otherIdentityId,role:'InstitutionAdmin'}),e=>Boolean(e?.errors?.role));
  await Membership.create(fixtureLink(missingOrg,'Triage')); // intentionally invalid disposable relation, no corresponding school
  await assert.rejects(a.context(auth,missingOrg),denied('FORBIDDEN'));
  assert.deepEqual(new Set((await a.contexts(auth)).map(c=>c.institutionId)),new Set([orgA,orgB]));
  // Simulate revocation and session invalidation in disposable fixtures only.
  // Membership revocation must not disable the global account or other school.
  await Membership.updateOne({_id:memberA._id,institutionId:orgA},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1}});
  await assert.rejects(a.context(auth,orgA),denied('FORBIDDEN'));
  assert.equal((await a.context(auth,orgB)).role,'Auditor');
  assert.equal((await Account.findById(identityId).lean()).disabled,false);
  await Account.updateOne({_id:identityId},{$inc:{sessionVersion:1}});
  await assert.rejects(a.context(auth,orgB),denied('FORBIDDEN'));
  const renewed={...auth,sessionVersion:1};
  assert.equal((await a.context(renewed,orgB)).membershipId,contextB.membershipId);
  await Account.updateOne({_id:identityId},{$set:{disabled:true}});
  await assert.rejects(a.contexts(renewed),denied('FORBIDDEN'));
  await assert.rejects(a.context(renewed,orgB),denied('FORBIDDEN'));
  // No legacy account, user session, or enrollment was created by canonical primitives.
  for(const collection of ['admins','students','workflowmemberships'])assert.equal(await mongoose.connection.db.collection(collection).countDocuments({}),0);
  await Membership.collection.dropIndex('sourceInvitationId_1');
  await assert.rejects(a.provisionSyntheticFixture({canonicalEmail:'missing-index@example.invalid'}),/unique indexes unavailable/);
 }finally{
  if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
 }
});
