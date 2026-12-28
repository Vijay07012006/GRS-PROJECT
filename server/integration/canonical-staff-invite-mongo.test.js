'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),mongoose=require('mongoose'),bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Membership=require('../model/CanonicalStaffMembership'),Invite=require('../model/CanonicalStaffInvitation'),Credential=require('../model/CanonicalCredentialFixture'),College=require('../model/collage');
const {OwnerGrantFixture:Grant,OwnerAuthorityFixture:Authority}=require('../model/CanonicalOwnerFixture');
const {createCanonicalIdentityFixtureRepository}=require('../identity/canonical-identity-fixture-repository');
const {createCanonicalStaffInviteRepository}=require('../identity/canonical-staff-invite-repository');
const {createCanonicalStaffInviteService}=require('../identity/canonical-staff-invite-service');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const {TTL_MS,MAX_ATTEMPTS}=require('../identity/email-challenge');
const {INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
const oid=()=>String(new mongoose.Types.ObjectId()),denied=code=>e=>e?.code===code;
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
test('disposable canonical staff invite real proof and transactional membership acceptance',async()=>{
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');let owned=false;
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal(mongoose.connection.name,name);
  assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
  for(const model of [Account,Membership,Invite,Credential,College,Grant,Authority]){await model.createCollection();await model.createIndexes();}
  let now=Date.now();const emailKey=randomBytes(32),mfaMaterial=randomBytes(32),org=oid(),foreign=oid(),deliveries=new Map();
  await College.insertMany([{_id:org,name:'Synthetic invitation school',code:'INV-A'},{_id:foreign,name:'Synthetic second school',code:'INV-B'}]);
  const identities=createCanonicalIdentityFixtureRepository({marker,clock:()=>now}),users={};
  const initialStep=Math.floor(now/30000);
  for(const label of ['owner','foreignowner','staff','outsider','duplicate','revoked','staleissuer','stalesession','expired','otpdeadline','locked','failed']){
   const email=label+'@example.invalid',identityId=(await identities.provisionSyntheticFixture({canonicalEmail:email})).identityId,phrase=randomBytes(24).toString('hex');
   // Eliminate neighboring-step collisions in all initial test actions.
   let secret;do{secret=randomBytes(20);}while(new Set(Array.from({length:60},(_,i)=>totp(secret,initialStep-1+i))).size!==60);
   const hash=await bcrypt.hash(phrase,4);
   await Credential.create({identityId,active:true,passwordHash:hash,mfaCipher:encryptSecret(secret,mfaMaterial,identityId)});
   users[label]={identityId,email,phrase,secret};
  }
  for(const [school,label] of [[org,'owner'],[foreign,'foreignowner']]){
   await Grant.create({institutionId:school,identityId:users[label].identityId,active:true,verifiedAt:new Date(now)});
   await Authority.create({institutionId:school,identityId:users[label].identityId,role:'InstitutionAdmin',active:true,verifiedAt:new Date(now)});
  }
  const service=(transport=async d=>{assert.match(d.email,/\.invalid$/);assert.equal(d.purpose,'staff-invite-email-verification');deliveries.set(d.email,d.otp);return 'accepted';})=>createCanonicalStaffInviteService(createCanonicalStaffInviteRepository({marker,emailKey,mfaMaterial,clock:()=>now}),{mockTransport:transport});
  const a=service(),b=service();
  const proof=(label,sessionVersion=0)=>({identityId:users[label].identityId,sessionVersion,currentPassword:users[label].phrase,authenticatorCode:totp(users[label].secret,Math.floor(now/30000))});
  const scope=i=>({institutionId:i.institutionId,invitationId:i.invitationId}),request=i=>({...scope(i),expectedRevision:i.revision});
  const issue=(label,who='owner',school=org,role='Resolver',s=a)=>s.issue(proof(who),{institutionId:school,targetEmail:users[label].email,role});
  const verify=(label,i,s=a)=>s.verify(proof(label),{...scope(i),code:deliveries.get(users[label].email)});
  const step=()=>{now+=30000;};
  const lastStep=async label=>(await Credential.findOne({identityId:users[label].identityId}).lean()).lastStep;
  await assert.rejects(issue('staff','outsider'),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(issue('staff','owner',foreign),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(issue('owner'),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(issue('staff','owner',org,'InstitutionAdmin'),denied('INVALID_INPUT'));
  await assert.rejects(a.issue({...proof('owner'),mfaVerified:true},{institutionId:org,targetEmail:users.staff.email,role:'Resolver'}),denied('AUTH_PROOF_FAILED'));
  const invitation=await issue('staff');assert.equal(invitation.state,'awaiting_code');assert.equal(invitation.revision,1);assert.equal(invitation.targetEmail,undefined);
  const stored=await Invite.findById(invitation.invitationId).lean();assert.equal(stored.challenge,undefined);assert.equal(stored.targetEmail,undefined);
  const privateRow=await Invite.findById(invitation.invitationId).select('+challenge').lean();
  assert.equal(Object.hasOwn(privateRow.challenge,'otp'),false);assert.match(privateRow.challenge.digest,/^[a-f0-9]{64}$/);
  const auth={identityId:users.staff.identityId,sessionVersion:0,mfaVerified:true};
  await assert.rejects(identities.context(auth,org),denied('FORBIDDEN'));
  await assert.rejects(a.verify(proof('outsider'),{...scope(invitation),code:deliveries.get(users.staff.email)}),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(a.verify(proof('staff'),{institutionId:foreign,invitationId:invitation.invitationId,code:deliveries.get(users.staff.email)}),denied('INVITE_UNAVAILABLE'));
  const wrong=deliveries.get(users.staff.email)==='000000'?'000001':'000000';
  await assert.rejects(a.verify(proof('staff'),{...scope(invitation),code:wrong}),denied('EMAIL_CODE_INVALID'));
  step();const verified=await verify('staff',invitation);
  assert.equal(verified.state,'email_verified');assert.equal(verified.revision,3);
  assert.equal((await Invite.findById(invitation.invitationId).select('+challenge').lean()).challenge.digest,undefined);
  await assert.rejects(a.accept(proof('staff'),request(verified)),denied('AUTH_PROOF_FAILED'));
  step();
  await assert.rejects(a.accept(proof('staff'),{...request(verified),expectedRevision:verified.revision-1}),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(a.accept(proof('staff'),{...request(verified),role:'InstitutionAdmin'}),denied('INVALID_INPUT'));
  const race=await Promise.allSettled([a.accept(proof('staff'),request(verified)),b.accept(proof('staff'),request(verified))]);
  assert.equal(race.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(race.filter(r=>r.status==='rejected'&&['AUTH_PROOF_FAILED','INVITE_UNAVAILABLE'].includes(r.reason?.code)).length,1);
  const accepted=race.find(r=>r.status==='fulfilled').value;assert.equal(accepted.state,'accepted');assert.equal(await Membership.countDocuments({}),1);
  assert.equal((await identities.context(auth,org)).membershipId,accepted.membershipId);
  assert.equal((await identities.context(auth,org)).role,'Resolver');await assert.rejects(identities.context(auth,foreign),denied('FORBIDDEN'));
  const receipt=(await Invite.findById(invitation.invitationId).select('+acceptanceReceipt').lean()).acceptanceReceipt;
  assert.equal(String(receipt.membershipId),accepted.membershipId);assert.equal(String(receipt.identityId),users.staff.identityId);
  for(const key of ['email','password','mfaCipher','otp','digest'])assert.equal(Object.hasOwn(receipt,key),false);
  step();await assert.rejects(a.accept(proof('staff'),request(verified)),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(issue('staff'),denied('INVITE_UNAVAILABLE'));
  const second=await issue('staff','foreignowner',foreign,'Auditor');
  const secondVerified=await verify('staff',second);step();
  assert.equal((await a.accept(proof('staff'),request(secondVerified))).state,'accepted');
  assert.deepEqual(new Set((await identities.contexts(auth)).map(c=>c.role)),new Set(['Resolver','Auditor']));
  // Force unique membership conflict after a real verified invitation. Failed acceptance must roll back both proof consumption and invite state.
  step();const duplicate=await issue('duplicate'),duplicateVerified=await verify('duplicate',duplicate);step();
  const d=(await Invite.findById(duplicate.invitationId).lean());
  await Membership.create({institutionId:org,identityId:users.duplicate.identityId,role:'Triage',sourceInvitationId:oid(),issuerGrantId:d.issuerGrantId,issuerGrantRevision:d.issuerGrantRevision,issuerMembershipId:d.issuerMembershipId,issuerMembershipRevision:d.issuerMembershipRevision,verifiedAt:new Date(now),active:true});
  const before=await lastStep('duplicate');
  await assert.rejects(a.accept(proof('duplicate'),request(duplicateVerified)),denied('INVITE_UNAVAILABLE'));
  assert.equal(await lastStep('duplicate'),before);
  assert.equal((await Invite.findById(duplicate.invitationId).lean()).state,'email_verified');
  assert.equal(await Membership.countDocuments({sourceInvitationId:duplicate.invitationId}),0);
  // Revoke exact invitation; no OTP or acceptance afterward.
  step();const revoked=await issue('revoked');step();
  assert.equal((await a.revoke(proof('owner'),request(revoked))).state,'revoked');
  assert.equal((await Invite.findById(revoked.invitationId).select('+challenge').lean()).challenge.digest,undefined);
  await assert.rejects(verify('revoked',revoked),denied('INVITE_UNAVAILABLE'));
  // Issuer authority revision changes invalidate already-proven invitation.
  step();const stale=await issue('staleissuer'),staleProof=await verify('staleissuer',stale);step();
  await Authority.updateOne({institutionId:org,identityId:users.owner.identityId},{$inc:{revision:1}});
  const staleBefore=await lastStep('staleissuer');
  await assert.rejects(a.accept(proof('staleissuer'),request(staleProof)),denied('INVITE_UNAVAILABLE'));
  assert.equal(await lastStep('staleissuer'),staleBefore);
  // A verified recipient proof bound to old email/session revisions cannot grant after session invalidation.
  const old=await issue('stalesession'),oldProof=await verify('stalesession',old);step();
  await Account.updateOne({_id:users.stalesession.identityId},{$inc:{sessionVersion:1,emailRevision:1}});
  await assert.rejects(a.accept(proof('stalesession'),request(oldProof)),denied('AUTH_PROOF_FAILED'));
  await assert.rejects(a.accept(proof('stalesession',1),request(oldProof)),denied('INVITE_UNAVAILABLE'));
  const expired=await issue('expired'),expiredProof=await verify('expired',expired);
  step();const locked=await issue('locked');
  const bad=deliveries.get(users.locked.email)==='000000'?'000001':'000000';
  for(let j=0;j<MAX_ATTEMPTS;j++){await assert.rejects(a.verify(proof('locked'),{...scope(locked),code:bad}),denied('EMAIL_CODE_INVALID'));step();}
  const lockedRow=await Invite.findById(locked.invitationId).select('+challenge').lean();
  assert.equal(lockedRow.state,'locked');assert.equal(lockedRow.challenge.attempts,MAX_ATTEMPTS);assert.equal(lockedRow.challenge.digest,undefined);
  await assert.rejects(verify('locked',locked),denied('INVITE_UNAVAILABLE'));
  const failed=await issue('failed','owner',org,'Resolver',service(async()=>{throw Error('isolated mock failure');}));
  assert.equal(failed.state,'delivery_failed');assert.equal((await Invite.findById(failed.invitationId).select('+challenge').lean()).challenge.digest,undefined);
  step();const otpDeadline=await issue('otpdeadline');now+=TTL_MS;
  await assert.rejects(verify('otpdeadline',otpDeadline),denied('INVITE_UNAVAILABLE'));
  now+=INVITE_MAX_MS+TTL_MS;
  await assert.rejects(a.accept(proof('expired'),request(expiredProof)),denied('INVITE_UNAVAILABLE'));
  assert.equal(await Membership.countDocuments({sourceInvitationId:expired.invitationId}),0);
  assert.equal(await Membership.countDocuments({}),3); // two accepted + one inert duplicate-race fixture
  assert.equal(await Account.countDocuments({}),Object.keys(users).length);
  for(const collection of ['admins','students','workflowmemberships'])assert.equal(await mongoose.connection.db.collection(collection).countDocuments({}),0);
  await Invite.collection.dropIndex('institutionId_1_targetEmail_1');
  await assert.rejects(issue('revoked'),/indexes unavailable/);
 }finally{
  if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
 }
});
