'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),mongoose=require('mongoose'),bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Credential=require('../model/CanonicalCredentialFixture'),Change=require('../model/CanonicalEmailChangeRequest'),Invite=require('../model/CanonicalStaffInvitation');
const CanonicalMembership=require('../model/CanonicalStaffMembership'),Enrollment=require('../model/CanonicalStudentEnrollment'),Pending=require('../model/PendingStudentEmail');
const {OwnerGrantFixture:CanonicalGrant,OwnerAuthorityFixture:CanonicalAuthority}=require('../model/CanonicalOwnerFixture');
const Admin=require('../model/Admin'),Owner=require('../model/InstitutionOwner'),Membership=require('../model/WorkflowMembership'),College=require('../model/collage'),Unit=require('../model/InstitutionUnit');
const {createCanonicalIdentityFixtureRepository}=require('../identity/canonical-identity-fixture-repository');
const {createCanonicalStaffInviteRepository}=require('../identity/canonical-staff-invite-repository');
const {createCanonicalStaffInviteService}=require('../identity/canonical-staff-invite-service');
const {createPendingStudentEmailRepository}=require('../identity/pending-student-email-repository');
const {createPendingStudentEmailService}=require('../identity/pending-student-email-service');
const {createPendingStudentReviewRepository}=require('../identity/pending-student-review-repository');
const {createPendingStudentReviewService}=require('../identity/pending-student-review-service');
const {createCanonicalStudentActivationRepository}=require('../identity/canonical-student-activation-repository');
const {createCanonicalStudentActivationService}=require('../identity/canonical-student-activation-service');
const {createCanonicalEmailChangeRepository}=require('../identity/canonical-email-change-repository');
const {createCanonicalEmailChangeService}=require('../identity/canonical-email-change-service');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const {TTL_MS,MAX_ATTEMPTS}=require('../identity/email-challenge');
const oid=()=>String(new mongoose.Types.ObjectId()),denied=code=>e=>e?.code===code;
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
test('disposable dual-mailbox canonical email change preserves student/staff access and atomically invalidates sessions and stale invites',async()=>{
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');let owned=false;
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal(mongoose.connection.name,name);
  assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
  for(const model of [Account,Credential,Change,Invite,CanonicalMembership,Enrollment,Pending,CanonicalGrant,CanonicalAuthority,Admin,Owner,Membership,College,Unit]){await model.createCollection();await model.createIndexes();}
  let now=Date.now();const initialStep=Math.floor(now/30000),canonicalMfa=randomBytes(32),legacyMfa=randomBytes(32),staffEmailKey=randomBytes(32),studentEmailKey=randomBytes(32),changeEmailKey=randomBytes(32);
  const orgA=oid(),orgB=oid(),orgC=oid(),campus=oid(),dept=oid(),reviewer=oid();
  await College.insertMany([{_id:orgA,name:'Synthetic school A',code:'ECH-A'},{_id:orgB,name:'Synthetic school B',code:'ECH-B'},{_id:orgC,name:'Synthetic school C',code:'ECH-C'}]);
  await Unit.insertMany([{_id:campus,institutionId:orgA,kind:'campus',code:'BASE',name:'Synthetic campus'},{_id:dept,institutionId:orgA,kind:'department',code:'CORE',name:'Synthetic department',parentCampusId:campus}]);
  function distinctSecret(){let s;do{s=randomBytes(20);}while(new Set(Array.from({length:120},(_,i)=>totp(s,initialStep-1+i))).size!==120);return s;}
  const identities=createCanonicalIdentityFixtureRepository({marker,clock:()=>now}),users={};
  for(const label of ['old','issuer','occupied','other','secondary','stale']){
   const email=label+'@example.invalid',identityId=(await identities.provisionSyntheticFixture({canonicalEmail:email})).identityId,phrase=randomBytes(24).toString('hex'),secret=distinctSecret();
   await Credential.create({identityId,active:true,passwordHash:await bcrypt.hash(phrase,4),mfaCipher:encryptSecret(secret,canonicalMfa,identityId)});
   users[label]={identityId,email,phrase,secret};
  }
  const reviewerPhrase=randomBytes(24).toString('hex'),reviewerSecret=distinctSecret();
  await Admin.create({_id:reviewer,email:'legacy-reviewer@example.invalid',loginKey:'legacy-reviewer@example.invalid',password:await bcrypt.hash(reviewerPhrase,4),sessionVersion:3,mfaEnabled:true,mfaCipher:encryptSecret(reviewerSecret,legacyMfa,reviewer),mfaLastStep:-1});
  await Owner.create({institutionId:orgA,adminId:reviewer,active:true,verifiedAt:new Date(now)});
  await Membership.create({institutionId:orgA,adminId:reviewer,role:'InstitutionAdmin',active:true,verifiedAt:new Date(now)});
  for(const org of [orgB,orgC]){
   await CanonicalGrant.create({institutionId:org,identityId:users.issuer.identityId,active:true,verifiedAt:new Date(now)});
   await CanonicalAuthority.create({institutionId:org,identityId:users.issuer.identityId,role:'InstitutionAdmin',active:true,verifiedAt:new Date(now)});
  }
  const pending=createPendingStudentEmailService(createPendingStudentEmailRepository({marker}),{key:studentEmailKey,clock:()=>now});
  const review=createPendingStudentReviewService(createPendingStudentReviewRepository({marker}),{mfaMaterial:legacyMfa,clock:()=>now});
  const activation=createCanonicalStudentActivationService(createCanonicalStudentActivationRepository({marker,mfaMaterial:canonicalMfa,clock:()=>now}));
  const staffDeliveries=new Map(),staff=createCanonicalStaffInviteService(createCanonicalStaffInviteRepository({marker,emailKey:staffEmailKey,mfaMaterial:canonicalMfa,clock:()=>now}),{mockTransport:async d=>{staffDeliveries.set(d.email,d.otp);return 'accepted';}});
  const step=()=>{now+=30000;};
  const proof=(label,sessionVersion=0)=>({identityId:users[label].identityId,sessionVersion,currentPassword:users[label].phrase,authenticatorCode:totp(users[label].secret,Math.floor(now/30000))});
  const scope=i=>({institutionId:i.institutionId,invitationId:i.invitationId});
  const request=i=>({...scope(i),expectedRevision:i.revision});
  // Actual prior student OTP + institutional review + canonical activation.
  step();
  const prepared=await pending.prepare({institutionId:orgA,departmentId:dept,email:users.old.email});
  assert.equal(await pending.settle(prepared.scope,prepared.delivery.challengeId,'accepted'),true);
  assert.deepEqual(await pending.verify(prepared.scope,prepared.delivery.otp),{state:'email_verified'});
  const reviewerAuth={id:reviewer,role:'Admin',sessionVersion:3},status=await review.status(reviewerAuth,orgA,prepared.scope.pendingId);
  const reviewed=await review.decide(reviewerAuth,orgA,prepared.scope.pendingId,{departmentId:dept,expectedRevision:status.revision,decision:'approve',reason:'enrollment_verified',eligibilityConfirmed:true,currentPassword:reviewerPhrase,authenticatorCode:totp(reviewerSecret,Math.floor(now/30000))});
  const enrollment=await activation.activate(proof('old'),{institutionId:orgA,departmentId:dept,pendingId:prepared.scope.pendingId,expectedRevision:reviewed.revision});
  assert.equal(enrollment.state,'enrollment_activated');
  // Actual canonical staff invitation acceptance in another school.
  step();const first=await staff.issue(proof('issuer'),{institutionId:orgB,targetEmail:users.old.email,role:'Resolver'});
  const verified=await staff.verify(proof('old'),{...scope(first),code:staffDeliveries.get(users.old.email)});
  step();const member=await staff.accept(proof('old'),request(verified));assert.equal(member.state,'accepted');
  step();const studentBefore=await activation.context(proof('old'),{institutionId:orgA});
  const originalAuth={identityId:users.old.identityId,sessionVersion:0,mfaVerified:true},staffBefore=await identities.context(originalAuth,orgB);
  assert.equal(studentBefore.enrollmentId,enrollment.enrollmentId);assert.equal(staffBefore.membershipId,member.membershipId);
  // A genuine open, already-verified invitation must become stale; unrelated target stays untouched.
  step();const stale=await staff.issue(proof('issuer'),{institutionId:orgC,targetEmail:users.old.email,role:'Auditor'});
  const staleVerified=await staff.verify(proof('old'),{...scope(stale),code:staffDeliveries.get(users.old.email)});
  step();const unaffected=await staff.issue(proof('issuer'),{institutionId:orgC,targetEmail:users.other.email,role:'Triage'});
  const credentialBefore=await Credential.findOne({identityId:users.old.identityId}).select('+passwordHash +mfaCipher').lean();
  const mails=new Map();
  const changeRepo=()=>createCanonicalEmailChangeRepository({marker,emailKey:changeEmailKey,mfaMaterial:canonicalMfa,clock:()=>now});
  const change=(transport=async d=>{assert.match(d.email,/\.invalid$/);mails.set(d.side,d);return 'accepted';})=>createCanonicalEmailChangeService(changeRepo(),{mockTransport:transport});
  const a=change(),b=change(),body={newEmail:'new@example.invalid'};
  await assert.rejects(a.start(proof('old'),{...body,identityId:users.other.identityId}),denied('INVALID_INPUT'));
  await assert.rejects(a.start(proof('old'),{newEmail:'real@example.org'}),denied('INVALID_INPUT'));
  const started=await a.start(proof('old'),body);
  assert.equal(started.state,'awaiting_codes');assert.equal(started.oldEmail,undefined);assert.equal(started.newEmail,undefined);assert.equal(mails.get('old').email,users.old.email);assert.equal(mails.get('new').email,body.newEmail);
  assert.notEqual(mails.get('old').otp,mails.get('new').otp);
  const stored=await Change.findById(started.requestId).lean();assert.equal(stored.oldProof,undefined);assert.equal(stored.newProof,undefined);assert.equal(stored.oldEmail,undefined);
  const req=x=>({requestId:x.requestId,expectedRevision:x.revision});
  const verify=(label,r,side,sessionVersion=0,s=a)=>s.verify(proof(label,sessionVersion),{requestId:r.requestId,side,code:mails.get(side).otp});
  await assert.rejects(verify('other',started,'old'),denied('EMAIL_CHANGE_UNAVAILABLE'));
  step();
  await assert.rejects(a.start(proof('old'),{newEmail:'duplicate-open@example.invalid'}),denied('EMAIL_CHANGE_UNAVAILABLE'));
  await assert.rejects(a.verify(proof('old'),{requestId:started.requestId,side:'old',code:mails.get('new').otp}),denied('EMAIL_CODE_INVALID'));
  step();const oldVerified=await verify('old',started,'old');assert.equal(oldVerified.oldVerified,true);assert.equal(oldVerified.newVerified,false);
  step();await assert.rejects(a.commit(proof('old'),req(oldVerified)),denied('EMAIL_CHANGE_UNAVAILABLE'));
  const both=await verify('old',started,'new');assert.equal(both.state,'verified');assert.equal(both.newVerified,true);assert.equal(both.oldVerified,true);
  await assert.rejects(a.commit(proof('old'),req(both)),denied('AUTH_PROOF_FAILED'));
  step();await assert.rejects(a.commit(proof('old'),{...req(both),expectedRevision:both.revision-1}),denied('EMAIL_CHANGE_UNAVAILABLE'));
  const race=await Promise.allSettled([a.commit(proof('old'),req(both)),b.commit(proof('old'),req(both))]);
  assert.equal(race.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(race.filter(x=>x.status==='rejected'&&['AUTH_PROOF_FAILED','EMAIL_CHANGE_UNAVAILABLE'].includes(x.reason?.code)).length,1);
  const changed=race.find(x=>x.status==='fulfilled').value;assert.equal(changed.state,'changed');assert.equal(changed.identityId,users.old.identityId);assert.equal(changed.emailRevision,1);assert.equal(changed.sessionVersion,1);assert.equal(changed.reauthenticate,true);assert.equal(changed.closedInvitations,1);
  assert.equal(await Account.exists({canonicalEmail:users.old.email}),null);
  const after=await Account.findOne({canonicalEmail:body.newEmail}).select('+canonicalEmail').lean();assert.equal(String(after._id),users.old.identityId);assert.equal(after.emailRevision,1);assert.equal(after.sessionVersion,1);
  const credentialAfter=await Credential.findOne({identityId:users.old.identityId}).select('+passwordHash +mfaCipher').lean();
  assert.equal(String(credentialAfter._id),String(credentialBefore._id));assert.equal(credentialAfter.passwordHash===credentialBefore.passwordHash,true);assert.equal(credentialAfter.mfaCipher===credentialBefore.mfaCipher,true);
  const receipt=(await Change.findById(started.requestId).select('+changeReceipt +oldProof +newProof').lean());
  assert.equal(receipt.oldProof.digest,undefined);assert.equal(receipt.newProof.digest,undefined);assert.equal(receipt.changeReceipt.previousSessionVersion,0);assert.equal(receipt.changeReceipt.newSessionVersion,1);
  for(const key of ['oldEmail','newEmail','otp','passwordHash','mfaCipher'])assert.equal(Object.hasOwn(receipt.changeReceipt,key),false);
  const closed=await Invite.findById(stale.invitationId).select('+challenge').lean();assert.equal(closed.state,'revoked');assert.equal(closed.challenge.digest,undefined);
  assert.equal((await Invite.findById(unaffected.invitationId).lean()).state,'awaiting_code');assert.equal((await Invite.findById(first.invitationId).lean()).state,'accepted');
  await assert.rejects(identities.context(originalAuth,orgB),denied('FORBIDDEN'));
  await assert.rejects(activation.context(proof('old'),{institutionId:orgA}),denied('AUTH_PROOF_FAILED'));
  step();
  await assert.rejects(staff.accept(proof('old',1),request(staleVerified)),denied('INVITE_UNAVAILABLE'));
  await assert.rejects(a.commit(proof('old',1),req(both)),denied('EMAIL_CHANGE_UNAVAILABLE'));
  const studentAfter=await activation.context(proof('old',1),{institutionId:orgA}),staffAfter=await identities.context({...originalAuth,sessionVersion:1},orgB);
  assert.equal(studentAfter.enrollmentId,studentBefore.enrollmentId);assert.equal(staffAfter.membershipId,staffBefore.membershipId);assert.equal(staffAfter.role,'Resolver');assert.equal(studentAfter.role,'Student');
  // Unique global address conflict after both mailbox proofs must roll back final auth consumption.
  step();const conflict=await a.start(proof('old',1),{newEmail:users.occupied.email});step();await verify('old',conflict,'old',1);step();const conflictBoth=await verify('old',conflict,'new',1);step();
  const previous=(await Credential.findOne({identityId:users.old.identityId}).lean()).lastStep;
  await assert.rejects(a.commit(proof('old',1),req(conflictBoth)),denied('EMAIL_CHANGE_UNAVAILABLE'));
  assert.equal((await Credential.findOne({identityId:users.old.identityId}).lean()).lastStep,previous);
  assert.equal((await Change.findById(conflict.requestId).lean()).state,'verified');
  assert.equal(String((await Account.findOne({canonicalEmail:users.occupied.email}).lean())._id),users.occupied.identityId);
  assert.equal(String((await Account.findOne({canonicalEmail:body.newEmail}).lean())._id),users.old.identityId);
  assert.equal((await a.revoke(proof('old',1),req(conflictBoth))).state,'revoked');
  // One mailbox only does not suffice in the other direction; lock and terminal expiry.
  const secondary=await a.start(proof('secondary'),{newEmail:'secondary-new@example.invalid'});step();const newOnly=await verify('secondary',secondary,'new');assert.equal(newOnly.oldVerified,false);step();
  await assert.rejects(a.commit(proof('secondary'),req(newOnly)),denied('EMAIL_CHANGE_UNAVAILABLE'));
  const wrong=mails.get('old').otp==='000000'?'000001':'000000';
  for(let i=0;i<MAX_ATTEMPTS;i++){await assert.rejects(a.verify(proof('secondary'),{requestId:secondary.requestId,side:'old',code:wrong}),denied('EMAIL_CODE_INVALID'));step();}
  const locked=await Change.findById(secondary.requestId).select('+oldProof +newProof').lean();assert.equal(locked.state,'locked');assert.equal(locked.oldProof.attempts,MAX_ATTEMPTS);assert.equal(locked.oldProof.digest,undefined);assert.equal(locked.newProof.digest,undefined);
  const expiring=await a.start(proof('secondary'),{newEmail:'expired-new@example.invalid'});now+=TTL_MS;
  await assert.rejects(verify('secondary',expiring,'old'),denied('EMAIL_CHANGE_UNAVAILABLE'));
  const failed=await change(async()=>{throw Error('isolated mock failure');}).start(proof('secondary'),{newEmail:'failed-new@example.invalid'});
  assert.equal(failed.state,'delivery_failed');const expired=await Change.findById(expiring.requestId).select('+oldProof +newProof').lean();assert.equal(expired.state,'expired');assert.equal(expired.oldProof.digest,undefined);assert.equal(expired.newProof.digest,undefined);
  // Session revision mutation invalidates pending old/new request; explicit current request may close stale record.
  const staleRequest=await a.start(proof('stale'),{newEmail:'stale-new@example.invalid'});step();
  await Account.updateOne({_id:users.stale.identityId},{$inc:{sessionVersion:1}});
  await assert.rejects(verify('stale',staleRequest,'old',1),denied('EMAIL_CHANGE_UNAVAILABLE'));
  await a.start(proof('stale',1),{newEmail:'fresh-new@example.invalid'});
  assert.equal((await Change.findById(staleRequest.requestId).lean()).state,'revoked');
  assert.equal(await Account.countDocuments({}),Object.keys(users).length);assert.equal(await CanonicalMembership.countDocuments({}),1);assert.equal(await Enrollment.countDocuments({}),1);
  assert.equal(await Admin.countDocuments({}),1);assert.equal(await mongoose.connection.db.collection('students').countDocuments({}),0);
  await Change.collection.dropIndex('identityId_1');
  await assert.rejects(a.start(proof('other'),{newEmail:'index-missing@example.invalid'}),/indexes unavailable/);
 }finally{
  if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
 }
});
