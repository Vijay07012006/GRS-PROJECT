'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),mongoose=require('mongoose'),bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Credential=require('../model/CanonicalCredentialFixture'),Enrollment=require('../model/CanonicalStudentEnrollment'),CanonicalMembership=require('../model/CanonicalStaffMembership'),Pending=require('../model/PendingStudentEmail');
const Admin=require('../model/Admin'),Owner=require('../model/InstitutionOwner'),Membership=require('../model/WorkflowMembership'),Unit=require('../model/InstitutionUnit'),College=require('../model/collage');
const {createCanonicalIdentityFixtureRepository}=require('../identity/canonical-identity-fixture-repository');
const {createPendingStudentEmailRepository}=require('../identity/pending-student-email-repository');
const {createPendingStudentEmailService}=require('../identity/pending-student-email-service');
const {createPendingStudentReviewRepository}=require('../identity/pending-student-review-repository');
const {createPendingStudentReviewService}=require('../identity/pending-student-review-service');
const {createCanonicalStudentActivationRepository}=require('../identity/canonical-student-activation-repository');
const {createCanonicalStudentActivationService}=require('../identity/canonical-student-activation-service');
const {ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const oid=()=>String(new mongoose.Types.ObjectId()),denied=code=>e=>e?.code===code;
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
test('disposable actual student proof-review-activation and canonical student context',async()=>{
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');let owned=false;
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal(mongoose.connection.name,name);
  assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
  for(const model of [Account,Credential,Enrollment,CanonicalMembership,Pending,Admin,Owner,Membership,Unit,College]){await model.createCollection();await model.createIndexes();}
  let now=Date.now(),reviewSession=3;const emailKey=randomBytes(32),canonicalMfa=randomBytes(32),legacyMfa=randomBytes(32),org=oid(),foreign=oid(),campus=oid(),dept=oid(),foreignCampus=oid(),foreignDept=oid(),reviewer=oid();
  await College.insertMany([{_id:org,name:'Synthetic activation school',code:'ACT-A'},{_id:foreign,name:'Synthetic foreign school',code:'ACT-B'}]);
  await Unit.insertMany([{_id:campus,institutionId:org,kind:'campus',code:'BASE',name:'Synthetic base'},{_id:dept,institutionId:org,kind:'department',code:'CORE',name:'Synthetic core',parentCampusId:campus},{_id:foreignCampus,institutionId:foreign,kind:'campus',code:'BASE',name:'Synthetic other base'},{_id:foreignDept,institutionId:foreign,kind:'department',code:'CORE',name:'Synthetic other core',parentCampusId:foreignCampus}]);
  const identities=createCanonicalIdentityFixtureRepository({marker,clock:()=>now}),users={},initialStep=Math.floor(now/30000);
  function distinctSecret(){let secret;do{secret=randomBytes(20);}while(new Set(Array.from({length:60},(_,i)=>totp(secret,initialStep-1+i))).size!==60);return secret;}
  for(const label of ['student','other','duplicate','sourcecollision','oldreceipt','revoked','staleepoch','stalesession','archived','changedemail','expired','selfreview']){
   const email=label==='selfreview'?'legacy-owner@example.invalid':label+'@example.invalid';
   const identityId=(await identities.provisionSyntheticFixture({canonicalEmail:email})).identityId,phrase=randomBytes(24).toString('hex'),secret=distinctSecret();
   await Credential.create({identityId,active:true,passwordHash:await bcrypt.hash(phrase,4),mfaCipher:encryptSecret(secret,canonicalMfa,identityId)});
   users[label]={email,identityId,phrase,secret};
  }
  const ownerPhrase=randomBytes(24).toString('hex'),ownerSecret=distinctSecret();
  await Admin.create({_id:reviewer,email:'legacy-owner@example.invalid',loginKey:'legacy-owner@example.invalid',password:await bcrypt.hash(ownerPhrase,4),sessionVersion:reviewSession,mfaEnabled:true,mfaCipher:encryptSecret(ownerSecret,legacyMfa,reviewer),mfaLastStep:-1});
  const grant=await Owner.create({institutionId:org,adminId:reviewer,active:true,verifiedAt:new Date(now-1000)});
  const membership=await Membership.create({institutionId:org,adminId:reviewer,role:'InstitutionAdmin',active:true,verifiedAt:new Date(now-1000)});
  const pending=createPendingStudentEmailService(createPendingStudentEmailRepository({marker}),{key:emailKey,clock:()=>now});
  const reviews=createPendingStudentReviewService(createPendingStudentReviewRepository({marker}),{mfaMaterial:legacyMfa,clock:()=>now});
  const repo=()=>createCanonicalStudentActivationRepository({marker,mfaMaterial:canonicalMfa,clock:()=>now});
  const repoA=repo(),repoB=repo(),a=createCanonicalStudentActivationService(repoA),b=createCanonicalStudentActivationService(repoB);
  function step(){now+=30000;}
  const proof=(label,sessionVersion=0)=>({identityId:users[label].identityId,sessionVersion,currentPassword:users[label].phrase,authenticatorCode:totp(users[label].secret,Math.floor(now/30000))});
  const ownerAuth=()=>({id:reviewer,role:'Admin',sessionVersion:reviewSession});
  const beforeStep=async label=>(await Credential.findOne({identityId:users[label].identityId}).lean()).lastStep;
  async function approve(label,decision='approve'){
   step();
   const prepared=await pending.prepare({institutionId:org,departmentId:dept,email:users[label].email});
   assert.equal(await pending.settle(prepared.scope,prepared.delivery.challengeId,'accepted'),true);
   assert.deepEqual(await pending.verify(prepared.scope,prepared.delivery.otp),{state:'email_verified'});
   const status=await reviews.status(ownerAuth(),org,prepared.scope.pendingId);
   const reviewed=await reviews.decide(ownerAuth(),org,prepared.scope.pendingId,{departmentId:dept,expectedRevision:status.revision,decision,reason:decision==='approve'?'enrollment_verified':'enrollment_unconfirmed',eligibilityConfirmed:decision==='approve',currentPassword:ownerPhrase,authenticatorCode:totp(ownerSecret,Math.floor(now/30000))});
   return {institutionId:org,departmentId:dept,pendingId:prepared.scope.pendingId,expectedRevision:reviewed.revision};
  }
  const first=await approve('student');
  const approved=await Pending.findById(first.pendingId).select('+review +challenge').lean();
  assert.equal(approved.state,'review_approved');assert.equal(approved.challenge.digest,undefined);
  assert.equal(String(approved.review.reviewerMembershipId),String(membership._id));assert.equal(approved.review.reviewerSessionVersion,reviewSession);
  assert.equal(await Enrollment.countDocuments({}),0);
  await assert.rejects(a.context(proof('student'),{institutionId:org}),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.activate(proof('student'),{...first,role:'InstitutionAdmin'}),denied('INVALID_INPUT'));
  await assert.rejects(a.activate(proof('student'),{...first,institutionId:foreign,departmentId:foreignDept}),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.activate(proof('student'),{...first,departmentId:foreignDept}),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.activate(proof('other'),first),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.activate(proof('student'),{...first,expectedRevision:first.expectedRevision-1}),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.activate({...proof('student'),currentPassword:randomBytes(24).toString('hex')},first),denied('AUTH_PROOF_FAILED'));
  // A credential token from a different repository instance cannot authorize this one.
  const unrelated=await repoB.authenticate(proof('student'));
  await assert.rejects(repoA.activate(unrelated,first),denied('AUTH_PROOF_FAILED'));
  assert.equal(await beforeStep('student'),-1);
  const outcomes=await Promise.allSettled([a.activate(proof('student'),first),b.activate(proof('student'),first)]);
  assert.equal(outcomes.filter(r=>r.status==='fulfilled').length,1);
  assert.equal(outcomes.filter(r=>r.status==='rejected'&&['AUTH_PROOF_FAILED','ENROLLMENT_UNAVAILABLE'].includes(r.reason?.code)).length,1);
  const activated=outcomes.find(r=>r.status==='fulfilled').value;
  assert.equal(activated.state,'enrollment_activated');assert.equal(await Enrollment.countDocuments({}),1);
  const receipt=(await Pending.findById(first.pendingId).select('+activationReceipt').lean()).activationReceipt;
  assert.equal(String(receipt.identityId),users.student.identityId);assert.equal(String(receipt.enrollmentId),activated.enrollmentId);assert.equal(receipt.approvedRevision,first.expectedRevision);
  assert.equal((await Pending.findById(first.pendingId).lean()).activationReceipt,undefined);
  const safe=await reviews.status(ownerAuth(),org,first.pendingId);
  assert.equal(safe.state,'enrollment_activated');assert.equal(safe.reviewable,false);assert.equal(safe.identityId,undefined);assert.equal(safe.enrollmentId,undefined);
  await assert.rejects(a.context(proof('student'),{institutionId:org}),denied('AUTH_PROOF_FAILED'));
  step();
  await assert.rejects(a.activate(proof('student'),first),denied('ENROLLMENT_UNAVAILABLE'));
  await assert.rejects(a.context(proof('student'),{institutionId:foreign}),denied('ENROLLMENT_UNAVAILABLE'));
  const ctx=await a.context(proof('student'),{institutionId:org});
  assert.equal(ctx.role,'Student');assert.equal(ctx.departmentId,dept);assert.equal(ctx.enrollmentId,activated.enrollmentId);
  await assert.rejects(identities.context({identityId:users.student.identityId,sessionVersion:0,mfaVerified:true},org),denied('FORBIDDEN'));
  // Duplicate school+identity and source-pending constraints roll back the proof and leave decision untouched.
  const duplicate=await approve('duplicate'),sourceCollision=await approve('sourcecollision');
  const inert={institutionId:org,departmentId:dept,reviewerId:reviewer,reviewAuthorityGrantId:grant._id,reviewerMembershipId:membership._id,approvedRevision:3,verifiedAt:new Date(now),active:true};
  await Enrollment.create({...inert,identityId:users.duplicate.identityId,sourcePendingId:oid()});
  await Enrollment.create({...inert,identityId:users.other.identityId,sourcePendingId:sourceCollision.pendingId});
  for(const [label,request] of [['duplicate',duplicate],['sourcecollision',sourceCollision]]){
   const previous=await beforeStep(label);await assert.rejects(a.activate(proof(label),request),denied('ENROLLMENT_UNAVAILABLE'));
   assert.equal(await beforeStep(label),previous);assert.equal((await Pending.findById(request.pendingId).lean()).state,'review_approved');
  }
  await assert.rejects(a.context(proof('duplicate'),{institutionId:org}),denied('ENROLLMENT_UNAVAILABLE')); // inert fixture has no valid receipt
  const old=await approve('oldreceipt');
  await Pending.updateOne({_id:old.pendingId},{$unset:{'review.reviewerMembershipId':1}});
  await assert.rejects(a.activate(proof('oldreceipt'),old),denied('ENROLLMENT_UNAVAILABLE'));
  const revoked=await approve('revoked');
  await Owner.updateOne({_id:grant._id},{$set:{active:false}});
  await assert.rejects(a.activate(proof('revoked'),revoked),denied('ENROLLMENT_UNAVAILABLE'));
  // Restored fixture is a new authority epoch; old decision cannot be revived.
  await Owner.updateOne({_id:grant._id},{$set:{active:true,verifiedAt:new Date(grant.verifiedAt.valueOf()+1)}});
  await assert.rejects(a.activate(proof('revoked'),revoked),denied('ENROLLMENT_UNAVAILABLE'));
  const staleEpoch=await approve('staleepoch');
  await Membership.updateOne({_id:membership._id},{$set:{verifiedAt:new Date(membership.verifiedAt.valueOf()+1)}});
  await assert.rejects(a.activate(proof('staleepoch'),staleEpoch),denied('ENROLLMENT_UNAVAILABLE'));
  const staleSession=await approve('stalesession');
  await Admin.updateOne({_id:reviewer},{$inc:{sessionVersion:1}});reviewSession++;
  await assert.rejects(a.activate(proof('stalesession'),staleSession),denied('ENROLLMENT_UNAVAILABLE'));
  const archived=await approve('archived');
  await Unit.updateOne({_id:campus,institutionId:org},{$set:{active:false}});
  await assert.rejects(a.activate(proof('archived'),archived),denied('ENROLLMENT_UNAVAILABLE'));
  step();await assert.rejects(a.context(proof('student'),{institutionId:org}),denied('ENROLLMENT_UNAVAILABLE'));
  await Unit.updateOne({_id:campus,institutionId:org},{$set:{active:true}});
  const changed=await approve('changedemail');
  await Account.updateOne({_id:users.changedemail.identityId},{$inc:{emailRevision:1}});
  await assert.rejects(a.activate(proof('changedemail'),changed),denied('ENROLLMENT_UNAVAILABLE'));
  const self=await approve('selfreview');
  await assert.rejects(a.activate(proof('selfreview'),self),denied('ENROLLMENT_UNAVAILABLE'));
  const expired=await approve('expired');now+=ACTIVATION_WINDOW_MS;
  await assert.rejects(a.activate(proof('expired'),expired),denied('ENROLLMENT_UNAVAILABLE'));
  assert.equal(await Enrollment.countDocuments({}),3); // one activated + two inert uniqueness fixtures
  assert.equal(await CanonicalMembership.countDocuments({}),0);assert.equal(await mongoose.connection.db.collection('students').countDocuments({}),0);
  assert.equal(await Account.countDocuments({}),Object.keys(users).length);assert.equal(await Admin.countDocuments({}),1);
  // Missing required unique index fails closed even for a synthetically known identity.
  await Enrollment.collection.dropIndex('sourcePendingId_1');
  await assert.rejects(a.context(proof('student'),{institutionId:org}),/indexes unavailable/);
 }finally{
  if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
 }
});
