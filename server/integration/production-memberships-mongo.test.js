'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign,createCipheriv}=require('node:crypto'),bcrypt=require('bcrypt'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createMembershipCapture,eligibilityPayload}=require('../identity/production-memberships');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {totp}=require('../identity/mfa-crypto');
const oid=()=>new mongoose.Types.ObjectId(),deny=e=>['AUTH_UNAVAILABLE','OWNER_BOOTSTRAP_UNAVAILABLE','THROTTLED'].includes(e?.code);
function fromBase32(value){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);}
function fixtureEnvelope(seed,key,identity){const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from('grs:canonical-pilot-totp:v1:'+identity));const encrypted=Buffer.concat([cipher.update(seed),cipher.final()]);return ['v1',iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),encrypted.toString('base64url')].join('.');}
test('owned migrated canonical membership services: staff proof/replay/role and student signed review/activation/revocation',async()=>{
 const fixture=await openDisposable();let core,other;const seeds=[];
 try{
  const {connection,marker,db}=fixture;await migrate(connection,marker);
  let now=Date.now();const platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519');
  const capture=[],delivery=createMembershipCapture(async msg=>{capture.push({...msg});return true;});
  const config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,membershipProofKey:randomBytes(32),membershipDelivery:delivery,clock:()=>now};
  core=await createCanonicalPilotAuth(config);other=await createCanonicalPilotAuth(config);
  const org=String(oid()),foreign=String(oid()),dept=String(oid());
  await registerFixtureSchool(core,{platform,institutionId:org,owner:school.publicKey,eligibility:registrar.publicKey,departmentIds:[dept],now});
  const email='school-owner@example.invalid',setup=await core.prepareOwner({institutionId:org,email}),ownerSeed=fromBase32(setup.setupKey),pw=randomBytes(24).toString('base64url');seeds.push(ownerSeed);
  const fields={institutionId:org,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const signOwner=(keys,purpose)=>{const payload={...fields,purpose};return {payload,signature:sign(null,proofPayload(payload),keys.privateKey).toString('base64url')};};
  const owner=await core.bootstrapOwner(setup.handle,{approval:signOwner(school,'institution-owner-approval'),possession:signOwner(mail,'mailbox-owner-possession'),password:pw,authenticatorCode:totp(ownerSeed,Math.floor(now/30000))});
  // Independently provisioned reserved test identities only. Runtime has no
  // non-owner identity creation endpoint; this is NOT a provisioning path.
  async function specimen(address){
   const identity=oid(),seed=randomBytes(20),password=randomBytes(24).toString('base64url'),date=new Date(now);seeds.push(seed);
   await db.collection('pilot_accounts').insertOne({_id:identity,canonicalEmail:address,emailVerifiedAt:date,emailRevision:0,sessionVersion:0,disabled:false,fence:0,createdAt:date,updatedAt:date});
   await db.collection('pilot_credentials').insertOne({_id:oid(),identityId:identity,active:true,passwordHash:await bcrypt.hash(password,12),mfaCipher:fixtureEnvelope(seed,config.mfaKey,String(identity)),mfaKeyVersion:1,lastStep:-1,passwordChangedAt:date,mfaConfiguredAt:date,passkeyHandle:randomBytes(32).toString('base64url'),createdAt:date,updatedAt:date});
   return {identityId:String(identity),email:address,seed,password};
  }
  const own={identityId:owner.identityId,email,seed:ownerSeed,password:pw},staff=await specimen('school-staff@example.invalid'),student=await specimen('school-student@example.invalid'),outsider=await specimen('other-identity@example.invalid');
  async function login(a){now+=30000;return core.login({email:a.email,password:a.password,authenticatorCode:totp(a.seed,Math.floor(now/30000))});}
  const ownS=await login(own),staffS=await login(staff),studentS=await login(student),outsideS=await login(outsider);
  const fresh=a=>{now+=30000;return {currentPassword:a.password,authenticatorCode:totp(a.seed,Math.floor(now/30000))};};
  const call=(which,s,a,body,adapter=core)=>adapter.memberships[which](s.bearer,s.csrf,{...body,...fresh(a)});
  const invitationBody={institutionId:org,targetEmail:staff.email,role:'Resolver'};
  await assert.rejects(call('issue',outsideS,outsider,invitationBody),deny);
  await assert.rejects(call('issue',ownS,own,{...invitationBody,institutionId:foreign}),deny);
  await assert.rejects(call('issue',ownS,own,{...invitationBody,role:'InstitutionAdmin'}),deny);
  await assert.rejects(core.memberships.issue(ownS.bearer,staffS.csrf,{...invitationBody,...fresh(own)}),deny);
  assert.equal(capture.length,0);assert.equal(await db.collection('pilot_invites').countDocuments(),0);
  const issued=await call('issue',ownS,own,invitationBody),inbox=capture.at(-1);assert.equal(issued.state,'awaiting_code');assert.equal(inbox.email,staff.email);
  const observed={...issued,mailboxExpiresAt:new Date(inbox.expiresAt),mailboxCodeUsable:true,invitationExpired:false};
  assert.deepEqual(await core.memberships.inviteStatus(staffS.bearer,{institutionId:org,invitationId:issued.invitationId}),observed);
  assert.deepEqual(await other.memberships.inviteStatus(ownS.bearer,{institutionId:org,invitationId:issued.invitationId}),observed);
  await assert.rejects(core.memberships.inviteStatus(outsideS.bearer,{institutionId:org,invitationId:issued.invitationId}),deny);
  await assert.rejects(core.memberships.inviteStatus(staffS.bearer,{institutionId:foreign,invitationId:issued.invitationId}),deny);
  const invId=new mongoose.Types.ObjectId(issued.invitationId),verifyBody={institutionId:org,invitationId:issued.invitationId,code:inbox.otp};
  const targetRow=await db.collection('pilot_invites').findOne({_id:invId});assert.notEqual(targetRow.challenge.digest,inbox.otp);assert.equal(inbox.institutionId,org);assert.equal(inbox.requestId,targetRow.challenge.challengeId);
  await assert.rejects(call('verifyInvite',outsideS,outsider,verifyBody),deny);
  await assert.rejects(call('verifyInvite',staffS,staff,{...verifyBody,institutionId:foreign}),deny);
  const wrongCode=inbox.otp==='000001'?'000002':'000001';
  await assert.rejects(call('verifyInvite',staffS,staff,{...verifyBody,code:wrongCode}),deny);
  assert.equal((await db.collection('pilot_invites').findOne({_id:invId})).challenge.attempts,1);
  const verified=await call('verifyInvite',staffS,staff,verifyBody,other);assert.equal(verified.state,'email_verified');
  assert.equal((await db.collection('pilot_invites').findOne({_id:invId})).challenge.digest,undefined);
  const acceptBody={institutionId:org,invitationId:issued.invitationId,expectedRevision:verified.revision};
  await assert.rejects(call('accept',staffS,staff,{...acceptBody,expectedRevision:verified.revision-1}),deny);
  await db.collection('pilot_owner_grants').updateOne({institutionId:new mongoose.Types.ObjectId(org)},{$set:{active:false}});
  await assert.rejects(call('accept',staffS,staff,acceptBody),deny);
  assert.equal(await db.collection('pilot_memberships').countDocuments(),0);
  await db.collection('pilot_owner_grants').updateOne({institutionId:new mongoose.Types.ObjectId(org)},{$set:{active:true}});
  // Exact same fresh TOTP, receipt, session across two adapters: one winner.
  const proof=fresh(staff),r=await Promise.allSettled([core.memberships.accept(staffS.bearer,staffS.csrf,{...acceptBody,...proof}),other.memberships.accept(staffS.bearer,staffS.csrf,{...acceptBody,...proof})]);
  assert.equal(r.filter(x=>x.status==='fulfilled').length,1);const accepted=r.find(x=>x.status==='fulfilled').value;
  assert.equal(await db.collection('pilot_memberships').countDocuments(),1);
  const staffRole=await other.memberships.roleContext(staffS.bearer,{institutionId:org,kind:'staff'});assert.equal(staffRole.role,'Resolver');
  await assert.rejects(core.memberships.roleContext(staffS.bearer,{institutionId:foreign,kind:'staff'}),deny);
  await assert.rejects(call('accept',staffS,staff,acceptBody),deny);
  const revoked=await call('revokeMembership',ownS,own,{institutionId:org,kind:'staff',relationId:accepted.membershipId,expectedRevision:0});assert.equal(revoked.status,'revoked');
  await assert.rejects(core.memberships.roleContext(staffS.bearer,{institutionId:org,kind:'staff'}),deny);
  // Nonaccepted invitation can be revoked, leaving no route to role claim.
  const invitedOutside=await call('issue',ownS,own,{...invitationBody,targetEmail:outsider.email}),outsideCode=capture.at(-1).otp;
  const revokedInvite=await call('revokeInvite',ownS,own,{institutionId:org,invitationId:invitedOutside.invitationId,expectedRevision:invitedOutside.revision});assert.equal(revokedInvite.state,'revoked');
  await assert.rejects(call('verifyInvite',outsideS,outsider,{institutionId:org,invitationId:invitedOutside.invitationId,code:outsideCode}),deny);
  assert.equal((await db.collection('pilot_invites').findOne({_id:new mongoose.Types.ObjectId(invitedOutside.invitationId)})).challenge.digest,undefined);
  // Student: pending/email proof carries no role and is identity/session
  // bound. Owner must use independently signed exact eligibility evidence.
  const started=await call('beginStudent',studentS,student,{institutionId:org,departmentId:dept}),studentInbox=capture.at(-1);
  assert.equal(started.state,'awaiting_code');
  const pendingRow=await db.collection('pilot_pending').findOne({_id:new mongoose.Types.ObjectId(started.pendingId)});assert.equal(studentInbox.institutionId,org);assert.equal(studentInbox.requestId,pendingRow.challenge.challengeId);assert.notEqual(studentInbox.requestId,inbox.requestId);
  await assert.rejects(call('beginStudent',studentS,student,{institutionId:org,departmentId:dept}),deny);
  assert.equal(await db.collection('pilot_pending').countDocuments(),1);
  const studentBody={institutionId:org,departmentId:dept,pendingId:started.pendingId};
  assert.deepEqual(await core.memberships.pendingStatus(studentS.bearer,studentBody),started);
  assert.deepEqual(await other.memberships.pendingStatus(ownS.bearer,studentBody),started);
  await assert.rejects(core.memberships.pendingStatus(outsideS.bearer,studentBody),deny);
  await assert.rejects(core.memberships.pendingStatus(ownS.bearer,{...studentBody,institutionId:foreign}),deny);
  await assert.rejects(core.memberships.pendingStatus(studentS.bearer,{...studentBody,departmentId:String(oid())}),deny);
  await assert.rejects(call('verifyStudent',outsideS,outsider,{...studentBody,code:studentInbox.otp}),deny);
  const reviewedReady=await call('verifyStudent',studentS,student,{...studentBody,code:studentInbox.otp},other);
  assert.equal(reviewedReady.state,'email_verified');await assert.rejects(core.memberships.roleContext(studentS.bearer,{institutionId:org,kind:'student'}),deny);
  const p=await db.collection('pilot_pending').findOne({_id:new mongoose.Types.ObjectId(started.pendingId)});
  assert.equal(String(p.identityId),student.identityId);assert.equal(p.challenge.digest,undefined);
  const eligibility={...studentBody,identityId:student.identityId,email:student.email,emailRevision:0,sessionVersion:0,expectedRevision:reviewedReady.revision,decision:'approve',reason:'enrollment_verified',issuedAt:now,expiresAt:now+86400000};
  const signEligibility=(payload,key=registrar)=>({payload,signature:sign(null,eligibilityPayload(payload),key.privateKey).toString('base64url')});
  const approvedReceipt=signEligibility(eligibility),reviewBody={...studentBody,expectedRevision:reviewedReady.revision,eligibility:approvedReceipt};
  await assert.rejects(call('reviewStudent',ownS,own,{...reviewBody,eligibility:signEligibility(eligibility,school)}),deny);
  await assert.rejects(call('reviewStudent',ownS,own,{...reviewBody,eligibility:signEligibility({...eligibility,identityId:outsider.identityId})}),deny);
  const approved=await call('reviewStudent',ownS,own,reviewBody);assert.equal(approved.state,'review_approved');
  const activateBody={...studentBody,expectedRevision:approved.revision,eligibility:approvedReceipt};
  await assert.rejects(call('activate',outsideS,outsider,activateBody),deny);
  await assert.rejects(call('activate',studentS,student,{...activateBody,eligibility:signEligibility({...eligibility,issuedAt:now,expiresAt:now+86400000})}),deny);
  // Reviewer role revision change after approval invalidates activation;
  // restore the exact revision only in owned rehearsal to test rollback.
  const authority={institutionId:new mongoose.Types.ObjectId(org)};
  await db.collection('pilot_owner_authorities').updateOne(authority,{$inc:{revision:1}});
  await assert.rejects(call('activate',studentS,student,activateBody),deny);
  assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);
  await db.collection('pilot_owner_authorities').updateOne(authority,{$inc:{revision:-1}});
  const aProof=fresh(student),race=await Promise.allSettled([core.memberships.activate(studentS.bearer,studentS.csrf,{...activateBody,...aProof}),other.memberships.activate(studentS.bearer,studentS.csrf,{...activateBody,...aProof})]);
  assert.equal(race.filter(x=>x.status==='fulfilled').length,1);const activated=race.find(x=>x.status==='fulfilled').value;
  assert.equal(await db.collection('pilot_enrollments').countDocuments(),1);
  const context=await core.memberships.roleContext(studentS.bearer,{institutionId:org,kind:'student'});
  assert.equal(context.role,'Student');assert.equal(context.departmentId,dept);
  await assert.rejects(other.memberships.roleContext(studentS.bearer,{institutionId:foreign,kind:'student'}),deny);
  await assert.rejects(call('activate',studentS,student,activateBody),deny);
  await call('revokeMembership',ownS,own,{institutionId:org,kind:'student',relationId:activated.enrollmentId,expectedRevision:0});
  await assert.rejects(core.memberships.roleContext(studentS.bearer,{institutionId:org,kind:'student'}),deny);
  const audit=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());
  for(const value of [pw,ownS.bearer,ownS.csrf,student.email,staff.email,approvedReceipt.signature])assert(!audit.includes(value));
  assert.equal(capture.length,3);
 }finally{for(const seed of seeds)seed.fill(0);core?.dispose();other?.dispose();await closeDisposable(fixture,{drop:true});}
});
