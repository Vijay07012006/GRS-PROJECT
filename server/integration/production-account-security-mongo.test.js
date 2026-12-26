'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,randomBytes,sign}=require('node:crypto');
const mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {createProvisioningCapture,provisioningPayload,TTL}=require('../identity/production-account-provisioning');
const {createAccountSecurityCapture}=require('../identity/production-account-security');
const {createMembershipCapture}=require('../identity/production-memberships');
const {totp}=require('../identity/mfa-crypto');
const oid=()=>String(new mongoose.Types.ObjectId()),deny=e=>['AUTH_UNAVAILABLE','THROTTLED','OWNER_BOOTSTRAP_UNAVAILABLE'].includes(e?.code);
function decode(v){let a=0,n=0;const b=[];for(const c of v){a=(a<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);n+=5;if(n>=8){n-=8;b.push((a>>>n)&255);}}return Buffer.from(b);}
const receipt=(k,p,serialize)=>({payload:p,signature:sign(null,serialize(p),k.privateKey).toString('base64url')});
test('actual v8 account security: dual independent mailbox proofs, session/revision CAS, rollback, stale proof invalidation and password change',async()=>{
 const f=await openDisposable();let core,other;const seeds=[];
 try{
  const {connection,marker,db}=f;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519'),records=generateKeyPairSync('ed25519');
  const captured=[],provision=[],member=[];
  const cfg={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,accountProofKey:randomBytes(32),accountDelivery:createAccountSecurityCapture(m=>{captured.push(m);return true;}),provisioningMaterial:randomBytes(32),provisioningDelivery:createProvisioningCapture(m=>{provision.push(m);return true;}),membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(m=>{member.push(m);return true;}),clock:()=>now,passkeyOrigin:'http://localhost:43137'};
  await assert.rejects(createCanonicalPilotAuth({...cfg,accountProofKey:cfg.sessionKey}),deny);
  await assert.rejects(createCanonicalPilotAuth({...cfg,accountDelivery:{send:async()=>true}}),deny);
  await assert.rejects(createCanonicalPilotAuth({...cfg,previewContext:{}}),deny); // disposable marker + preview cannot mix
  core=await createCanonicalPilotAuth(cfg);other=await createCanonicalPilotAuth(cfg);
  const org=oid(),dept=oid(),email='security-owner@example.invalid',target='security-target@example.invalid';
  await registerFixtureSchool(core,{platform,institutionId:org,owner:school.publicKey,provisioning:registrar.publicKey,eligibility:records.publicKey,departmentIds:[dept],now});
  const setup=await core.prepareOwner({institutionId:org,email}),seed=decode(setup.setupKey),password=randomBytes(24).toString('base64url');seeds.push(seed);
  const base={institutionId:org,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const owner=await core.bootstrapOwner(setup.handle,{approval:receipt(school,{...base,purpose:'institution-owner-approval'},proofPayload),possession:receipt(mail,{...base,purpose:'mailbox-owner-possession'},proofPayload),password,authenticatorCode:totp(seed,Math.floor(now/30000))});
  async function createAccount(address){
   const approval=receipt(registrar,{purpose:'student-account',institutionId:org,email:address,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL},provisioningPayload);
   const st=await core.accountProvisioning.begin({approval}),v=await core.accountProvisioning.verify(st.handle,st.csrf,{code:provision.at(-1).otp}),s=decode(v.setupKey),p=randomBytes(24).toString('base64url');seeds.push(s);
   const a=await core.accountProvisioning.complete(st.handle,st.csrf,{password:p,authenticatorCode:totp(s,Math.floor(now/30000))});return {...a,email:address,seed:s,password:p};
  }
  const outsider=await createAccount('security-outsider@example.invalid');
  const applicant=await createAccount('security-applicant@example.invalid');
  const login=async(a)=>{now+=30000;return core.login({email:a.email,password:a.password,authenticatorCode:totp(a.seed,Math.floor(now/30000))});};
  const ownerA={email,seed,password},ownerSession=await login(ownerA),secondSession=await login(ownerA),outsideSession=await login(outsider),applicantSession=await login(applicant);
  const fresh=a=>{now+=30000;return {currentPassword:a.password,authenticatorCode:totp(a.seed,Math.floor(now/30000))};};
  const sec=core.accountSecurity,sec2=other.accountSecurity;
  const apply=(service,method,s,b)=>service[method](s.bearer,s.csrf,b);
  const startBody={newEmail:target,...fresh(ownerA)};
  await assert.rejects(sec.start(ownerSession.bearer,outsideSession.csrf,startBody),deny);
  await assert.rejects(apply(sec,'start',ownerSession,{newEmail:outsider.email,...fresh(ownerA)}),deny);
  const inv=await core.memberships.issue(ownerSession.bearer,ownerSession.csrf,{institutionId:org,targetEmail:applicant.email,role:'Resolver',...fresh(ownerA)});
  const pending=await core.memberships.beginStudent(applicantSession.bearer,applicantSession.csrf,{institutionId:org,departmentId:dept,...fresh(applicant)});
  const prep=await apply(sec,'start',ownerSession,{newEmail:target,...fresh(ownerA)});assert.equal(prep.state,'awaiting_codes');assert.equal(captured.length,2);
  const codes=Object.fromEntries(captured.map(m=>[m.purpose,m.otp]));assert.notEqual(codes['canonical-email-change-old'],codes['canonical-email-change-new']);
  const row=await db.collection('pilot_email_changes').findOne({_id:new mongoose.Types.ObjectId(prep.requestId)});
  assert.notEqual(row.oldProof.digest,codes['canonical-email-change-old']);assert.notEqual(row.newProof.digest,codes['canonical-email-change-new']);
  const old={requestId:prep.requestId,side:'old',code:codes['canonical-email-change-old']},next={...old,side:'new',code:codes['canonical-email-change-new']};
  await assert.rejects(apply(sec,'verify',secondSession,old),deny);await assert.rejects(apply(sec,'verify',outsideSession,old),deny);
  await assert.rejects(sec.status(outsideSession.bearer,{requestId:prep.requestId}),deny);
  const wrong=await apply(sec,'verify',ownerSession,{...old,code:next.code});assert.equal(wrong.oldVerified,false);
  assert.equal((await apply(sec,'verify',ownerSession,old)).oldVerified,true);await assert.rejects(apply(sec,'verify',ownerSession,old),deny);
  const ready=await apply(sec2,'verify',ownerSession,next);assert.equal(ready.state,'verified');assert.equal(ready.newVerified,true);
  await assert.rejects(apply(sec,'commit',ownerSession,{requestId:prep.requestId,expectedRevision:ready.revision-1,...fresh(ownerA)}),deny);
  const proof={requestId:prep.requestId,expectedRevision:ready.revision,...fresh(ownerA)};
  const race=await Promise.allSettled([apply(sec,'commit',ownerSession,proof),apply(sec2,'commit',ownerSession,proof)]);
  assert.equal(race.filter(x=>x.status==='fulfilled').length,1);
  await assert.rejects(core.currentSession(ownerSession.bearer),deny);await assert.rejects(other.currentSession(secondSession.bearer),deny);
  const a=await db.collection('pilot_accounts').findOne({_id:new mongoose.Types.ObjectId(owner.identityId)});assert.equal(a.canonicalEmail,target);assert.equal(a.emailRevision,1);assert.equal(a.sessionVersion,1);
  const closed=await db.collection('pilot_email_changes').findOne({_id:row._id});assert.equal(closed.state,'changed');assert.equal(closed.oldProof.digest,undefined);assert.equal(closed.newProof.digest,undefined);
  const revokedInvite=await db.collection('pilot_invites').findOne({_id:new mongoose.Types.ObjectId(inv.invitationId)});assert.equal(revokedInvite.state,'revoked');assert.equal(revokedInvite.challenge.digest,undefined);
  await assert.rejects(login(ownerA),deny);
  const updated={...ownerA,email:target},newSession=await login(updated);assert.equal((await core.ownerContext(newSession.bearer,org)).identityId,owner.identityId);
  // Password changes invalidate applicant pending proof; new attempt with
  // current session/identity revisions is possible without erasing history.
  await core.passkeys.loginOptions({email:applicant.email});
  const challengeQuery={identityId:new mongoose.Types.ObjectId(applicant.identityId),purpose:'login',consumedAt:null};assert.equal(await db.collection('pilot_passkey_challenges').countDocuments(challengeQuery),1);
  const newPassword=randomBytes(24).toString('base64url');
  await assert.rejects(apply(sec,'changePassword',applicantSession,{newPassword:applicant.password,...fresh(applicant)}),deny);
  const pwChange=await apply(sec,'changePassword',applicantSession,{newPassword,...fresh(applicant)});assert.equal(pwChange.status,'changed');
  await assert.rejects(core.currentSession(applicantSession.bearer),deny);assert.equal(await db.collection('pilot_passkey_challenges').countDocuments(challengeQuery),0);
  const revokedPending=await db.collection('pilot_pending').findOne({_id:new mongoose.Types.ObjectId(pending.pendingId)});assert.equal(revokedPending.state,'revoked');assert.equal(revokedPending.challenge.digest,undefined);
  await assert.rejects(login(applicant),deny);
  const applicantNew={...applicant,password:newPassword},relogin=await login(applicantNew),reissued=await core.memberships.beginStudent(relogin.bearer,relogin.csrf,{institutionId:org,departmentId:dept,...fresh(applicantNew)});assert.notEqual(reissued.pendingId,pending.pendingId);
  const cancelled=await apply(sec,'start',newSession,{newEmail:'cancel@example.invalid',...fresh(updated)});
  assert.equal((await apply(sec,'revoke',newSession,{requestId:cancelled.requestId,expectedRevision:cancelled.revision})).state,'revoked');
  await assert.rejects(apply(sec,'verify',newSession,{requestId:cancelled.requestId,side:'old',code:captured.at(-2).otp}),deny);
  const audit=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());for(const v of [email,target,password,newPassword,ownerSession.bearer,ownerSession.csrf])assert(!audit.includes(v));
  assert.equal(sec.recoveryPolicy().automaticRecovery,false);assert.equal(sec.recover,undefined);
 }finally{seeds.forEach(s=>s.fill(0));core?.dispose();other?.dispose();await closeDisposable(f,{drop:true});}
});
