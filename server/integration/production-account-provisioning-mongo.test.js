'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {provisioningPayload,createProvisioningCapture,TTL}=require('../identity/production-account-provisioning');
const {totp}=require('../identity/mfa-crypto');
const oid=()=>new mongoose.Types.ObjectId(),deny=e=>['AUTH_UNAVAILABLE','THROTTLED','OWNER_BOOTSTRAP_UNAVAILABLE'].includes(e?.code);
function fromBase32(value){let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);}
test('canonical non-owner provisioning v7: durable proof, role isolation, revocation, rollback and concurrent takeover defense',async()=>{
 const fixture=await openDisposable();let core,other;const seeds=[];
 try{
  const {connection,marker,db}=fixture;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519');
  const capture=[],delivery=createProvisioningCapture(m=>{capture.push(m);return true;});
  const cfg={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,provisioningMaterial:randomBytes(32),provisioningDelivery:delivery,clock:()=>now};
  await assert.rejects(createCanonicalPilotAuth({...cfg,provisioningPublicKey:school.publicKey}),deny);
  await assert.rejects(createCanonicalPilotAuth({...cfg,provisioningMaterial:cfg.sessionKey}),deny);
  core=await createCanonicalPilotAuth(cfg);other=await createCanonicalPilotAuth(cfg);
  const inst=String(oid());await registerFixtureSchool(core,{platform,institutionId:inst,owner:school.publicKey,provisioning:registrar.publicKey,now});
  const ownerEmail='owner@example.invalid',setup=await core.prepareOwner({institutionId:inst,email:ownerEmail}),ownerSeed=fromBase32(setup.setupKey),pw=randomBytes(24).toString('base64url');seeds.push(ownerSeed);
  function ownProof(key,purpose){const payload={institutionId:inst,email:ownerEmail,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL,purpose};return {payload,signature:sign(null,proofPayload(payload),key.privateKey).toString('base64url')};}
  await core.bootstrapOwner(setup.handle,{approval:ownProof(school,'institution-owner-approval'),possession:ownProof(mail,'mailbox-owner-possession'),password:pw,authenticatorCode:totp(ownerSeed,Math.floor(now/30000))});
  const p=core.accountProvisioning,o=other.accountProvisioning;
  function approval(email,purpose='student-account',overrides={},key=registrar){const payload={purpose,institutionId:inst,email,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL,...overrides};return {payload,signature:sign(null,provisioningPayload(payload),key.privateKey).toString('base64url')};}
  await assert.rejects(p.begin({approval:approval('student@example.invalid','student-account',{},school)}),deny);
  await assert.rejects(p.begin({approval:approval('student@example.invalid','student-account',{institutionId:String(oid())})}),deny);
  await assert.rejects(p.begin({approval:approval(ownerEmail)}),deny);
  const receipt=approval('student@example.invalid');
  await assert.rejects(p.begin({approval:{...receipt,payload:{...receipt.payload,email:'other@example.invalid'}}}),deny);
  const starts=await Promise.allSettled([p.begin({approval:receipt}),o.begin({approval:receipt})]);assert.equal(starts.filter(x=>x.status==='fulfilled').length,1);const start=starts.find(x=>x.status==='fulfilled').value;assert.equal(capture.length,1);
  const stored=await db.collection('pilot_account_provisioning').findOne({approvalId:receipt.payload.approvalId});assert.notEqual(stored.otpDigest,capture[0].otp);assert.notEqual(stored.handleDigest,start.handle);
  await assert.rejects(o.verify(start.handle,randomBytes(32).toString('base64url'),{code:capture[0].otp}),deny);
  const wrong=capture[0].otp==='000001'?'000002':'000001';assert.equal((await p.verify(start.handle,start.csrf,{code:wrong})).attemptsRemaining,4);
  const checked=await o.verify(start.handle,start.csrf,{code:capture[0].otp});assert.equal(checked.state,'verified');const seed=fromBase32(checked.setupKey);seeds.push(seed);
  await assert.rejects(p.verify(start.handle,start.csrf,{code:capture[0].otp}),deny);
  const afterVerify=await db.collection('pilot_account_provisioning').findOne({_id:stored._id});assert.equal(afterVerify.otpDigest,undefined);assert.notEqual(afterVerify.seedCipher,checked.setupKey);
  const body={password:randomBytes(24).toString('base64url'),authenticatorCode:totp(seed,Math.floor(now/30000))};
  await db.collection('pilot_owner_authorities').updateOne({institutionId:new mongoose.Types.ObjectId(inst)},{$inc:{revision:1}});
  await assert.rejects(p.complete(start.handle,start.csrf,body),deny);assert.equal(await db.collection('pilot_accounts').countDocuments(),1);
  await db.collection('pilot_owner_authorities').updateOne({institutionId:new mongoose.Types.ObjectId(inst)},{$inc:{revision:-1}});
  const finishes=await Promise.allSettled([p.complete(start.handle,start.csrf,body),o.complete(start.handle,start.csrf,body)]);assert.equal(finishes.filter(x=>x.status==='fulfilled').length,1);const created=finishes.find(x=>x.status==='fulfilled').value;
  assert.equal(created.purpose,'student-account');assert.equal(await db.collection('pilot_accounts').countDocuments(),2);assert.equal(await db.collection('pilot_credentials').countDocuments(),2);assert.equal(await db.collection('pilot_owner_grants').countDocuments(),1);assert.equal(await db.collection('pilot_memberships').countDocuments(),0);assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);assert.equal(await db.collection('pilot_audit').countDocuments({event:'account_provisioned'}),1);
  const completed=await db.collection('pilot_account_provisioning').findOne({_id:stored._id});assert.equal(completed.seedCipher,undefined);
  await assert.rejects(p.begin({approval:approval('student@example.invalid')}),deny);
  now+=30000;const login=await core.login({email:'student@example.invalid',password:body.password,authenticatorCode:totp(seed,Math.floor(now/30000))});await assert.rejects(core.ownerContext(login.bearer,inst),deny);
  const staff=await p.begin({approval:approval('staff@example.invalid','staff-account')});assert.equal((await o.revoke(staff.handle,staff.csrf,{})).status,'revoked');await assert.rejects(p.verify(staff.handle,staff.csrf,{code:capture.at(-1).otp}),deny);
  const sameEmail='race@example.invalid',r1=await p.begin({approval:approval(sameEmail,'staff-account')}),c1=capture.at(-1).otp,r2=await o.begin({approval:approval(sameEmail,'student-account')}),c2=capture.at(-1).otp;
  const v1=await p.verify(r1.handle,r1.csrf,{code:c1}),v2=await o.verify(r2.handle,r2.csrf,{code:c2}),s1=fromBase32(v1.setupKey),s2=fromBase32(v2.setupKey);seeds.push(s1,s2);
  const competing=await Promise.allSettled([p.complete(r1.handle,r1.csrf,{password:randomBytes(24).toString('base64url'),authenticatorCode:totp(s1,Math.floor(now/30000))}),o.complete(r2.handle,r2.csrf,{password:randomBytes(24).toString('base64url'),authenticatorCode:totp(s2,Math.floor(now/30000))})]);
  assert.equal(competing.filter(x=>x.status==='fulfilled').length,1);assert.equal(await db.collection('pilot_accounts').countDocuments({canonicalEmail:sameEmail}),1);assert.equal(await db.collection('pilot_credentials').countDocuments(),3);
  assert.equal(await db.collection('pilot_account_provisioning').countDocuments({email:sameEmail,state:'completed'}),1);
  assert.equal(await db.collection('pilot_audit').countDocuments({event:'account_provisioned'}),2);
  const expired=await p.begin({approval:approval('expired@example.invalid')});now+=TTL;await assert.rejects(p.verify(expired.handle,expired.csrf,{code:capture.at(-1).otp}),deny);
 }finally{core?.dispose();other?.dispose();seeds.forEach(s=>s.fill(0));await closeDisposable(fixture,{drop:true});}
});
