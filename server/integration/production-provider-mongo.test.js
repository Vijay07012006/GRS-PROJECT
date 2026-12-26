'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createPilotBrevoRehearsal}=require('../notifications/canonical-brevo-sandbox');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {ENDPOINT}=require('../config/production-email-config');
const {totp}=require('../identity/mfa-crypto');
const seedFromBase32=value=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);};
test('actual canonical mailbox issuer sandbox acceptance cannot verify OTP or create owner; mock transport only',async()=>{
 const fixture=await openDisposable();let core;
 try{
  const {db,connection,marker}=fixture;await migrate(connection,marker);
  const now=Date.now(),platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),email='sandbox-owner@example.invalid',institutionId=String(new mongoose.Types.ObjectId()),seen=new Set();
  let calls=0,code='';
  const transport=createPilotBrevoRehearsal({apiKey:randomBytes(32).toString('hex'),sender:'sender@example.invalid',recipient:email},{
   clock:()=>now,reserveAttempt:async({requestId})=>{if(seen.has(requestId))return false;seen.add(requestId);return true;},
   fetchImpl:async(url,options)=>{calls++;assert.equal(url,ENDPOINT);const payload=JSON.parse(options.body);assert.equal(payload.headers['X-Sib-Sandbox'],'drop');code=payload.textContent.match(/\b[0-9]{6}\b/)[0];return {status:201,json:()=>{throw Error('must not inspect');}};}
  });
  core=await createCanonicalPilotAuth({connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),mailboxProofKey:randomBytes(32),mailboxPrivateKey:mail.privateKey,mailboxDelivery:transport,platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now});
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,now});
  const setup=await core.prepareOwner({institutionId,email}),result=await core.ownerMailbox.start(setup.handle,setup.csrf,{});
  assert.deepEqual(result,{state:'delivery_failed',category:'sandbox_validated'});assert.equal(calls,1);assert.match(code,/^\d{6}$/);
  const state=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:setup.ceremonyId});assert.equal(state.state,'delivery_failed');assert(!Object.hasOwn(state,'digest'));assert.equal(state.verifiedAt,null);
  await assert.rejects(core.ownerMailbox.verify(setup.handle,setup.csrf,{code}),e=>e?.code==='OWNER_BOOTSTRAP_UNAVAILABLE');
  await assert.rejects(core.ownerMailbox.start(setup.handle,setup.csrf,{}));assert.equal(calls,1);
  const payload={purpose:'institution-owner-approval',institutionId,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const approval={payload,signature:sign(null,proofPayload(payload),school.privateKey).toString('base64url')};
  const seed=seedFromBase32(setup.setupKey);
  try{await assert.rejects(core.bootstrapOwner(setup.handle,{approval,password:randomBytes(24).toString('base64url'),authenticatorCode:totp(seed,Math.floor(now/30000))},setup.csrf),e=>e?.code==='OWNER_BOOTSTRAP_UNAVAILABLE');}finally{seed.fill(0);}
  assert.equal(await db.collection('pilot_accounts').countDocuments(),0);assert.equal(await db.collection('pilot_owner_grants').countDocuments(),0);assert.equal(await db.collection('pilot_sessions').countDocuments(),0);
  assert.equal(await db.collection('pilot_audit').countDocuments({event:{$ne:'registry_governance'}}),0);
 }finally{core?.dispose();await closeDisposable(fixture,{drop:true});}
});
