'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,randomInt,createHmac,timingSafeEqual,generateKeyPairSync,sign}=require('node:crypto');
const bcrypt=require('bcrypt'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth,SESSION_TTL}=require('../identity/production-auth-core');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {totp}=require('../identity/mfa-crypto');
const oid=()=>String(new mongoose.Types.ObjectId());
const deny=e=>['AUTH_UNAVAILABLE','OWNER_BOOTSTRAP_UNAVAILABLE','THROTTLED'].includes(e?.code);
const seedFromBase32=value=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);};
test('migrated canonical authentication, independent owner proof, actual persisted session revocation and school isolation',async()=>{
 const fixture=await openDisposable();
 let core,otherCore;
 try{
  const {db,connection,marker}=fixture;
  await migrate(connection,marker);
  let now=Date.now(),platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');
  const config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now};
  core=await createCanonicalPilotAuth(config);otherCore=await createCanonicalPilotAuth(config);
  const signature=(keys,payload)=>({payload,signature:sign(null,proofPayload(payload),keys.privateKey).toString('base64url')});
  async function prepare(institutionId,email){
   const setup=await core.prepareOwner({institutionId,email}),credential=randomBytes(24).toString('base64url'),seed=seedFromBase32(setup.setupKey);
   const fields={institutionId,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
   // Independent mock mailbox process issues an actual purpose-bound challenge
   // and verifies the privately captured OTP before signing possession. No HTTP
   // response or output includes the code.
   const key=randomBytes(32),otp=String(randomInt(0,1000000)).padStart(6,'0'),challengeId=randomBytes(24).toString('hex');
   const mockDigest=value=>createHmac('sha256',key).update(JSON.stringify(['fixture-owner-mailbox-possession',institutionId,email,setup.ceremonyId,challengeId,now+PROOF_TTL,value])).digest();
   const stored=mockDigest(otp),inboxCode=otp;
   assert(timingSafeEqual(stored,mockDigest(inboxCode)));
   key.fill(0);stored.fill(0);
   const approval=signature(institutionId===b?schoolB:school,{...fields,purpose:'institution-owner-approval'}),possession=signature(mail,{...fields,purpose:'mailbox-owner-possession'});
   return {setup,credential,seed,request:{approval,possession,password:credential,authenticatorCode:totp(seed,Math.floor(now/30000))}};
  }
  const a=oid(),b=oid(),foreign=oid(),emailA='owner-a@example.invalid',emailB='owner-b@example.invalid';
  const schoolB=generateKeyPairSync('ed25519');
  await registerFixtureSchool(core,{platform,institutionId:a,owner:school.publicKey,now});await registerFixtureSchool(core,{platform,institutionId:b,owner:schoolB.publicKey,now});
  await assert.rejects(core.prepareOwner({institutionId:a,email:emailA,role:'InstitutionAdmin'}),deny);
  await assert.rejects(core.prepareOwner({institutionId:a,email:'real@example.org'}),deny);
  const bad=await prepare(a,emailA);
  await assert.rejects(core.bootstrapOwner(bad.setup.handle,{...bad.request,possession:bad.request.approval}),deny);
  await assert.rejects(otherCore.bootstrapOwner(bad.setup.handle,bad.request),deny);
  const failed=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:bad.setup.ceremonyId});assert.equal(failed.state,'failed');assert(!Object.hasOwn(failed,'seedCipher'));
  assert.equal(await db.collection('pilot_accounts').countDocuments(),0);
  const expired=await prepare(a,emailA);now+=PROOF_TTL;
  await assert.rejects(otherCore.bootstrapOwner(expired.setup.handle,expired.request),deny);
  const dead=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:expired.setup.ceremonyId});if(dead)assert.equal(dead.state,'prepared');
  const badOtp=await prepare(a,emailA);const codes=new Set([-1,0,1].map(delta=>totp(badOtp.seed,Math.floor(now/30000)+delta)));
  const wrongCode=Array.from({length:10},(_,i)=>String(i).repeat(6)).find(x=>!codes.has(x));
  await assert.rejects(core.bootstrapOwner(badOtp.setup.handle,{...badOtp.request,authenticatorCode:wrongCode}),deny);
  const ownerA=await prepare(a,emailA),ownerB=await prepare(b,emailB);
  const prepared=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:ownerA.setup.ceremonyId});
  assert.equal(prepared.state,'prepared');assert(!JSON.stringify(prepared).includes(ownerA.setup.handle));assert(!JSON.stringify(prepared).includes(ownerA.setup.setupKey));
  const race=await Promise.allSettled([core.bootstrapOwner(ownerA.setup.handle,ownerA.request),otherCore.bootstrapOwner(ownerA.setup.handle,ownerA.request)]);
  assert.equal(race.filter(x=>x.status==='fulfilled').length,1);
  const accountA=race.find(x=>x.status==='fulfilled').value,accountB=await otherCore.bootstrapOwner(ownerB.setup.handle,ownerB.request);
  const receipt=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:ownerA.setup.ceremonyId});assert.equal(receipt.state,'completed');assert(!Object.hasOwn(receipt,'seedCipher'));assert(!Object.hasOwn(receipt,'claimDigest'));
  await assert.rejects(db.collection('pilot_owner_ceremonies').updateOne({_id:receipt._id},{$set:{seedCipher:'invalid-fixture-envelope'}}),e=>e.code===121);
  assert.equal(accountA.status,'created');assert.equal(accountB.status,'created');
  await assert.rejects(core.bootstrapOwner(ownerA.setup.handle,ownerA.request),deny);
  const duplicate=await prepare(a,'duplicate@example.invalid');
  await assert.rejects(core.bootstrapOwner(duplicate.setup.handle,duplicate.request),deny);
  assert.equal(await db.collection('pilot_accounts').countDocuments(),2);
  assert.equal(await db.collection('pilot_credentials').countDocuments(),2);
  assert.equal(await db.collection('pilot_owner_grants').countDocuments(),2);
  const persisted=await db.collection('pilot_credentials').findOne({identityId:new mongoose.Types.ObjectId(accountA.identityId)});
  assert(await bcrypt.compare(ownerA.credential,persisted.passwordHash));assert.notEqual(persisted.passwordHash,ownerA.credential);assert(!JSON.stringify(persisted).includes(ownerA.setup.setupKey));
  const request=(owner,email)=>({email,password:owner.credential,authenticatorCode:totp(owner.seed,Math.floor(now/30000))});
  // Enrolment used this TOTP step; no second session can reuse it.
  await assert.rejects(core.login(request(ownerA,emailA)),deny);
  now+=30000;
  await assert.rejects(core.login({...request(ownerA,emailA),password:randomBytes(24).toString('base64url')}),deny);
  const result=await Promise.allSettled([core.login(request(ownerA,emailA)),otherCore.login(request(ownerA,emailA))]);
  assert.equal(result.filter(x=>x.status==='fulfilled').length,1);
  const sessionA=result.find(x=>x.status==='fulfilled').value;
  const sessionB=await core.login(request(ownerB,emailB));
  const rows=await db.collection('pilot_sessions').find({}).toArray();
  assert.equal(rows.length,2);
  for(const row of rows){assert(!JSON.stringify(row).includes(sessionA.bearer));assert(!JSON.stringify(row).includes(sessionA.csrf));}
  assert.equal((await otherCore.currentSession(sessionA.bearer)).identityId,accountA.identityId);
  assert.equal((await core.ownerContext(sessionA.bearer,a)).role,'InstitutionAdmin');
  await assert.rejects(core.ownerContext(sessionA.bearer,b),deny);
  await assert.rejects(core.ownerContext(sessionB.bearer,foreign),deny);
  await assert.rejects(core.logout(sessionA.bearer,sessionB.csrf),deny);
  assert.equal((await core.currentSession(sessionA.bearer)).identityId,accountA.identityId);
  await db.collection('pilot_owner_grants').updateOne({institutionId:new mongoose.Types.ObjectId(a)},{$set:{active:false},$inc:{revision:1}});
  await assert.rejects(core.ownerContext(sessionA.bearer,a),deny);
  assert.equal((await core.currentSession(sessionA.bearer)).identityId,accountA.identityId);
  await db.collection('pilot_owner_grants').updateOne({institutionId:new mongoose.Types.ObjectId(a)},{$set:{active:true},$inc:{revision:1}});
  await db.collection('pilot_owner_authorities').updateOne({institutionId:new mongoose.Types.ObjectId(a)},{$set:{active:false},$inc:{revision:1}});
  await assert.rejects(core.ownerContext(sessionA.bearer,a),deny);
  assert.equal((await core.ownerContext(sessionB.bearer,b)).identityId,accountB.identityId);
  await core.logout(sessionA.bearer,sessionA.csrf);
  await assert.rejects(core.currentSession(sessionA.bearer),deny);
  now+=30000;
  const sessionC=await core.login(request(ownerB,emailB));
  now+=30000;
  await assert.rejects(core.revokeAll(sessionC.bearer,sessionB.csrf,{password:ownerB.credential,authenticatorCode:totp(ownerB.seed,Math.floor(now/30000))}),deny);
  assert.equal((await core.revokeAll(sessionC.bearer,sessionC.csrf,{password:ownerB.credential,authenticatorCode:totp(ownerB.seed,Math.floor(now/30000))})).status,'revoked');
  await assert.rejects(core.currentSession(sessionB.bearer),deny);await assert.rejects(core.currentSession(sessionC.bearer),deny);
  now+=30000;
  const sessionD=await core.login(request(ownerB,emailB));
  now+=SESSION_TTL;
  await assert.rejects(core.currentSession(sessionD.bearer),deny);
  // Eight unknown-identity attempts consume the shared persisted bucket;
  // the ninth attempt fails before password verification across instances.
  const unknown={email:'unknown@example.invalid',password:randomBytes(24).toString('base64url'),authenticatorCode:totp(ownerB.seed,Math.floor(now/30000))};
  for(let i=0;i<8;i++)await assert.rejects((i%2?core:otherCore).login(unknown),e=>e.code==='AUTH_UNAVAILABLE');
  await assert.rejects(otherCore.login(unknown),e=>e.code==='THROTTLED');
  assert.equal(await db.collection('pilot_audit').countDocuments({event:'owner_bootstrap'}),2);
  const audit=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());
  for(const secret of [ownerA.credential,ownerB.credential,sessionA.bearer,sessionA.csrf,emailA,emailB])assert(!audit.includes(secret));
 }finally{core?.dispose();otherCore?.dispose();await closeDisposable(fixture,{drop:true});}
});
