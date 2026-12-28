'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {createOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {totp}=require('../identity/mfa-crypto');
const seedFromBase32=value=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);};
async function openHttp(core){
 let app;const server=http.createServer((req,res)=>app(req,res));
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 const close=()=>new Promise(r=>server.close(r));
 return {origin,close,call(path,{method='GET',body,headers={}}={}){
  return new Promise((resolve,reject)=>{
   const payload=body===undefined?undefined:JSON.stringify(body);
   const request=http.request(origin+'/api/pilot/'+path,{method,headers:{'X-GRS-Pilot':'1',...(method==='POST'?{Origin:origin,'Content-Type':'application/json'}:{}),...(payload?{'Content-Length':Buffer.byteLength(payload)}:{}),...headers}},res=>{
    let text='';res.on('data',c=>text+=c);res.on('end',()=>{assert.equal(res.headers['cache-control'],'no-store');resolve({status:res.statusCode,value:JSON.parse(text),cookies:res.headers['set-cookie']||[]});});
   });request.on('error',reject);request.end(payload);
  });
 }};
}
const pick=(r,name)=>r.cookies.find(v=>v.startsWith(name+'=')),pair=(v)=>v.split(';')[0],value=(v)=>pair(v).split('=')[1];
function assertCookie(v,httpOnly){assert(v);assert.match(v,/; Secure/i);assert.match(v,/; SameSite=Strict/i);assert.match(v,/; Path=\//i);assert.equal(/; HttpOnly/i.test(v),httpOnly);assert(!/; Domain=/i.test(v));}
test('actual canonical HTTP owner ceremony survives adapter restart; strict cookies, CSRF, origin, role and logout',async()=>{
 const fixture=await openDisposable();let core,live;
 try{
  const {db,connection,marker}=fixture;await migrate(connection,marker);
  let now=Date.now(),platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');
  const captures=new Map(),captureCount=new Map(),delivery=createOwnerMailboxCapture({capture:message=>{if(message.email==='failed@example.invalid')return false;if(message.email==='uncertain@example.invalid')throw Error('fixture delivery unavailable');captureCount.set(message.email,(captureCount.get(message.email)||0)+1);captures.set(message.email,message.otp);return true;}});
  const config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),mailboxProofKey:randomBytes(32),mailboxPrivateKey:mail.privateKey,mailboxDelivery:delivery,platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now};
  core=await createCanonicalPilotAuth(config);live=await openHttp(core);
  const institutionId=String(new mongoose.Types.ObjectId()),email='http-owner@example.invalid',request={institutionId,email};
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,now});
  for(const headers of [{Origin:'https://foreign.example.invalid'},{Host:'foreign.example.invalid'},{'X-Forwarded-For':'127.0.0.1'},{'X-GRS-Pilot':'0'},{'Sec-Fetch-Site':'cross-site'}])assert.equal((await live.call('owner/prepare',{method:'POST',body:request,headers})).status,403);
  const setup=await live.call('owner/prepare',{method:'POST',body:request});assert.equal(setup.status,201);
  const ceremony=pick(setup,COOKIE.ceremony),ceremonyCsrf=pick(setup,COOKIE.ceremonyCsrf);assertCookie(ceremony,true);assertCookie(ceremonyCsrf,false);assert(!JSON.stringify(setup.value).includes(value(ceremony)));
  const row=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:setup.value.ceremonyId});
  assert(row.seedCipher);assert(!JSON.stringify(row).includes(setup.value.setupKey));assert(!JSON.stringify(row).includes(value(ceremony)));
  const ceremonyHeaders={Cookie:pair(ceremony)+'; '+pair(ceremonyCsrf),'X-GRS-Ceremony-CSRF':value(ceremonyCsrf)};
  assert.equal((await live.call('owner/mailbox/start',{method:'POST',body:{},headers:{Cookie:ceremonyHeaders.Cookie}})).status,403);
  const sends=await Promise.all([live.call('owner/mailbox/start',{method:'POST',body:{},headers:ceremonyHeaders}),live.call('owner/mailbox/start',{method:'POST',body:{},headers:ceremonyHeaders})]);assert.deepEqual(sends.map(r=>r.status).sort(),[200,401]);
  const started=sends.find(r=>r.status===200);assert.equal(started.value.state,'awaiting_code');assert.equal(captureCount.get(email),1);
  const otp=captures.get(email);assert.match(otp,/^\d{6}$/);assert(!Object.hasOwn(started.value,'otp'));assert(!Object.hasOwn(started.value,'code'));
  const proof=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:setup.value.ceremonyId});assert(proof.digest);assert(!Object.hasOwn(proof,'otp'));assert(!Object.hasOwn(proof,'code'));assert.notEqual(proof.digest,otp);
  const seed=seedFromBase32(setup.value.setupKey),password=randomBytes(24).toString('base64url');
  const fields={institutionId,email,ceremonyId:setup.value.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const receipt=(keys,purpose)=>{const payload={...fields,purpose};return {payload,signature:sign(null,proofPayload(payload),keys.privateKey).toString('base64url')};};
  // Independent mailbox and school receipt issuers are simulated in this
  // test process only, not exposed as HTTP endpoints.
  const complete={approval:receipt(school,'institution-owner-approval'),password,authenticatorCode:totp(seed,Math.floor(now/30000))};
  await live.close();live=null;core.dispose();core=await createCanonicalPilotAuth(config);live=await openHttp(core);
  for(const headers of [{},{Cookie:pair(ceremony)+'; '+pair(ceremony)},{Cookie:COOKIE.ceremony+'=bad'}])assert.equal((await live.call('owner/complete',{method:'POST',body:complete,headers})).status,403);
  const wrong=otp==='000000'?'111111':'000000';
  const mismatch=await live.call('owner/mailbox/verify',{method:'POST',body:{code:wrong},headers:ceremonyHeaders});assert.deepEqual(mismatch.value,{state:'awaiting_code',attemptsRemaining:4});
  const verifications=await Promise.all([live.call('owner/mailbox/verify',{method:'POST',body:{code:otp},headers:ceremonyHeaders}),live.call('owner/mailbox/verify',{method:'POST',body:{code:otp},headers:ceremonyHeaders})]);assert.deepEqual(verifications.map(r=>r.status).sort(),[200,401]);assert.equal(verifications.find(r=>r.status===200).value.state,'verified');
  assert.equal((await live.call('owner/complete',{method:'POST',body:{...complete,possession:receipt(mail,'mailbox-owner-possession')},headers:ceremonyHeaders})).status,403);
  const completions=await Promise.all([live.call('owner/complete',{method:'POST',body:complete,headers:ceremonyHeaders}),live.call('owner/complete',{method:'POST',body:complete,headers:ceremonyHeaders})]);assert.deepEqual(completions.map(r=>r.status).sort(),[201,401]);const finished=completions.find(r=>r.status===201);assert.deepEqual(finished.value,{status:'created',institutionId});
  assertCookie(pick(finished,COOKIE.ceremony),true);assertCookie(pick(finished,COOKIE.ceremonyCsrf),false);
  assert.equal((await live.call('owner/complete',{method:'POST',body:complete,headers:ceremonyHeaders})).status,401);
  const terminal=await db.collection('pilot_owner_ceremonies').findOne({ceremonyId:setup.value.ceremonyId});assert.equal(terminal.state,'completed');assert(!Object.hasOwn(terminal,'seedCipher'));assert(!Object.hasOwn(terminal,'claimDigest'));
  const consumed=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:setup.value.ceremonyId});assert.equal(consumed.state,'consumed');assert(!Object.hasOwn(consumed,'digest'));
  assert.equal((await live.call('session')).status,403);
  now+=30000;
  const login=await live.call('login',{method:'POST',body:{email,password,authenticatorCode:totp(seed,Math.floor(now/30000))}});assert.equal(login.status,200);
  const session=pick(login,COOKIE.session),csrf=pick(login,COOKIE.csrf);assertCookie(session,true);assertCookie(csrf,false);assert(!JSON.stringify(login.value).includes(value(session)));assert(!JSON.stringify(login.value).includes(value(csrf)));
  const cookie=pair(session)+'; '+pair(csrf),headers={Cookie:cookie};
  assert.equal((await live.call('session',{headers})).status,200);
  assert.equal((await live.call('context/'+institutionId,{headers})).value.role,'InstitutionAdmin');
  assert.equal((await live.call('context/'+String(new mongoose.Types.ObjectId()),{headers})).status,401);
  assert.equal((await live.call('session',{headers:{Cookie:pair(session)+'; '+pair(session)}})).status,403);
  assert.equal((await live.call('logout',{method:'POST',body:{},headers})).status,403);
  assert.equal((await live.call('logout',{method:'POST',body:{},headers:{...headers,'X-GRS-CSRF':randomBytes(32).toString('base64url')}})).status,403);
  assert.equal((await live.call('logout',{method:'POST',body:{bearer:value(session)},headers:{...headers,'X-GRS-CSRF':value(csrf)}})).status,403);
  const loggedOut=await live.call('logout',{method:'POST',body:{},headers:{...headers,'X-GRS-CSRF':value(csrf)}});assert.equal(loggedOut.status,200);assertCookie(pick(loggedOut,COOKIE.session),true);assertCookie(pick(loggedOut,COOKIE.csrf),false);
  assert.equal((await live.call('session',{headers})).status,401);
  const records=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());
  for(const privateValue of [email,password,setup.value.setupKey,value(ceremony),value(session),value(csrf),complete.approval.signature])assert(!records.includes(privateValue));
  // Separate ceremonies test lockout and expiry without creating another owner.
  async function newCeremony(address){
   const r=await live.call('owner/prepare',{method:'POST',body:{institutionId,email:address}});
   assert.equal(r.status,201);const h=pick(r,COOKIE.ceremony),c=pick(r,COOKIE.ceremonyCsrf);
   return {id:r.value.ceremonyId,headers:{Cookie:pair(h)+'; '+pair(c),'X-GRS-Ceremony-CSRF':value(c)}};
  }
  const locked=await newCeremony('locked@example.invalid');
  assert.equal((await live.call('owner/mailbox/start',{method:'POST',body:{},headers:locked.headers})).status,200);
  const lockedOtp=captures.get('locked@example.invalid'),bad=lockedOtp==='000000'?'111111':'000000';
  for(let i=0;i<5;i++){const r=await live.call('owner/mailbox/verify',{method:'POST',body:{code:bad},headers:locked.headers});assert.equal(r.value.state,i===4?'locked':'awaiting_code');}
  assert.equal((await live.call('owner/mailbox/verify',{method:'POST',body:{code:lockedOtp},headers:locked.headers})).status,401);
  const lockRow=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:locked.id});assert.equal(lockRow.attempts,5);assert(!Object.hasOwn(lockRow,'digest'));
  const expiry=await newCeremony('expired@example.invalid');
  assert.equal((await live.call('owner/mailbox/start',{method:'POST',body:{},headers:expiry.headers})).status,200);
  assert.equal((await live.call('owner/mailbox/verify',{method:'POST',body:{code:captures.get('expired@example.invalid')},headers:locked.headers})).status,401);
  now+=PROOF_TTL;
  assert.equal((await live.call('owner/mailbox/verify',{method:'POST',body:{code:captures.get('expired@example.invalid')},headers:expiry.headers})).status,401);
  for(const address of ['failed@example.invalid','uncertain@example.invalid']){
   const f=await newCeremony(address);
   const deliveryFailure=await live.call('owner/mailbox/start',{method:'POST',body:{},headers:f.headers});assert.deepEqual(deliveryFailure.value,{state:'delivery_failed'});
   const failed=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:f.id});assert.equal(failed.state,'delivery_failed');assert(!Object.hasOwn(failed,'digest'));
   assert.equal((await live.call('owner/mailbox/verify',{method:'POST',body:{code:'000000'},headers:f.headers})).status,401);
  }
  // Durable quota reserves before capture: three attempts per mailbox/day,
  // fourth refused without new proof row or capture, even different ceremony.
  for(let i=0;i<4;i++){
   const q=await newCeremony('quota@example.invalid');
   const r=await live.call('owner/mailbox/start',{method:'POST',body:{},headers:q.headers});
   assert.equal(r.status,i===3?429:200);
   if(i===3)assert.equal(await db.collection('pilot_owner_mailbox_proofs').countDocuments({ceremonyId:q.id}),0);
  }
  seed.fill(0);
 }finally{if(live)await live.close();core?.dispose();await closeDisposable(fixture,{drop:true});}
});
