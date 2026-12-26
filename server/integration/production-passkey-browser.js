'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
// Actual Chromium WebAuthn + canonical v3 Mongo HTTP routes. No production
// deployment, browser credential export, private-key reads or provider sends.
const {chromium}=require('playwright'),assert=require('node:assert/strict'),http=require('node:http');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {totp}=require('../identity/mfa-crypto');
const {TTL}=require('../identity/passkey-policy');
const seedFromBase32=value=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);};
let stage='setup';
async function main(){
 const fixture=await openDisposable();let core,server,browser,seed;
 try{
  const {db,connection,marker}=fixture;await migrate(connection,marker);
  let app;server=http.createServer((req,res)=>{
   if(req.url==='/'&&req.method==='GET'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"});res.end('<!doctype html><title>Canonical passkey rehearsal</title><main>Private disposable passkey rehearsal</main>');return;}
   app(req,res);
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const origin='http://localhost:'+server.address().port;
  let now=Date.now();const platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');
  const config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now,passkeyOrigin:origin};
  core=await createCanonicalPilotAuth(config);
  app=createCanonicalPilotHttp({core,origin});
  const institutionId=String(new mongoose.Types.ObjectId()),email='passkey-owner@example.invalid',password=randomBytes(24).toString('base64url');
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,now});
  const setup=await core.prepareOwner({institutionId,email});seed=seedFromBase32(setup.setupKey);
  const fields={institutionId,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const receipt=(keys,purpose)=>{const payload={...fields,purpose};return {payload,signature:sign(null,proofPayload(payload),keys.privateKey).toString('base64url')};};
  const owner=await core.bootstrapOwner(setup.handle,{approval:receipt(school,'institution-owner-approval'),possession:receipt(mail,'mailbox-owner-possession'),password,authenticatorCode:totp(seed,Math.floor(now/30000))});
  const fresh=()=>{now+=30000;return totp(seed,Math.floor(now/30000));};
  stage='browser startup';browser=await chromium.launch({headless:true});const context=await browser.newContext(),page=await context.newPage();
  let external=0,errors=0;page.on('pageerror',()=>errors++);page.on('request',r=>{const u=new URL(r.url());if(['http:','https:'].includes(u.protocol)&&u.origin!==origin)external++;});
  await page.goto(origin);
  const call=(path,body,csrf=true)=>page.evaluate(async({path,body,csrf,cookieName})=>{
   const token=document.cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith(cookieName+'='))?.split('=')[1];
   const res=await fetch('/api/pilot/'+path,{method:body===undefined?'GET':'POST',headers:{'X-GRS-Pilot':'1',...(body===undefined?{}:{'Content-Type':'application/json'}),...(csrf&&token?{'X-GRS-CSRF':token}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
   return {status:res.status,value:await res.json(),noStore:res.headers.get('cache-control')==='no-store'};
  },{path,body,csrf,cookieName:COOKIE.csrf});
  const handle=(options,registration)=>page.evaluate(async({options,registration})=>{
   const decode=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
   const encode=v=>v==null?null:btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
   const publicKey={...options,challenge:decode(options.challenge)};
   if(registration){publicKey.user={...options.user,id:decode(options.user.id)};publicKey.excludeCredentials=(options.excludeCredentials||[]).map(c=>({...c,id:decode(c.id)}));}
   else publicKey.allowCredentials=(options.allowCredentials||[]).map(c=>({...c,id:decode(c.id)}));
   const result=registration?await navigator.credentials.create({publicKey}):await navigator.credentials.get({publicKey});
   if(typeof result.toJSON==='function')return result.toJSON();
   const r=result.response;
   return {id:result.id,rawId:encode(result.rawId),type:result.type,clientExtensionResults:result.getClientExtensionResults(),authenticatorAttachment:result.authenticatorAttachment,
    response:registration?{clientDataJSON:encode(r.clientDataJSON),attestationObject:encode(r.attestationObject),transports:r.getTransports?.()||[]}:{clientDataJSON:encode(r.clientDataJSON),authenticatorData:encode(r.authenticatorData),signature:encode(r.signature),userHandle:encode(r.userHandle)}};
  },{options,registration});
  stage='password sign-in';const login=await call('login',{email,password,authenticatorCode:fresh()});assert.equal(login.status,200);assert(login.noStore);
  assert(!Object.hasOwn(login.value,'bearer'));assert(!Object.hasOwn(login.value,'csrf'));
  const sessionCookie=(await context.cookies()).find(c=>c.name===COOKIE.session);
  assert(sessionCookie?.secure&&sessionCookie.httpOnly&&sessionCookie.sameSite==='Strict');assert.equal(await page.evaluate(n=>document.cookie.includes(n+'='),COOKIE.session),false);
  const cdp=await context.newCDPSession(page);await cdp.send('WebAuthn.enable');
  const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  stage='fresh MFA passkey registration';
  const enrollment={password,authenticatorCode:fresh(),label:'Synthetic browser passkey'};
  assert.equal((await call('passkeys/register/options',enrollment,false)).status,403);
  const options=await call('passkeys/register/options',enrollment);assert.equal(options.status,200);
  assert.equal(options.value.options.rp.id,'localhost');
  // Restart adapter after challenge creation: persisted session/challenge
  // must still be usable with the same independently trusted key material.
  core.dispose();core=await createCanonicalPilotAuth(config);app=createCanonicalPilotHttp({core,origin});
  const registered=await handle(options.value.options,true);
  const accepted=await call('passkeys/register/verify',{response:registered});assert.equal(accepted.status,200);
  assert.equal((await call('passkeys/register/verify',{response:registered})).status,401);
  assert.equal((await call('passkeys/list')).value.items.length,1);
  const stored=await db.collection('pilot_passkeys').findOne({identityId:new mongoose.Types.ObjectId(owner.identityId)});
  assert.equal(stored.active,true);assert.equal(stored.rpID,'localhost');assert.equal(stored.credentialId,registered.id);assert(!Object.hasOwn(stored,'privateKey'));
  const challenges=await db.collection('pilot_passkey_challenges').find({}).toArray();
  assert(challenges.some(x=>x.purpose==='register'&&x.consumedAt instanceof Date));assert(!JSON.stringify(challenges).includes(options.value.options.challenge));
  await call('logout',{});
  stage='passkey login options and expiry';
  const unknown=await call('passkeys/login/options',{email:'unknown@example.invalid'});assert.equal(unknown.status,200);assert.deepEqual(unknown.value.options.allowCredentials,[]);
  const expired=await call('passkeys/login/options',{email});const expiredResponse=await handle(expired.value.options,false);now+=TTL;
  assert.equal((await call('passkeys/login/verify',{email,response:expiredResponse})).status,401);
  stage='actual assertion without user verification';
  await cdp.send('WebAuthn.setUserVerified',{authenticatorId,isUserVerified:false});
  const noUv=await call('passkeys/login/options',{email});
  const noUvAssertion=await handle({...noUv.value.options,userVerification:'discouraged',timeout:10000},false);
  assert.equal(Buffer.from(noUvAssertion.response.authenticatorData,'base64url')[32]&4,0);
  assert.equal((await call('passkeys/login/verify',{email,response:noUvAssertion})).status,401);
  await cdp.send('WebAuthn.setUserVerified',{authenticatorId,isUserVerified:true});
  stage='passkey login and replay';
  const begin=await call('passkeys/login/options',{email});assert.equal(begin.status,200);assert.deepEqual(begin.value.options.allowCredentials,[]);
  const assertion=await handle(begin.value.options,false);
  assert.equal((await call('passkeys/login/verify',{email:'unknown@example.invalid',response:assertion})).status,401);
  const replayRace=await Promise.all([call('passkeys/login/verify',{email,response:assertion}),call('passkeys/login/verify',{email,response:assertion})]);
  assert.deepEqual(replayRace.map(x=>x.status).sort(),[200,401]);
  const passLogin=replayRace.find(x=>x.status===200);assert(!Object.hasOwn(passLogin.value,'bearer'));
  assert.equal((await call('passkeys/login/verify',{email,response:assertion})).status,401);
  assert.equal((await call('context/'+institutionId)).value.role,'InstitutionAdmin');
  assert.equal((await call('context/'+String(new mongoose.Types.ObjectId()))).status,401);
  assert.equal(await db.collection('pilot_sessions').countDocuments({authMethod:'passkey_uv',revokedAt:null}),1);
  stage='fresh MFA revocation';
  const revoke={credentialId:registered.id,password,authenticatorCode:fresh()};
  assert.equal((await call('passkeys/revoke',revoke,false)).status,403);
  assert.equal((await call('passkeys/revoke',revoke)).status,200);
  assert.equal((await call('session')).status,403);
  const revoked=await db.collection('pilot_passkeys').findOne({_id:stored._id});assert.equal(revoked.active,false);assert(revoked.revokedAt instanceof Date);
  const after=await call('passkeys/login/options',{email}),revokedAssertion=await handle(after.value.options,false);
  assert.equal((await call('passkeys/login/verify',{email,response:revokedAssertion})).status,401);
  assert.equal((await call('login',{email,password,authenticatorCode:fresh()})).status,200);
  const audit=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());
  for(const v of [password,setup.setupKey,email,registered.id,assertion.response.signature])assert(!audit.includes(v));
  assert.equal(external,0);assert.equal(errors,0);
  await cdp.send('WebAuthn.removeVirtualAuthenticator',{authenticatorId});await cdp.detach();await context.close();
  console.log('CANONICAL_PASSKEY_BROWSER_OK');
 }finally{seed?.fill(0);if(browser)await browser.close();if(server)await new Promise(r=>server.close(r));core?.dispose();await closeDisposable(fixture,{drop:true});}
}
main().catch(e=>{console.error('Canonical passkey rehearsal failed: '+stage+' '+String(e?.name||'Error'));process.exitCode=1;});
