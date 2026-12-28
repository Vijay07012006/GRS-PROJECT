const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {createPasskeyService}=require('../identity/passkey-service');
const {rpConfig,digest,random,credentials}=require('../identity/passkey-policy');
const {createAuthenticator}=require('./helpers/webauthn-fixture');
const {totp,encryptSecret}=require('../identity/mfa-crypto');
const {createPasskeyRouter}=require('../routes/passkeyRoute');
const origin='http://localhost:43198',rpID='localhost';
function harness(role='Admin'){
 const id=randomBytes(12).toString('hex'),org=randomBytes(12).toString('hex'),department=randomBytes(12).toString('hex'),key=randomBytes(32),secret=randomBytes(20);
 const password=randomBytes(24).toString('base64url');let time=new Date(),row={_id:id,loginKey:id+'@example.invalid',email:id+'@example.invalid',sessionVersion:0,password,mfaEnabled:true,mfaLastStep:Math.floor(time.valueOf()/30000)-1,mfaCipher:encryptSecret(secret,key,id,role==='Student'?org:undefined),...(role==='Student'?{collageId:org,departmentId:department,verifiedEnrollmentAt:time}:{})};
 const a={id,role,sessionVersion:0},copy=()=>structuredClone(row),same=x=>x.id===id&&x.role===role&&x.sessionVersion===row.sessionVersion&&!row.disabled;
 const repo={
  read:async a=>same(a)?copy():null,
  beginEnrollment:async(a,snap,step,pending,handle)=>{if(!same(a)||snap.mfaLastStep!==row.mfaLastStep)return null;row.mfaLastStep=step;row.passkeyRegistration=pending;row.passkeyHandle=handle;return copy();},
  claimEnrollment:async(a,d,o,t)=>{const p=row.passkeyRegistration;if(!same(a)||!p||p.digest!==d||p.origin!==o||p.version!==a.sessionVersion||p.expiresAt<=t)return null;const r=copy();delete row.passkeyRegistration;return r;},
  completeEnrollment:async(a,snap,c)=>{if(!same(a)||row.passkeyHandle!==snap.passkeyHandle||credentials(row).some(x=>x.id===c.id))return null;row.passkeys=[...credentials(row),c];return copy();},
  beginLogin:async(r,email,d,origin,rpID,expiresAt)=>{if(r!==role||row.disabled||row.email!==email||!credentials(row).some(c=>c.rpID===rpID))return null;row.passkeyLoginChallenges=[...(row.passkeyLoginChallenges||[]),{digest:d,origin,expiresAt,version:row.sessionVersion}].slice(-5);return copy();},
  claimLogin:async(r,email,d,o,t)=>{if(r!==role||row.disabled||row.email!==email)return null;const p=(row.passkeyLoginChallenges||[]).find(c=>c.digest===d&&c.origin===o&&c.version===row.sessionVersion&&c.expiresAt>t);if(!p)return null;row.passkeyLoginChallenges=row.passkeyLoginChallenges.filter(c=>c!==p);return copy();},
  completeLogin:async(a,snap,c,counter,backedUp,at)=>{const found=credentials(row).find(x=>x.id===c.id&&x.counter===c.counter);if(!same(a)||!found)return null;Object.assign(found,{counter,backedUp,lastUsedAt:at});return copy();},
  remove:async(a,snap,cid,step)=>{if(!same(a)||row.mfaLastStep!==snap.mfaLastStep||!credentials(row).some(c=>c.id===cid))return null;row.passkeys=row.passkeys.filter(c=>c.id!==cid);row.sessionVersion++;row.mfaLastStep=step;delete row.passkeyRegistration;delete row.passkeyLoginChallenges;return copy();}
 };
 const service=createPasskeyService(repo,{clock:()=>time,keyProvider:()=>key,config:()=>({origin,rpID}),passwords:{compare:async(a,b)=>a===b}});
 const nextCode=()=>{time=new Date(time.valueOf()+30000);return totp(secret,Math.floor(time.valueOf()/30000));};
 const code=()=>totp(secret,Math.floor(time.valueOf()/30000));
 const reg=async(label='Test device')=>service.registerOptions(a,{currentPassword:password,code:code(),label});
 const login=()=>service.loginOptions({role,email:row.email});
 return {service,row,a,password,code,nextCode,reg,login,expire:()=>{time=new Date(time.valueOf()+301000);},secret,key};
}
for(const role of ['Admin','Student'])test(role+' passkey real ES256 proof, exact origin and RP, UV and counter, one-time claims and fresh TOTP',async()=>{
 const h=harness(role),{service,row,a,reg,password}=h,device=createAuthenticator();
 const normal=await reg(),opts=normal.options;
 assert.equal(opts.rp.id,rpID);assert.equal(opts.authenticatorSelection.residentKey,'required');assert.equal(opts.authenticatorSelection.userVerification,'required');
 assert.equal(row.passkeyRegistration.digest,digest(opts.challenge));assert.notEqual(row.passkeyRegistration.digest,opts.challenge);
 await assert.rejects(service.registerOptions(a,{currentPassword:password,code:h.code(),label:'Replay'}),/PASSKEY_VERIFICATION_FAILED/);
 const finished=await service.registerVerify(a,{response:device.register(opts,origin)});assert.equal(finished.item.id,device.id);
 assert.deepEqual(Object.keys(finished.item).sort(),['createdAt','id','label','lastUsedAt']);
 await assert.rejects(service.registerVerify(a,{response:device.register(opts,origin)}),/PASSKEY_INVALID/);
 assert.equal((await service.list(a)).items.length,1);assert.ok(row.passkeys[0].publicKey);
 const unknown=(await service.loginOptions({role,email:'nobody@example.invalid'})).options;
 assert.deepEqual(Object.keys(unknown).sort(),Object.keys((await h.login()).options).sort());
 const attempts=[
  [o=>device.assertion(o,'https://wrong.example.invalid',row.passkeyHandle),/PASSKEY_INVALID/],
  [o=>device.assertion(o,origin,row.passkeyHandle,1,{rpID:'example.invalid'}),/PASSKEY_INVALID/],
  [o=>device.assertion(o,origin,random()),/PASSKEY_INVALID/],
  [o=>device.assertion(o,origin,row.passkeyHandle,1,{uv:false}),/PASSKEY_INVALID/]
 ];
 for(const [make,err] of attempts){const o=(await h.login()).options;await assert.rejects(service.loginVerify({role,email:row.email,response:make(o)}),err);}
 const o=(await h.login()).options,response=device.assertion(o,origin,row.passkeyHandle,1);
 await assert.rejects(service.loginVerify({role:role==='Admin'?'Student':'Admin',email:row.email,response}),/PASSKEY_INVALID/);
 const ok=await service.loginVerify({role,email:row.email,response});assert.equal(ok._id,a.id);assert.equal(ok.role,role);assert.equal(row.passkeys[0].counter,1);
 await assert.rejects(service.loginVerify({role,email:row.email,response}),/PASSKEY_INVALID/);
 const clone=(await h.login()).options;await assert.rejects(service.loginVerify({role,email:row.email,response:device.assertion(clone,origin,row.passkeyHandle,1)}),/PASSKEY_INVALID/);
 const expired=(await h.login()).options;h.expire();await assert.rejects(service.loginVerify({role,email:row.email,response:device.assertion(expired,origin,row.passkeyHandle,2)}),/PASSKEY_INVALID/);
 const stale=(await h.login()).options;row.sessionVersion++;await assert.rejects(service.loginVerify({role,email:row.email,response:device.assertion(stale,origin,row.passkeyHandle,2)}),/PASSKEY_INVALID/);row.sessionVersion--;
 const removeCode=h.nextCode();assert.deepEqual(await service.remove(a,{id:device.id,currentPassword:password,code:removeCode}),{removed:true});assert.equal(row.sessionVersion,1);assert.equal(row.mfaEnabled,true);
 await assert.rejects(service.list(a),/PASSKEY_SESSION_CHANGED/);assert.equal((await service.list({...a,sessionVersion:1})).items.length,0);
});
test('registration denies wrong origin, RP, missing UV and invalid/expired challenge',async()=>{
 for(const mode of ['origin','RP','UV','expired']){
  const h=harness(),device=createAuthenticator(),{options}=await h.reg();
  if(mode==='expired')h.expire();
  const response=device.register(options,mode==='origin'?'https://wrong.example.invalid':origin,{rpID:mode==='RP'?'wrong.example.invalid':rpID,uv:mode!=='UV'});
  await assert.rejects(h.service.registerVerify(h.a,{response}),/PASSKEY_INVALID/);assert.equal(h.row.passkeys,undefined);
 }
});
test('strict loopback RP, no ordinary production or non-loopback RP, no client RP overrides',async()=>{
 assert.deepEqual(rpConfig({NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',FRONTEND_URL:origin}),{origin,rpID});
 assert.throws(()=>rpConfig({NODE_ENV:'production',GRS_WORKFLOW_ENABLED:'true',FRONTEND_URL:'https://example.invalid'}),/PASSKEY_UNAVAILABLE/);
 assert.throws(()=>rpConfig({NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',FRONTEND_URL:'http://evil.example.invalid'}),/PASSKEY_UNAVAILABLE/);
 const h=harness();await assert.rejects(h.service.loginOptions({role:'Admin',email:h.row.email,rpID:'example.invalid'}),/PASSKEY_INPUT/);
 await assert.rejects(h.service.registerOptions(h.a,{currentPassword:h.password,code:h.code(),label:'Device',accountId:h.a.id}),/PASSKEY_INPUT/);
 const {options}=await h.service.loginOptions({role:'Admin',email:'real@example.com'});assert.equal(options.rpId,rpID);assert.equal(h.row.passkeyLoginChallenges,undefined);
});
test('passkey account routes remain authenticated independently of fake service',async()=>{
 const express=require('express'),app=express();const secret=randomBytes(32).toString('hex'),before=process.env.JWT_SECRET;process.env.JWT_SECRET=secret;
 app.use(express.json());app.use('/api/v2',createPasskeyRouter({list:()=>{throw Error('Should not run');}}));
 const server=app.listen(0,'127.0.0.1');try{await new Promise(r=>server.once('listening',r));const base='http://127.0.0.1:'+server.address().port+'/api/v2/account/passkeys';
 assert.equal((await fetch(base)).status,401);assert.equal((await fetch(base+'/register/options',{method:'POST',headers:{'content-type':'application/json'},body:'{}'})).status,401);
 }finally{await new Promise(r=>server.close(r));if(before===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=before;}
});
