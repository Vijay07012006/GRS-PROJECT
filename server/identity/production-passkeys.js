'use strict';
const webauthn=require('@simplewebauthn/server');
const {createHmac}=require('node:crypto');
const {exact,syntheticKey}=require('./policy');
const {TTL,MAX_CREDENTIALS,countOK,url64,challengeOK,labelOK,credentialResponse}=require('./passkey-policy');
const {invalidateIdentityProofs}=require('./production-account-security');
const algorithms=[-7,-257];
function passkeyOrigin(origin){
 let u;try{u=new URL(origin);}catch{throw Error('Passkey origin refused');}
 if(u.origin!==origin||u.protocol!=='http:'||u.hostname!=='localhost'||!u.port||+u.port<1024||+u.port>65535||u.username||u.password)throw Error('Passkey origin refused');
 return Object.freeze({origin,rpID:'localhost'});
}
function counterOK(previous,next,deviceType,backedUp){
 return countOK(previous)&&countOK(next)&&['singleDevice','multiDevice'].includes(deviceType)&&typeof backedUp==='boolean'&&!(deviceType==='singleDevice'&&backedUp)&&((previous===0&&next===0)||next>previous);
}
function safeResponse(response,registration){
 if(!response||Object.keys(response).some(k=>!['id','rawId','type','response','clientExtensionResults','authenticatorAttachment'].includes(k)))throw Error('Passkey response refused');
 return credentialResponse(response,registration);
}
// Internal reusable canonical passkey repository adapter. Only the guarded
// auth core can construct it with its private session/transaction functions.
function createPilotPasskeys({origin,previewContext,edgeContext,connection,hostedOrigin,edgeOrigin,material,collection,ready,time,txn,session,credentials,consumeCredential,issueSession,audit,limit,assertMfa,currentAccount,deny,oid,password,code}){
 let rp;
 if(edgeContext!==undefined){
  if(previewContext!==undefined||hostedOrigin!==undefined)throw Error('Passkey origin refused');
  const {isEdgePreviewContext}=require('./edge-preview-context');
  let u;try{u=new URL(origin);}catch{throw Error('Passkey origin refused');}
  // The independent context pins the exact external Worker URL. Do not use
  // a Render origin, parent-domain RP, arbitrary HTTPS domain or local origin.
  const worker=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev$/;
  if(!isEdgePreviewContext(edgeContext,connection,origin)||origin!==edgeOrigin||u.origin!==origin||u.protocol!=='https:'||u.port||u.username||u.password||!worker.test(u.hostname))throw Error('Passkey origin refused');
  rp=Object.freeze({origin,rpID:u.hostname});
 }else if(edgeOrigin!==undefined)throw Error('Passkey origin refused');
 else if(previewContext!==undefined){
  const {isHostedPreviewContext}=require('./hosted-preview-context'),u=new URL(origin);
  if(!isHostedPreviewContext(previewContext,connection,origin)||origin!==hostedOrigin||u.origin!==origin||u.protocol!=='https:'||u.port||u.username||u.password||!/^grs-canonical-preview(?:-[a-z0-9]+)*\.onrender\.com$/.test(u.hostname))throw Error('Passkey origin refused');
  rp=Object.freeze({origin,rpID:u.hostname});
 }else rp=passkeyOrigin(origin);
 const key=Buffer.from(material);
 const hash=(purpose,value)=>createHmac('sha256',key).update('grs:pilot-passkey:v3:'+purpose+':'+value).digest('hex');
 const challengeRows=()=>collection('passkey_challenges'),passkeys=()=>collection('passkeys');
 const unavailable=()=>deny();
 const sameId=(x,y)=>x!=null&&y!=null&&String(x)===String(y);
 const dto=x=>({credentialId:x.credentialId,label:x.label,createdAt:x.createdAt,lastUsedAt:x.lastUsedAt});
 const exactBody=(body,keys)=>{if(!exact(body,keys))unavailable();};
 const proofBody=b=>password(b.password)&&code(b.authenticatorCode);
 const currentCredential=async(a,s)=>{const c=await collection('credentials').findOne({identityId:a._id,active:true},{session:s});if(!c||!challengeOK(c.passkeyHandle))unavailable();assertMfa(a,c);return c;};
 const current=async(s,bearer,csrf,now)=>{const {row,a}=await session(s,bearer,csrf,now),c=await currentCredential(a,s);return {row,a,c};};
 const fence=async(s,a,now)=>{const result=await collection('accounts').findOneAndUpdate({_id:a._id,canonicalEmail:a.canonicalEmail,disabled:false,sessionVersion:a.sessionVersion,emailRevision:a.emailRevision,emailVerifiedAt:a.emailVerifiedAt},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s,returnDocument:'after'});if(!currentAccount(result,now))unavailable();return result;};
 function rowFor({challenge,purpose,a,c,row,label,email,now}){
  return {_id:oid(),challengeDigest:hash('challenge',challenge),purpose,origin:rp.origin,rpID:rp.rpID,identityId:a?._id||null,emailDigest:hash('email',email),sessionId:row?._id||null,sessionVersion:a?.sessionVersion??null,credentialRecordId:c?._id||null,label:label||null,createdAt:new Date(now),expiresAt:new Date(now+TTL),consumedAt:null};
 }
 async function claim(challenge,purpose,query,now){
  if(!challengeOK(challenge))unavailable();
  const r=await challengeRows().findOneAndUpdate({challengeDigest:hash('challenge',challenge),purpose,origin:rp.origin,rpID:rp.rpID,consumedAt:null,expiresAt:{$gt:new Date(now)},...query},{$set:{consumedAt:new Date(now)}},{returnDocument:'after'});
  if(!r||r.expiresAt-r.createdAt!==TTL||r.createdAt.valueOf()>now)unavailable();return r;
 }
 async function claimStillCurrent(r,s,now){
  if(now>=r.expiresAt.valueOf()||!await challengeRows().findOne({_id:r._id,challengeDigest:r.challengeDigest,purpose:r.purpose,origin:rp.origin,rpID:rp.rpID,identityId:r.identityId,sessionId:r.sessionId,sessionVersion:r.sessionVersion,credentialRecordId:r.credentialRecordId,emailDigest:r.emailDigest,label:r.label,createdAt:r.createdAt,consumedAt:r.consumedAt,expiresAt:r.expiresAt},{session:s,projection:{_id:1}}))unavailable();
 }
 async function list(bearer){await ready();return txn(async s=>{const {a}=await current(s,bearer,undefined,time());const rows=await passkeys().find({identityId:a._id,active:true},{session:s}).limit(MAX_CREDENTIALS+1).toArray();if(rows.length>MAX_CREDENTIALS)unavailable();return {items:rows.map(dto)};});}
 async function registerOptions(bearer,csrf,body){
  exactBody(body,['password','authenticatorCode','label']);if(!challengeOK(csrf)||!proofBody(body)||!labelOK(body.label))unavailable();await ready();
  const at=time(),snap=await txn(s=>current(s,bearer,csrf,at));await limit('passkey-register',String(snap.a._id),5,at);
  const proof=await credentials(snap.a.canonicalEmail,body.password,body.authenticatorCode);
  const existing=await passkeys().find({identityId:snap.a._id,active:true}).limit(MAX_CREDENTIALS).toArray();if(existing.length>=MAX_CREDENTIALS)unavailable();
  const options=await webauthn.generateRegistrationOptions({rpName:'GRS',rpID:rp.rpID,userName:snap.a.canonicalEmail,userDisplayName:'GRS account',userID:Buffer.from(snap.c.passkeyHandle,'base64url'),timeout:TTL,attestationType:'none',authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},excludeCredentials:existing.map(x=>({id:x.credentialId})),supportedAlgorithmIDs:algorithms});
  if(!challengeOK(options.challenge))unavailable();
  await txn(async s=>{const now=time(),{row,a,c}=await current(s,bearer,csrf,now);
   if(!sameId(a._id,proof.a._id)||!sameId(c._id,proof.c._id)||a.sessionVersion!==proof.a.sessionVersion)unavailable();
   await consumeCredential(s,proof,now);
   await challengeRows().insertOne(rowFor({challenge:options.challenge,purpose:'register',a,c,row,label:body.label,email:a.canonicalEmail,now}),{session:s});
  });
  return {options};
 }
 async function registerVerify(bearer,csrf,body){
  exactBody(body,['response']);if(!challengeOK(csrf))unavailable();await ready();const at=time(),{challenge}=safeResponse(body.response,true);
  const snap=await txn(s=>current(s,bearer,csrf,at));
  const r=await claim(challenge,'register',{identityId:snap.a._id,sessionId:snap.row._id,sessionVersion:snap.a.sessionVersion,credentialRecordId:snap.c._id,emailDigest:hash('email',snap.a.canonicalEmail)},at);
  if(!labelOK(r.label))unavailable();
  const verified=await webauthn.verifyRegistrationResponse({response:body.response,expectedChallenge:challenge,expectedOrigin:rp.origin,expectedRPID:rp.rpID,expectedType:'webauthn.create',supportedAlgorithmIDs:algorithms,requireUserVerification:true,requireUserPresence:true});
  const info=verified?.registrationInfo,c=info?.credential;
  if(!verified?.verified||!info.userVerified||info.origin!==rp.origin||info.rpID!==rp.rpID||!c||c.id!==body.response.id||!countOK(c.counter)||!counterOK(0,c.counter,info.credentialDeviceType,info.credentialBackedUp))unavailable();
  const publicKey=Buffer.from(c.publicKey).toString('base64url');if(!url64(publicKey,2,2048))unavailable();
  return txn(async s=>{
   const now=time(),{row,a,c:credential}=await current(s,bearer,csrf,now);
   await claimStillCurrent(r,s,now);
   if(!sameId(a._id,r.identityId)||!sameId(row._id,r.sessionId)||a.sessionVersion!==r.sessionVersion||!sameId(credential._id,r.credentialRecordId)||credential.passkeyHandle!==snap.c.passkeyHandle)unavailable();
   await fence(s,a,now);
   if(await passkeys().countDocuments({identityId:a._id,active:true},{session:s,limit:MAX_CREDENTIALS})>=MAX_CREDENTIALS)unavailable();
   const record={_id:oid(),identityId:a._id,credentialId:c.id,publicKey,rpID:rp.rpID,counter:c.counter,deviceType:info.credentialDeviceType,backedUp:info.credentialBackedUp,label:r.label,active:true,revision:0,revokedAt:null,createdAt:new Date(now),lastUsedAt:null};
   await passkeys().insertOne(record,{session:s});await audit(s,'passkey_registered','success',now,a._id,null,a._id);
   return {item:dto(record)};
  });
 }
 async function loginOptions(body){
  exactBody(body,['email']);if(!syntheticKey(body.email))unavailable();await ready();const now=time();
  await limit('passkey-login-global','global',60,now);await limit('passkey-login-email',body.email,12,now);
  const options=await webauthn.generateAuthenticationOptions({rpID:rp.rpID,timeout:TTL,userVerification:'required',allowCredentials:[]});
  if(!challengeOK(options.challenge))unavailable();
  const a=await collection('accounts').findOne({canonicalEmail:body.email,disabled:false}),c=a&&await collection('credentials').findOne({identityId:a._id,active:true});
  // Same outward options for unknown or disabled accounts. No account handle,
  // credential identifier or user-existence information is disclosed.
  await challengeRows().insertOne(rowFor({challenge:options.challenge,purpose:'login',a:currentAccount(a,now)&&c?a:null,c:currentAccount(a,now)&&c?c:null,email:body.email,now}));
  return {options};
 }
 async function loginVerify(body){
  exactBody(body,['email','response']);if(!syntheticKey(body.email))unavailable();await ready();const at=time();
  await limit('passkey-login-global','global',60,at);await limit('passkey-login-email',body.email,12,at);
  const {challenge}=safeResponse(body.response,false),r=await claim(challenge,'login',{emailDigest:hash('email',body.email),sessionId:null},at);
  if(!r.identityId||!r.credentialRecordId)unavailable();
  const a=await collection('accounts').findOne({_id:r.identityId,canonicalEmail:body.email,disabled:false,sessionVersion:r.sessionVersion});
  if(!currentAccount(a,at))unavailable();const c=await currentCredential(a,undefined);
  if(!sameId(c._id,r.credentialRecordId)||c.passkeyHandle!==body.response.response.userHandle)unavailable();
  const match=await passkeys().findOne({identityId:a._id,credentialId:body.response.id,rpID:rp.rpID,active:true,revokedAt:null});
  if(!match||!counterOK(match.counter,match.counter===0?0:match.counter+1,match.deviceType,match.backedUp)||!url64(match.publicKey,2,2048))unavailable();
  const verified=await webauthn.verifyAuthenticationResponse({response:body.response,expectedChallenge:challenge,expectedOrigin:rp.origin,expectedRPID:rp.rpID,expectedType:'webauthn.get',requireUserVerification:true,credential:{id:match.credentialId,publicKey:Buffer.from(match.publicKey,'base64url'),counter:match.counter}});
  const info=verified?.authenticationInfo;
  if(!verified?.verified||!info?.userVerified||info.origin!==rp.origin||info.rpID!==rp.rpID||info.credentialID!==match.credentialId||info.credentialDeviceType!==match.deviceType||!counterOK(match.counter,info.newCounter,match.deviceType,info.credentialBackedUp))unavailable();
  return txn(async s=>{
   const now=time();await claimStillCurrent(r,s,now);
   const account=await fence(s,a,now),fresh=await currentCredential(account,s);
   if(!sameId(fresh._id,r.credentialRecordId)||fresh.passkeyHandle!==c.passkeyHandle)unavailable();
   const changed=await passkeys().updateOne({_id:match._id,identityId:a._id,credentialId:match.credentialId,rpID:rp.rpID,publicKey:match.publicKey,counter:match.counter,deviceType:match.deviceType,backedUp:match.backedUp,active:true,revokedAt:null,revision:match.revision},{$set:{counter:info.newCounter,backedUp:info.credentialBackedUp,lastUsedAt:new Date(now)},$inc:{revision:1}},{session:s});
   if(changed.modifiedCount!==1)unavailable();
   return issueSession(s,account,now,'passkey_uv');
  });
 }
 async function revoke(bearer,csrf,body){
  exactBody(body,['credentialId','password','authenticatorCode']);if(!challengeOK(csrf)||!url64(body.credentialId,2,1400)||!proofBody(body))unavailable();await ready();
  const snap=await txn(s=>current(s,bearer,csrf,time()));await limit('passkey-revoke',String(snap.a._id),5,time());
  const proof=await credentials(snap.a.canonicalEmail,body.password,body.authenticatorCode);
  return txn(async s=>{
   const now=time(),{a,c}=await current(s,bearer,csrf,now);
   if(!sameId(a._id,proof.a._id)||!sameId(c._id,proof.c._id)||a.sessionVersion!==proof.a.sessionVersion||a.sessionVersion>=Number.MAX_SAFE_INTEGER)unavailable();
   await consumeCredential(s,proof,now);
   const result=await passkeys().updateOne({identityId:a._id,credentialId:body.credentialId,active:true,revokedAt:null},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1}},{session:s});
   if(result.modifiedCount!==1)unavailable();
   const changed=await collection('accounts').updateOne({_id:a._id,sessionVersion:a.sessionVersion,disabled:false},{$inc:{sessionVersion:1},$set:{updatedAt:new Date(now)}},{session:s});if(changed.modifiedCount!==1)unavailable();
   await invalidateIdentityProofs(collection,s,a._id,now);
   await audit(s,'passkey_revoked','success',now,a._id,null,a._id);return {status:'revoked'};
  });
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch(e){if(e?.code==='THROTTLED')throw e;unavailable();}};
 return Object.freeze({list:safe(list),registerOptions:safe(registerOptions),registerVerify:safe(registerVerify),loginOptions:safe(loginOptions),loginVerify:safe(loginVerify),revoke:safe(revoke),dispose:()=>key.fill(0)});
}
module.exports={createPilotPasskeys,passkeyOrigin,counterOK};
