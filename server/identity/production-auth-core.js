'use strict';
const {randomBytes,createHash,createHmac,timingSafeEqual,createCipheriv,createDecipheriv}=require('node:crypto');
const bcrypt=require('bcrypt');
const mongoose=require('mongoose');
const {exact,id,syntheticKey,strongPassword}=require('./policy');
const {encodeBase32,matchedStep}=require('./mfa-crypto');
const {createOwnerProofVerifier,proofPayload,PROOF_TTL}=require('./production-owner-proof');
const {observed,assertReadyTarget}=require('./production-identity-migration');
const {createPilotPasskeys}=require('./production-passkeys');
const {createOwnerMailboxIssuer}=require('./production-owner-mailbox');
const {createPilotMemberships,isMembershipCapture}=require('./production-memberships');
const {createAccountProvisioning,isProvisioningCapture}=require('./production-account-provisioning');
const {createPilotRegistry}=require('./production-registry');
const {createPilotAccountSecurity,isAccountSecurityCapture,invalidateIdentityProofs}=require('./production-account-security');
const {createPilotGrievances}=require('./production-grievances');
const SESSION_TTL=8*60*60*1000,LOGIN_WINDOW=15*60*1000;
const EDGE_AUTH=new WeakMap(),EDGE_AUTH_CLASS=new WeakSet();
// One argument is mode classification only, never authorization. Exact binding is invalidated on disposal.
function isEdgeCanonicalPilotAuth(core,context,connection,origin){if(arguments.length===1)return EDGE_AUTH_CLASS.has(core);if(arguments.length!==4)return false;const bound=EDGE_AUTH.get(core);return Boolean(bound&&bound.context===context&&bound.connection===connection&&bound.origin===origin&&require('./edge-preview-context').isEdgePreviewContext(context,connection,origin));}
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const password=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=72&&!v.includes('\u0000');
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const nowOK=v=>Number.isSafeInteger(v)&&v>=0&&v<=Number.MAX_SAFE_INTEGER-SESSION_TTL;
const oid=()=>new mongoose.Types.ObjectId(),toId=s=>new mongoose.Types.ObjectId(s);
const random=()=>randomBytes(32).toString('base64url');
const generic=(code='AUTH_UNAVAILABLE')=>Object.assign(new Error(code),{code});
const deny=(c)=>{throw generic(c);};
const keyOK=k=>Buffer.isBuffer(k)&&k.length===32;
function digest(key,purpose,value){return createHmac('sha256',key).update('grs:pilot-auth:v1:'+purpose+':'+value).digest('hex');}
const currentAccount=(a,now)=>!!a&&a.disabled===false&&syntheticKey(a.canonicalEmail)&&a.emailVerifiedAt instanceof Date&&a.emailVerifiedAt.valueOf()<=now&&Number.isSafeInteger(a.sessionVersion)&&a.sessionVersion>=0;
const safeSession=(s,now)=>!!s&&s.revokedAt===null&&['password_totp','passkey_uv'].includes(s.authMethod)&&s.createdAt instanceof Date&&s.expiresAt instanceof Date&&s.mfaVerifiedAt instanceof Date&&s.createdAt.valueOf()<=now&&s.mfaVerifiedAt.valueOf()<=now&&s.expiresAt.valueOf()>now&&s.expiresAt-s.createdAt===SESSION_TTL;
// Canonical identity-specific encryption domain, separate from legacy staff/student MFA envelopes.
const canonicalAad=identityId=>Buffer.from('grs:canonical-pilot-totp:v1:'+identityId,'utf8');
function encryptEnvelope(secret,key,aad){
 const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);
 cipher.setAAD(aad);
 const encrypted=Buffer.concat([cipher.update(secret),cipher.final()]);
 return ['v1',iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),encrypted.toString('base64url')].join('.');
}
function decodePart(value,size){
 if(typeof value!=='string'||! /^[A-Za-z0-9_-]+$/.test(value))deny();
 const buf=Buffer.from(value,'base64url');if(buf.length!==size||buf.toString('base64url')!==value)deny();return buf;
}
function decryptEnvelope(value,key,aad){
 if(typeof value!=='string')deny();const p=value.split('.');if(p.length!==4||p[0]!=='v1')deny();
 const decipher=createDecipheriv('aes-256-gcm',key,decodePart(p[1],12));decipher.setAAD(aad);decipher.setAuthTag(decodePart(p[2],16));
 return Buffer.concat([decipher.update(decodePart(p[3],20)),decipher.final()]);
}
const encryptSecret=(secret,key,identityId)=>encryptEnvelope(secret,key,canonicalAad(identityId));
const decryptSecret=(value,key,identityId)=>decryptEnvelope(value,key,canonicalAad(identityId));
const ceremonyAad=p=>Buffer.from(JSON.stringify(['grs:pilot-owner-ceremony:v2',String(p.institutionId),p.email,p.ceremonyId,p.createdAt.valueOf(),p.expiresAt.valueOf()]),'utf8');
const eqDigest=(a,b)=>typeof a==='string'&&/^[a-f0-9]{64}$/.test(a)&&typeof b==='string'&&/^[a-f0-9]{64}$/.test(b)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
// Unmounted canonical schema service: synthetic identities only, actual durable
// sessions and transactional owner bootstrap. No request-provided actor flags.
async function createCanonicalPilotAuth({connection,marker,previewContext,edgeContext,sessionKey,mfaKey,ceremonyKey,rateKey,platformGovernancePublicKey,mailboxPublicKey,mailboxPrivateKey,mailboxProofKey,mailboxDelivery,passkeyOrigin,membershipProofKey,membershipDelivery,eligibilityPublicKey,provisioningMaterial,provisioningDelivery,provisioningPublicKey,institutionPublicKey,accountProofKey,accountDelivery,clock=Date.now}={}){
 if(![sessionKey,mfaKey,ceremonyKey,rateKey].every(keyOK)||new Set([sessionKey,mfaKey,ceremonyKey,rateKey].map(k=>k.toString('hex'))).size!==4||typeof clock!=='function')deny();
 const mailboxEnabled=[mailboxPrivateKey,mailboxProofKey,mailboxDelivery].some(v=>v!==undefined);
 if(mailboxEnabled&&(!keyOK(mailboxProofKey)||[sessionKey,mfaKey,ceremonyKey,rateKey].some(k=>k.equals(mailboxProofKey))))deny();
 if(platformGovernancePublicKey?.type!=='public'||platformGovernancePublicKey.asymmetricKeyType!=='ed25519'||mailboxPublicKey?.type!=='public'||mailboxPublicKey.asymmetricKeyType!=='ed25519'||platformGovernancePublicKey.export({type:'spki',format:'der'}).equals(mailboxPublicKey.export({type:'spki',format:'der'})))deny();
 // v7 never accepts globally configured school approval keys.
 if(eligibilityPublicKey!==undefined||provisioningPublicKey!==undefined||institutionPublicKey!==undefined)deny();
 const membershipEnabled=[membershipProofKey,membershipDelivery].some(v=>v!==undefined);
 if(membershipEnabled&&(!keyOK(membershipProofKey)||!isMembershipCapture(membershipDelivery)||
 [sessionKey,mfaKey,ceremonyKey,rateKey,...(mailboxEnabled?[mailboxProofKey]:[])].some(k=>k.equals(membershipProofKey))))deny();
 const provisioningEnabled=[provisioningMaterial,provisioningDelivery].some(v=>v!==undefined);
 if(provisioningEnabled&&(!keyOK(provisioningMaterial)||!isProvisioningCapture(provisioningDelivery)||
 [sessionKey,mfaKey,ceremonyKey,rateKey,...(mailboxEnabled?[mailboxProofKey]:[]),...(membershipEnabled?[membershipProofKey]:[])].some(k=>k.equals(provisioningMaterial))))deny();
 const accountEmailEnabled=[accountProofKey,accountDelivery].some(v=>v!==undefined);
 if(accountEmailEnabled&&(!keyOK(accountProofKey)||!isAccountSecurityCapture(accountDelivery)||
 [sessionKey,mfaKey,ceremonyKey,rateKey,...(mailboxEnabled?[mailboxProofKey]:[]),...(membershipEnabled?[membershipProofKey]:[]),...(provisioningEnabled?[provisioningMaterial]:[])].some(k=>k.equals(accountProofKey))))deny();
 const hosted=previewContext!==undefined,edge=edgeContext!==undefined;
 // The edge runtime requires its independent, connection-bound capability. It
 // must never fall back to a local marker or a hosted-preview context.
 if(edge&&(hosted||marker!==undefined))deny();
 let hostedGuard,hostedOrigin,edgeGuard,edgeOrigin;
 if(edge){
  try{
   edgeGuard=require('./edge-preview-context');
   if(!edgeGuard.isEdgePreviewContext(edgeContext,connection))deny();
   edgeOrigin=await edgeGuard.assertEdgePreviewContext(edgeContext,connection);
   if(typeof edgeOrigin!=='string'||passkeyOrigin!==undefined&&passkeyOrigin!==edgeOrigin||!edgeGuard.isEdgePreviewContext(edgeContext,connection,edgeOrigin))deny();
  }catch{deny();}
 }else if(hosted){
  if(marker!==undefined)deny();
  try{
   hostedGuard=require('./hosted-preview-context');
   if(!hostedGuard.isHostedPreviewContext(previewContext,connection))deny();
   const observedPreview=await hostedGuard.assertHostedPreviewContext(previewContext,connection);hostedOrigin=observedPreview.origin;
   if(typeof hostedOrigin!=='string'||passkeyOrigin!==undefined&&passkeyOrigin!==hostedOrigin)deny();
  }catch{deny();}
 }else await observed(connection,marker);
 const db=connection.db,sessionMaterial=Buffer.from(sessionKey),mfaMaterial=Buffer.from(mfaKey),ceremonyMaterial=Buffer.from(ceremonyKey),rateMaterial=Buffer.from(rateKey);
 const ceremonySeedKey=createHmac('sha256',ceremonyMaterial).update('grs:pilot-owner-ceremony:seed-key:v2').digest();
 const ceremonyHandleKey=createHmac('sha256',ceremonyMaterial).update('grs:pilot-owner-ceremony:handle-key:v2').digest();
 const dummyHash=await bcrypt.hash(random(),12);
 let disposed=false;
 const collection=n=>db.collection('pilot_'+n);
 const time=()=>{const now=clock();if(!nowOK(now))deny();return now;};
 async function ready(){if(disposed)deny();try{if(edge){if(await edgeGuard.assertEdgePreviewContext(edgeContext,connection,edgeOrigin)!==edgeOrigin)deny();}else if(hosted){const info=await hostedGuard.assertHostedPreviewContext(previewContext,connection);if(info.origin!==hostedOrigin)deny();}else await assertReadyTarget(connection,marker);}catch{deny();}}
 async function txn(fn){
  let s;
  try{s=await connection.startSession();return await s.withTransaction(()=>fn(s),{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}catch(e){if(e?.code==='AUTH_UNAVAILABLE'||e?.code==='OWNER_BOOTSTRAP_UNAVAILABLE'||e?.code==='THROTTLED')throw e;deny();}finally{if(s)await s.endSession().catch(()=>{});}
 }
 async function audit(s,event,outcome,now,actorId=null,institutionId=null,subjectId=null){
  await collection('audit').insertOne({_id:oid(),institutionId,actorId,subjectId,event,outcome,createdAt:new Date(now)},{session:s});
 }
 async function limit(scope,value,max,now,windowMs=LOGIN_WINDOW){
  const start=new Date(Math.floor(now/windowMs)*windowMs),keyHash=digest(rateMaterial,scope,value);
  let row;
  try{
   row=await collection('rate_limits').findOneAndUpdate({keyHash,windowStart:start},{$inc:{hits:1},$setOnInsert:{_id:oid(),expiresAt:new Date(start.valueOf()+windowMs)}},{upsert:true,returnDocument:'after'});
  }catch(e){
   if(e?.code!==11000)deny();
   row=await collection('rate_limits').findOneAndUpdate({keyHash,windowStart:start},{$inc:{hits:1}},{returnDocument:'after'}).catch(()=>null);
  }
  if(!row||!Number.isSafeInteger(row.hits)||row.hits>max)deny('THROTTLED');
 }
 const registry=createPilotRegistry({platformPublicKey:platformGovernancePublicKey,mailboxPublicKey,collection,ready,time,txn,audit,oid,objectId:toId,deny});
 async function ownerProof(p,approval,possession,expected,now,s,write){
  const signer=await registry.signer(s,p.institutionId,'owner',now,write);
  const verifier=createOwnerProofVerifier({institutionPublicKey:signer.key,mailboxPublicKey});
  if(approval?.payload?.issuedAt<signer.row.createdAt.valueOf())deny('OWNER_BOOTSTRAP_UNAVAILABLE');
  if(!verifier(approval,possession,expected,now))deny('OWNER_BOOTSTRAP_UNAVAILABLE');
  return {ownerSignerId:signer.row._id,ownerSignerRevision:signer.row.revision,ownerApprovalDigest:createHash('sha256').update(proofPayload(approval.payload)).update(Buffer.from(approval.signature,'base64url')).digest('hex')};
 }
 async function prepareOwner(request){
  if(!exact(request,['institutionId','email'])||!id(request.institutionId)||!syntheticKey(request.email))deny('OWNER_BOOTSTRAP_UNAVAILABLE');
  await ready();const now=time();await txn(s=>registry.signer(s,toId(request.institutionId),'owner',now,false));await limit('owner-global','global',30,now);await limit('owner-email',request.email,6,now);
  const handle=random(),csrf=random(),seed=randomBytes(20),ceremonyId=random(),row={_id:oid(),institutionId:toId(request.institutionId),email:request.email,ceremonyId,handleDigest:digest(ceremonyHandleKey,'owner-handle',handle),csrfDigest:digest(ceremonyHandleKey,'owner-csrf',csrf),state:'prepared',createdAt:new Date(now),expiresAt:new Date(now+PROOF_TTL),consumedAt:null};
  try{
   row.seedCipher=encryptEnvelope(seed,ceremonySeedKey,ceremonyAad(row));
   await txn(async s=>{await registry.signer(s,row.institutionId,'owner',time());await collection('owner_ceremonies').insertOne(row,{session:s});});
   return {handle,csrf,ceremonyId,setupKey:encodeBase32(seed),expiresAt:row.expiresAt};
  }catch{deny('OWNER_BOOTSTRAP_UNAVAILABLE');}finally{seed.fill(0);}
 }
 async function readCeremony(handle,csrf,now){
  if(!token(handle)||!token(csrf))deny('OWNER_BOOTSTRAP_UNAVAILABLE');
  const row=await collection('owner_ceremonies').findOne({handleDigest:digest(ceremonyHandleKey,'owner-handle',handle),state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)}},{projection:{_id:1,institutionId:1,email:1,ceremonyId:1,expiresAt:1,csrfDigest:1}});
  if(!row||!eqDigest(row.csrfDigest,digest(ceremonyHandleKey,'owner-csrf',csrf)))deny('OWNER_BOOTSTRAP_UNAVAILABLE');await txn(s=>registry.signer(s,row.institutionId,'owner',now,false));return row;
 }
 async function bootstrapOwner(handle,request,csrf){
  if(!token(handle)||mailboxEnabled&&!token(csrf))deny('OWNER_BOOTSTRAP_UNAVAILABLE');
  await ready();const now=time(),claimDigest=digest(ceremonyHandleKey,'owner-claim',random());
  let p,seed,issued,complete=false;
  try{
   // Atomically claim and erase the durable encrypted seed. No retry after
   // claim, even across adapters or crash. Return before-image to this call only.
   p=await collection('owner_ceremonies').findOneAndUpdate({handleDigest:digest(ceremonyHandleKey,'owner-handle',handle),state:'prepared',expiresAt:{$gt:new Date(now)},consumedAt:null,seedCipher:{$exists:true},...(mailboxEnabled?{csrfDigest:digest(ceremonyHandleKey,'owner-csrf',csrf)}:{})},{$set:{state:'claimed',consumedAt:new Date(now),claimDigest},$unset:{seedCipher:''}},{returnDocument:'before'});
   if(!p||!exact(request,mailboxEnabled?['approval','password','authenticatorCode']:['approval','possession','password','authenticatorCode'])||!strongPassword(request.password)||!code(request.authenticatorCode))deny('OWNER_BOOTSTRAP_UNAVAILABLE');
   const expected={institutionId:String(p.institutionId),email:p.email,ceremonyId:p.ceremonyId,createdAt:p.createdAt.valueOf()};
   if(mailboxEnabled)issued=await mailboxIssuer.receipt(p);
   const possession=mailboxEnabled?issued.receipt:request.possession;
   if(p.expiresAt.valueOf()-p.createdAt.valueOf()!==PROOF_TTL)deny('OWNER_BOOTSTRAP_UNAVAILABLE');
   const initialProof=await txn(s=>ownerProof(p,request.approval,possession,expected,now,s,false));
   seed=decryptEnvelope(p.seedCipher,ceremonySeedKey,ceremonyAad(p));
   const step=matchedStep(seed,request.authenticatorCode,now);if(step===null)deny('OWNER_BOOTSTRAP_UNAVAILABLE');
   const identityId=oid(),institutionId=p.institutionId,hash=await bcrypt.hash(request.password,12),cipher=encryptSecret(seed,mfaMaterial,String(identityId));
   const result=await txn(async s=>{
    const at=time();
    if(at>=p.expiresAt.valueOf()||Math.abs(Math.floor(at/30000)-step)>1)deny('OWNER_BOOTSTRAP_UNAVAILABLE');
    const proof=await ownerProof(p,request.approval,possession,expected,at,s,true);
    if(proof.ownerApprovalDigest!==initialProof.ownerApprovalDigest||String(proof.ownerSignerId)!==String(initialProof.ownerSignerId)||proof.ownerSignerRevision!==initialProof.ownerSignerRevision)deny('OWNER_BOOTSTRAP_UNAVAILABLE');
    const receipt=await collection('owner_ceremonies').updateOne({_id:p._id,handleDigest:p.handleDigest,ceremonyId:p.ceremonyId,institutionId,email:p.email,csrfDigest:p.csrfDigest,state:'claimed',claimDigest,consumedAt:new Date(now),createdAt:p.createdAt,expiresAt:p.expiresAt,seedCipher:{$exists:false}},{$set:{state:'completed',...proof},$unset:{claimDigest:''}},{session:s});
    if(receipt.modifiedCount!==1)deny('OWNER_BOOTSTRAP_UNAVAILABLE');
    if(mailboxEnabled)await mailboxIssuer.consume(p,issued,s,at);
    const date=new Date(at),relation={institutionId,identityId,verifiedAt:date,active:true,revision:0,fence:0,createdAt:date,updatedAt:date};
    await collection('accounts').insertOne({_id:identityId,canonicalEmail:p.email,emailVerifiedAt:date,emailRevision:0,sessionVersion:0,disabled:false,fence:0,createdAt:date,updatedAt:date},{session:s});
    await collection('credentials').insertOne({_id:oid(),identityId,active:true,passwordHash:hash,mfaCipher:cipher,mfaKeyVersion:1,lastStep:step,passwordChangedAt:date,mfaConfiguredAt:date,passkeyHandle:random(),createdAt:date,updatedAt:date},{session:s});
    await collection('owner_grants').insertOne({_id:oid(),...relation},{session:s});
    await collection('owner_authorities').insertOne({_id:oid(),...relation,role:'InstitutionAdmin'},{session:s});
    await audit(s,'owner_bootstrap','success',at,identityId,institutionId,identityId);
    return {status:'created',identityId:String(identityId),institutionId:String(institutionId)};
   });
   complete=true;return result;
  }catch{deny('OWNER_BOOTSTRAP_UNAVAILABLE');}
  finally{
   seed?.fill(0);
   // Failed claims are terminal. If this update is interrupted, claimed
   // still cannot be used again and expires through the TTL index.
   if(p&&!complete)await collection('owner_ceremonies').updateOne({_id:p._id,state:'claimed',claimDigest},{$set:{state:'failed'},$unset:{claimDigest:'',seedCipher:''}}).catch(()=>{});
  }
 }
 async function credentials(email,pw,otp){
  let a,c;try{a=await collection('accounts').findOne({canonicalEmail:email});c=a&&await collection('credentials').findOne({identityId:a._id,active:true});}catch{deny();}
  let same=false,step=null,seed;
  try{same=await bcrypt.compare(pw,c?.passwordHash||dummyHash);}catch{deny();}
  try{if(c&&c.mfaKeyVersion===1){seed=decryptSecret(c.mfaCipher,mfaMaterial,String(a._id));step=matchedStep(seed,otp,time(),c.lastStep);}}catch{}finally{seed?.fill(0);}
  if(!same||step===null||!currentAccount(a,time())||!c)deny();
  return {a,c,step};
 }
 async function consumeCredential(s,proof,now){
  const {a,c,step}=proof;
  if(Math.abs(Math.floor(now/30000)-step)>1)deny();
  const current=await collection('accounts').findOneAndUpdate({_id:a._id,canonicalEmail:a.canonicalEmail,disabled:false,sessionVersion:a.sessionVersion,emailRevision:a.emailRevision,emailVerifiedAt:a.emailVerifiedAt},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s,returnDocument:'after'});
  if(!currentAccount(current,now)||step<=c.lastStep)deny();
  const changed=await collection('credentials').updateOne({_id:c._id,identityId:a._id,active:true,passwordHash:c.passwordHash,mfaCipher:c.mfaCipher,mfaKeyVersion:1,lastStep:c.lastStep},{$set:{lastStep:step,updatedAt:new Date(now)}},{session:s});
  if(changed.modifiedCount!==1)deny();
  return current;
 }
 async function issueSession(s,a,now,authMethod){
  const bearer=random(),csrf=random(),createdAt=new Date(now);
  await collection('sessions').insertOne({_id:oid(),identityId:a._id,tokenDigest:digest(sessionMaterial,'session',bearer),csrfDigest:digest(sessionMaterial,'csrf',csrf),sessionVersion:a.sessionVersion,authMethod,mfaVerifiedAt:createdAt,createdAt,expiresAt:new Date(now+SESSION_TTL),revokedAt:null},{session:s});
  await audit(s,'login','success',now,a._id,null,a._id);
  return {bearer,csrf,expiresAt:new Date(now+SESSION_TTL)};
 }
 function assertMfa(a,c){
  let seed;try{if(!c||c.active!==true||c.mfaKeyVersion!==1)deny();seed=decryptSecret(c.mfaCipher,mfaMaterial,String(a._id));}catch{deny();}finally{seed?.fill(0);}
 }
 async function login(request){
  if(!exact(request,['email','password','authenticatorCode'])||!syntheticKey(request.email)||!password(request.password)||!code(request.authenticatorCode))deny();
  await ready();const now=time();await limit('login-global','global',60,now);await limit('login-email',request.email,8,now);
  const proof=await credentials(request.email,request.password,request.authenticatorCode);
  return txn(async s=>{const now=time(),a=await consumeCredential(s,proof,now);return issueSession(s,a,now,'password_totp');});
 }
 async function session(s,bearer,csrf,now){
  if(!token(bearer)||(csrf!==undefined&&!token(csrf)))deny();
  const row=await collection('sessions').findOne({tokenDigest:digest(sessionMaterial,'session',bearer)},{session:s});
  if(!safeSession(row,now)||csrf!==undefined&&!eqDigest(row.csrfDigest,digest(sessionMaterial,'csrf',csrf)))deny();
  const a=await collection('accounts').findOne({_id:row.identityId,disabled:false,sessionVersion:row.sessionVersion},{session:s});
  const c=await collection('credentials').findOne({identityId:row.identityId,active:true},{session:s,projection:{_id:1}});
  if(!currentAccount(a,now)||!c)deny();
  return {row,a};
 }
 async function currentSession(bearer){
  await ready();return txn(async s=>{const {row,a}=await session(s,bearer,undefined,time());return {identityId:String(a._id),expiresAt:row.expiresAt};});
 }
 async function ownerContext(bearer,institutionId){
  if(!id(institutionId))deny();await ready();
  return txn(async s=>{
   const now=time(),{a}=await session(s,bearer,undefined,now),school=toId(institutionId);
   await registry.school(s,school,now,false);
   const grant=await collection('owner_grants').findOne({institutionId:school,identityId:a._id,active:true},{session:s});
   const authority=await collection('owner_authorities').findOne({institutionId:school,identityId:a._id,role:'InstitutionAdmin',active:true},{session:s});
   if(!grant||!authority||grant.verifiedAt.valueOf()>now||authority.verifiedAt.valueOf()>now)deny();
   // Read-only preview. A future privileged mutation must re-fence both rows
   // with exact revisions in its write transaction (not trust this DTO).
   return {identityId:String(a._id),institutionId,role:'InstitutionAdmin',grantRevision:grant.revision,authorityRevision:authority.revision};
  });
 }
 async function logout(bearer,csrf){
  if(!token(csrf))deny();await ready();
  return txn(async s=>{
   const now=time(),{row,a}=await session(s,bearer,csrf,now);
   const result=await collection('sessions').updateOne({_id:row._id,revokedAt:null,sessionVersion:row.sessionVersion},{$set:{revokedAt:new Date(now)}},{session:s});
   if(result.modifiedCount!==1)deny();
   await audit(s,'logout','success',now,a._id,null,a._id);return {status:'revoked'};
  });
 }
 async function revokeAll(bearer,csrf,request){
  if(!token(csrf)||!exact(request,['password','authenticatorCode'])||!password(request.password)||!code(request.authenticatorCode))deny();
  await ready();const snapshot=await txn(async s=>(await session(s,bearer,csrf,time())).a);
  await limit('revoke-identity',String(snapshot._id),5,time());
  const proof=await credentials(snapshot.canonicalEmail,request.password,request.authenticatorCode);
  return txn(async s=>{
   const now=time(),{a}=await session(s,bearer,csrf,now);
   if(String(a._id)!==String(proof.a._id)||a.sessionVersion!==proof.a.sessionVersion||a.sessionVersion>=Number.MAX_SAFE_INTEGER)deny();
   await consumeCredential(s,proof,now);
   const changed=await collection('accounts').updateOne({_id:a._id,sessionVersion:a.sessionVersion,disabled:false},{$inc:{sessionVersion:1},$set:{updatedAt:new Date(now)}},{session:s});
   if(changed.modifiedCount!==1)deny();
   await invalidateIdentityProofs(collection,s,a._id,now);
   await audit(s,'session_revoked','success',now,a._id,null,a._id);return {status:'revoked'};
  });
 }
 const mailboxIssuer=mailboxEnabled?createOwnerMailboxIssuer({privateKey:mailboxPrivateKey,publicKey:mailboxPublicKey,material:mailboxProofKey,delivery:mailboxDelivery,collection,ready,time,txn,limit,readCeremony,registry,deny,oid}):null;
 const ownerMailbox=mailboxIssuer?Object.freeze({start:mailboxIssuer.start,verify:mailboxIssuer.verify}):null;
 const passkeyMaterial=createHmac('sha256',sessionMaterial).update('grs:pilot-passkey:challenge-key:v3').digest();
 const passkeys=passkeyOrigin===undefined?null:createPilotPasskeys({origin:passkeyOrigin,previewContext,edgeContext,connection,hostedOrigin,edgeOrigin,material:passkeyMaterial,collection,ready,time,txn,session,credentials,consumeCredential,issueSession,audit,limit,assertMfa,currentAccount,deny,oid,password,code});
 passkeyMaterial.fill(0);
 const memberships=membershipEnabled?createPilotMemberships({material:membershipProofKey,delivery:membershipDelivery,registry,collection,ready,time,txn,session,credentials,consumeCredential,audit,limit,currentAccount,deny,oid,objectId:toId,password}):null;
 const accountProvisioning=provisioningEnabled?createAccountProvisioning({material:provisioningMaterial,delivery:provisioningDelivery,registry,collection,ready,time,txn,limit,audit,oid,objectId:toId,encryptEnvelope,decryptEnvelope,encryptSecret:(seed,identityId)=>encryptSecret(seed,mfaMaterial,identityId),hashPassword:pw=>bcrypt.hash(pw,12),deny}):null;
 const grievances=createPilotGrievances({collection,registry,ready,time,txn,session,currentAccount,deny,oid,objectId:toId});
 const accountSecurity=createPilotAccountSecurity({material:accountProofKey,delivery:accountDelivery,collection,ready,time,txn,session,credentials,consumeCredential,audit,limit,deny,oid,objectId:toId,password,hashPassword:pw=>bcrypt.hash(pw,12),comparePassword:(pw,hash)=>bcrypt.compare(pw,hash)});
 function dispose(){EDGE_AUTH.delete(core);accountSecurity.dispose();accountProvisioning?.dispose();disposed=true;mailboxIssuer?.dispose();passkeys?.dispose();memberships?.dispose();sessionMaterial.fill(0);mfaMaterial.fill(0);ceremonyMaterial.fill(0);ceremonySeedKey.fill(0);ceremonyHandleKey.fill(0);rateMaterial.fill(0);}
 const core=Object.freeze({prepareOwner,bootstrapOwner,login,currentSession,ownerContext,logout,revokeAll,passkeys,passkeyOrigin,ownerMailbox,memberships,accountProvisioning,registry:registry.governed,grievances,accountSecurity,dispose});
 if(edge){EDGE_AUTH_CLASS.add(core);EDGE_AUTH.set(core,{context:edgeContext,connection,origin:edgeOrigin});}
 return core;
}
module.exports={createCanonicalPilotAuth,isEdgeCanonicalPilotAuth,SESSION_TTL,ownerCrypto:Object.freeze({digest,encryptEnvelope,decryptEnvelope,encryptSecret,decryptSecret,ceremonyAad})};
