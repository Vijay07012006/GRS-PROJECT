'use strict';
const {randomBytes,randomInt,createHash,createHmac,timingSafeEqual,verify}=require('node:crypto');
const {exact,id,syntheticKey,strongPassword,normalizeStaffEmail}=require('./policy');
const {encodeBase32,matchedStep}=require('./mfa-crypto');
const CAPTURE=new WeakSet(),TTL=300000,MAX=5;
const fields=['purpose','institutionId','email','approvalId','issuedAt','expiresAt'];
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const millis=v=>Number.isSafeInteger(v)&&v>=0;
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const purpose=v=>['staff-account','student-account'].includes(v);
const random=()=>randomBytes(32).toString('base64url');
const refuse=()=>{throw Error('Account provisioning unavailable');};
const realEmail=v=>typeof v==='string'&&normalizeStaffEmail(v)===v&&!syntheticKey(v);
function provisioningBytes(p,real=false){
 if(!exact(p,fields)||!purpose(p.purpose)||!id(p.institutionId)||!(real?realEmail(p.email):syntheticKey(p.email))||!token(p.approvalId)||!millis(p.issuedAt)||!millis(p.expiresAt)||p.expiresAt-p.issuedAt!==TTL)refuse();
 return Buffer.from(JSON.stringify([real?'grs:private-member-account-preauthorization:v8':'grs:pilot-account-preauthorization:v1',...fields.map(k=>p[k])]));
}
const provisioningPayload=p=>provisioningBytes(p),privateProvisioningPayload=p=>provisioningBytes(p,true);
function createProvisioningCapture(capture){
 if(typeof capture!=='function')refuse();
 const transport=Object.freeze({async send(m){
  if(!syntheticKey(m?.email)||!purpose(m?.purpose)||!code(m?.otp)||!token(m?.requestId)||!millis(m?.expiresAt))return {status:'rejected'};
  try{return {status:await capture(Object.freeze({...m}))===true?'accepted':'rejected'};}catch{return {status:'unknown'};}
 }});
 CAPTURE.add(transport);return transport;
}
const isProvisioningCapture=v=>CAPTURE.has(v);
function buildAccountProvisioning({material,delivery,registry,collection,ready,time,txn,limit,audit,oid,objectId,encryptEnvelope,decryptEnvelope,encryptSecret,hashPassword,deny},privateScope){
 if(!Buffer.isBuffer(material)||material.length!==32||!privateScope&&!isProvisioningCapture(delivery)||typeof registry?.signer!=='function')refuse();
 const key=Buffer.from(material),seedKey=createHmac('sha256',key).update('seed-key:v1').digest(),rows=()=>collection('account_provisioning');
 const digest=(domain,v)=>createHmac('sha256',key).update((privateScope?'grs:private-member-account:v8:'+privateScope.policyDigest+':':'grs:pilot-account-provisioning:v1:')+domain+':'+v).digest('hex');
 const eq=(a,b)=>typeof a==='string'&&/^[a-f0-9]{64}$/.test(a)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
 const aad=r=>Buffer.from(JSON.stringify(['grs:pilot-account-seed:v1',r.approvalId,String(r.institutionId),r.email,r.purpose,r.approvalDigest,r.expiresAt.valueOf()]));
 const otpDigest=(r,otp)=>digest('otp',JSON.stringify([r.approvalId,String(r.institutionId),r.email,r.purpose,r.expiresAt.valueOf(),otp]));
 const fail=()=>deny('AUTH_UNAVAILABLE');
 function authenticate(receipt,now,publicKey){
  if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))fail();
  const p=receipt.payload,b=privateScope?privateProvisioningPayload(p):provisioningPayload(p),sig=Buffer.from(receipt.signature,'base64url');
  if(privateScope&&(p.institutionId!==privateScope.institutionId||p.email!==privateScope.email||p.purpose!==privateScope.purpose||p.expiresAt>privateScope.expiresAt()))fail();
  if(sig.toString('base64url')!==receipt.signature||p.issuedAt>now||now>=p.expiresAt||publicKey&&!verify(null,b,publicKey,sig))fail();
  return {p,receiptDigest:createHash('sha256').update(b).update(sig).digest('hex')};
 }
 async function schoolAuthority(s,institutionId,now,row){
  const signer=await registry.signer(s,institutionId,'provisioning',now,true,row);
  const grant=await collection('owner_grants').findOne({institutionId,active:true},{session:s});
  const auth=grant&&await collection('owner_authorities').findOne({institutionId,identityId:grant.identityId,role:'InstitutionAdmin',active:true},{session:s});
  const account=grant&&await collection('accounts').findOne({_id:grant.identityId,disabled:false},{session:s});
  if(!grant||!auth||!account||privateScope&&(!realEmail(account.canonicalEmail)||!(account.emailVerifiedAt instanceof Date)||account.emailVerifiedAt.valueOf()>now)||grant.verifiedAt.valueOf()>now||auth.verifiedAt.valueOf()>now||row&&(String(grant._id)!==String(row.grantId)||grant.revision!==row.grantRevision||String(auth._id)!==String(row.authorityId)||auth.revision!==row.authorityRevision))fail();
  for(const [name,record] of [['owner_grants',grant],['owner_authorities',auth]]){
   const u=await collection(name).updateOne({_id:record._id,active:true,revision:record.revision,fence:record.fence},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});
   if(u.modifiedCount!==1)fail();
  }
  const a=await collection('accounts').updateOne({_id:account._id,disabled:false,fence:account.fence},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});
  if(a.modifiedCount!==1)fail();
  return {signerId:signer.row._id,signerRevision:signer.row.revision,grantId:grant._id,grantRevision:grant.revision,authorityId:auth._id,authorityRevision:auth.revision};
 }
 async function begin(body){
  if(!exact(body,['approval']))fail();await ready();const at=time(),{p,receiptDigest}=authenticate(body.approval,at);
  await txn(async s=>{const signer=await registry.signer(s,objectId(p.institutionId),'provisioning',at,false);if(p.issuedAt<signer.row.createdAt.valueOf())fail();authenticate(body.approval,at,signer.key);});
  await limit('provision-global','global',30,at);await limit('provision-email',p.email,5,at);
  const handle=random(),csrf=random(),otp=String(randomInt(0,1000000)).padStart(6,'0');
  const row=await txn(async s=>{
   const now=time();const institutionId=objectId(p.institutionId),activeSigner=await registry.signer(s,institutionId,'provisioning',now,false);if(p.issuedAt<activeSigner.row.createdAt.valueOf())fail();authenticate(body.approval,now,activeSigner.key);if(p.expiresAt-now<30000||await collection('accounts').findOne({canonicalEmail:p.email},{session:s}))fail();
   const authority=await schoolAuthority(s,institutionId,now);
   const record={_id:oid(),approvalId:p.approvalId,approvalDigest:receiptDigest,institutionId,email:p.email,purpose:p.purpose,...authority,handleDigest:digest('handle',handle),csrfDigest:digest('csrf',csrf),state:'prepared',attempts:0,createdAt:new Date(now),expiresAt:new Date(p.expiresAt),verifiedAt:null,consumedAt:null};
   record.otpDigest=otpDigest(record,otp);await rows().insertOne(record,{session:s});return record;
  });
  if(privateScope)await ready();
  const sent=await delivery.send({email:row.email,purpose:row.purpose,otp,requestId:privateScope?digest('dispatch',row.approvalId).slice(0,48):row.approvalId,expiresAt:row.expiresAt.valueOf(),...(privateScope?{institutionId:String(row.institutionId)}:{})});
  if(privateScope)await ready();
  const accepted=sent?.status===(privateScope?'provider_accepted':'accepted')&&time()<row.expiresAt.valueOf();
  const updated=await rows().updateOne({_id:row._id,state:'prepared',otpDigest:row.otpDigest},accepted?{$set:{state:'awaiting_code'}}:{$set:{state:'delivery_failed',consumedAt:new Date(time())},$unset:{otpDigest:''}});
  if(updated.modifiedCount!==1||!accepted)fail();
  return {handle,csrf,state:'awaiting_code',expiresAt:row.expiresAt};
 }
 async function load(s,handle,csrf,now,state){
  if(!token(handle)||!token(csrf))fail();
  const row=await rows().findOne({handleDigest:digest('handle',handle),expiresAt:{$gt:new Date(now)},consumedAt:null,state:{$in:state}},{session:s});
  if(!row||!eq(row.csrfDigest,digest('csrf',csrf))||privateScope&&(String(row.institutionId)!==privateScope.institutionId||row.email!==privateScope.email||row.purpose!==privateScope.purpose))fail();return row;
 }
 async function verifyCode(handle,csrf,body){
  if(!exact(body,['code'])||!code(body.code))fail();await ready();
  return txn(async s=>{
   const now=time(),r=await load(s,handle,csrf,now,['awaiting_code']);
   if(r.attempts>=MAX)fail();await schoolAuthority(s,r.institutionId,now,r);
   const matched=eq(r.otpDigest,otpDigest(r,body.code)),attempts=r.attempts+1,state=matched?'verified':attempts===MAX?'locked':'awaiting_code';
   const seed=matched?randomBytes(20):null;
   try{
    const update={$set:{attempts,state,...(matched?{seedCipher:encryptEnvelope(seed,seedKey,aad(r)),verifiedAt:new Date(now)}:state==='locked'?{consumedAt:new Date(now)}:{})},...(state!=='awaiting_code'?{$unset:{otpDigest:''}}:{})};
    const changed=await rows().updateOne({_id:r._id,state:r.state,attempts:r.attempts,otpDigest:r.otpDigest},update,{session:s});if(changed.modifiedCount!==1)fail();
    return {state,attemptsRemaining:state==='awaiting_code'?MAX-attempts:0,...(seed?{setupKey:encodeBase32(seed)}:{})};
   }finally{seed?.fill(0);}
  });
 }
 async function complete(handle,csrf,body){
  if(!exact(body,['password','authenticatorCode'])||!strongPassword(body.password)||!code(body.authenticatorCode))fail();await ready();const at=time();
  const snapshot=await txn(s=>load(s,handle,csrf,at,['verified']));
  await limit('provision-complete',snapshot.approvalId,5,at);
  const hash=await hashPassword(body.password);
  return txn(async s=>{
   const now=time(),r=await load(s,handle,csrf,now,['verified']);await schoolAuthority(s,r.institutionId,now,r);
   if(String(r._id)!==String(snapshot._id)||r.seedCipher!==snapshot.seedCipher||await collection('accounts').findOne({canonicalEmail:r.email},{session:s}))fail();
   const seed=decryptEnvelope(r.seedCipher,seedKey,aad(r));
   try{
    const step=matchedStep(seed,body.authenticatorCode,now);if(step===null)fail();
    const identityId=oid(),date=new Date(now),cipher=encryptSecret(seed,String(identityId));
    const result=await rows().updateOne({_id:r._id,state:'verified',seedCipher:r.seedCipher,consumedAt:null},{$set:{state:'completed',consumedAt:date,identityId},$unset:{seedCipher:''}},{session:s});if(result.modifiedCount!==1)fail();
    await collection('accounts').insertOne({_id:identityId,canonicalEmail:r.email,emailVerifiedAt:r.verifiedAt,emailRevision:0,sessionVersion:0,disabled:false,fence:0,createdAt:date,updatedAt:date},{session:s});
    await collection('credentials').insertOne({_id:oid(),identityId,active:true,passwordHash:hash,mfaCipher:cipher,mfaKeyVersion:1,lastStep:step,passwordChangedAt:date,mfaConfiguredAt:date,passkeyHandle:random(),createdAt:date,updatedAt:date},{session:s});
    await audit(s,'account_provisioned','success',now,identityId,r.institutionId,identityId);
    return {status:'created',identityId:String(identityId),institutionId:String(r.institutionId),purpose:r.purpose};
   }finally{seed.fill(0);}
  });
 }
 async function revoke(handle,csrf,body){
  if(!exact(body,[]))fail();await ready();
  return txn(async s=>{
   const now=time(),r=await load(s,handle,csrf,now,['prepared','awaiting_code','verified']);
   const result=await rows().updateOne({_id:r._id,state:r.state,consumedAt:null},{$set:{state:'revoked',consumedAt:new Date(now)},$unset:{seedCipher:'',otpDigest:''}},{session:s});if(result.modifiedCount!==1)fail();
   await audit(s,'account_provision_revoked','success',now,null,r.institutionId,null);return {status:'revoked'};
  });
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch(e){if(e?.code==='THROTTLED')throw e;fail();}};
 return Object.freeze({begin:safe(begin),verify:safe(verifyCode),complete:safe(complete),revoke:safe(revoke),dispose:()=>{key.fill(0);seedKey.fill(0);}});
}
function createAccountProvisioning(options){return buildAccountProvisioning(options,null);}
async function createPrivateAccountProvisioning({delivery,approval,provisioningKey,mfaKey}={}){
 // Only the signed, consented live delivery capability can select real mode.
 // No raw database, clock, registry, recipient or bypass callback accepted.
 const scope=require('../notifications/canonical-brevo-live').assertCanonicalAccountDelivery(delivery);
 const {Types:{ObjectId}}=require('mongoose'),bcrypt=require('bcrypt'),{ownerCrypto}=require('./production-auth-core');
 if(!Buffer.isBuffer(provisioningKey)||provisioningKey.length!==32||!Buffer.isBuffer(mfaKey)||mfaKey.length!==32||provisioningKey.equals(mfaKey))refuse();
 const materials={provisioning:Buffer.from(provisioningKey),mfa:Buffer.from(mfaKey)};let grant,connection,observed,disposed=false;
 try{grant=structuredClone(approval);const initial=await scope.authorize();connection=initial.connection;observed=await initial.assertAccountProvisioning(grant,materials);}catch(e){for(const key of Object.values(materials))key.fill(0);throw e;}
 const fail=()=>{throw Object.assign(Error('AUTH_UNAVAILABLE'),{code:'AUTH_UNAVAILABLE'});},oid=()=>new ObjectId(),collection=n=>connection.db.collection('pilot_'+n);
 async function ready(session,write=false){
  if(disposed)fail();const gate=await scope.authorize();if(gate.connection!==connection)fail();
  const next=await gate.assertAccountProvisioning(grant,materials,{session,write});if(next.now<observed.now)fail();observed=next;
 }
 const time=()=>observed.now;
 async function txn(fn){await ready();const session=await connection.startSession();try{return await session.withTransaction(async()=>{await ready(session);return fn(session);},{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}finally{await session.endSession();}}
 const registry={async signer(session,institutionId,kind,_now,write=true,expected){if(kind!=='provisioning'||String(institutionId)!==scope.institutionId)fail();await ready(session,write);const {row,key}=observed;if(expected&&(String(expected.signerId)!==String(row._id)||expected.signerRevision!==row.revision))fail();return {row,key};}};
 async function limit(kind,value,max,now){const windowStart=new Date(Math.floor(now/900000)*900000),keyHash=createHmac('sha256',materials.provisioning).update(JSON.stringify(['private-member-account-quota-v8',scope.policyDigest,kind,value])).digest('hex'),r=collection('rate_limits');let row;try{row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1},$setOnInsert:{_id:oid(),expiresAt:new Date(windowStart.valueOf()+900000)}},{upsert:true,returnDocument:'after'});}catch(e){if(e?.code!==11000)fail();row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1}},{returnDocument:'after'});}if(!row||!Number.isSafeInteger(row.hits)||row.hits>max)fail();}
 const audit=(session,event,outcome,now,actorId,institutionId,subjectId)=>collection('audit').insertOne({_id:oid(),institutionId,actorId,subjectId,event,outcome,createdAt:new Date(now)},{session});
 let core;try{core=buildAccountProvisioning({material:materials.provisioning,delivery,registry,collection,ready:()=>ready(),time,txn,limit,audit,oid,objectId:v=>new ObjectId(v),encryptEnvelope:ownerCrypto.encryptEnvelope,decryptEnvelope:ownerCrypto.decryptEnvelope,encryptSecret:(seed,id)=>ownerCrypto.encryptSecret(seed,materials.mfa,id),hashPassword:pw=>bcrypt.hash(pw,12),deny:fail},{...scope,expiresAt:()=>observed.expiresAt});}
 catch(e){for(const k of Object.values(materials))k.fill(0);throw e;}
 return Object.freeze({ready:async()=>{await ready();return true;},begin:core.begin,verify:core.verify,complete:core.complete,revoke:core.revoke,dispose(){disposed=true;core.dispose();for(const k of Object.values(materials))k.fill(0);}});
}
module.exports={createAccountProvisioning,createPrivateAccountProvisioning,createProvisioningCapture,isProvisioningCapture,provisioningPayload,privateProvisioningPayload,TTL};
