'use strict';
const {randomBytes,randomInt,createHmac,timingSafeEqual,createPublicKey,sign}=require('node:crypto');
const {exact,syntheticKey}=require('./policy');
const {Types:{ObjectId}}=require('mongoose');
const {assertCanonicalOwnerMailboxDelivery}=require('../notifications/canonical-brevo-live');
const {proofPayload,PROOF_TTL}=require('./production-owner-proof');
const {isOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {isPilotBrevoRehearsal}=require('../notifications/canonical-brevo-sandbox');
const MAX_ATTEMPTS=5,DAY=86400000,PURPOSE='mailbox-owner-possession';
function createOwnerMailboxIssuer(options){
 const {privateKey,publicKey,material,delivery}=options;
 if(privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519'||publicKey?.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'||
 !createPublicKey(privateKey).export({type:'spki',format:'der'}).equals(publicKey.export({type:'spki',format:'der'}))||!Buffer.isBuffer(material)||material.length!==32||(!isOwnerMailboxCapture(delivery)&&!isPilotBrevoRehearsal(delivery)))throw Error('Mailbox issuer unavailable');
 return buildOwnerMailboxIssuer({...options,privateScope:null});
}
function buildOwnerMailboxIssuer({privateKey,material,delivery,collection,ready,time,txn,limit,readCeremony,registry,deny,oid,privateScope}){
 const allowed=p=>privateScope?p.email===privateScope.email&&String(p.institutionId)===privateScope.institutionId:syntheticKey(p.email);
 const key=Buffer.from(material),rows=()=>collection('owner_mailbox_proofs');
 const hash=(purpose,value)=>createHmac('sha256',key).update((privateScope?'grs:private-owner-mailbox:v8:'+privateScope.policyDigest+':':'grs:pilot-owner-mailbox:v4:')+purpose+':'+value).digest('hex');
 const emailDigest=p=>hash('email',p.email);
 const scope=p=>({ceremonyRecordId:p._id,ceremonyId:p.ceremonyId,institutionId:p.institutionId,emailDigest:emailDigest(p),purpose:PURPOSE});
 const otpDigest=(p,row,otp)=>hash('otp',JSON.stringify([String(p._id),p.ceremonyId,String(p.institutionId),p.email,row.challengeId,row.expiresAt.valueOf(),otp]));
 const eq=(a,b)=>typeof a==='string'&&/^[a-f0-9]{64}$/.test(a)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
 const fail=()=>deny('OWNER_BOOTSTRAP_UNAVAILABLE');
 async function currentPrepared(p,s,now){
  await registry.signer(s,p.institutionId,'owner',now);
  const row=await collection('owner_ceremonies').findOne({_id:p._id,ceremonyId:p.ceremonyId,institutionId:p.institutionId,email:p.email,state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)}},{session:s});
  if(!row||!allowed(row)||privateScope&&(!(row.createdAt instanceof Date)||!(row.expiresAt instanceof Date)||row.createdAt.valueOf()>time()||row.expiresAt-row.createdAt!==PROOF_TTL||row.expiresAt.valueOf()<=time()))fail();
 }
 async function start(handle,csrf,body){
  if(!exact(body,[]))fail();await ready();const at=time(),p=await readCeremony(handle,csrf,at);if(!allowed(p))fail();
  // Quota counts ambiguous/failed and racing requests before any capture.
  await limit('mailbox-global-day','global',30,at,DAY);await limit('mailbox-email-day',p.email,3,at,DAY);
  const otp=String(randomInt(0,1000000)).padStart(6,'0');
  const row={_id:oid(),...scope(p),challengeId:randomBytes(24).toString('hex'),state:'prepared',attempts:0,createdAt:new Date(at),expiresAt:new Date(Math.min(at+PROOF_TTL,p.expiresAt.valueOf())),verifiedAt:null,consumedAt:null};
  if(row.expiresAt.valueOf()-at<30000)fail();
  row.digest=otpDigest(p,row,otp);
  await txn(async s=>{await currentPrepared(p,s,time());await rows().insertOne(row,{session:s});});
  // Outside Mongo transaction retries. Synthetic mode never sends real mail.
  const result=await delivery.send({email:p.email,...(privateScope?{institutionId:String(p.institutionId)}:{}),purpose:PURPOSE,otp,expiresAt:row.expiresAt.valueOf(),requestId:row.challengeId});
  if(privateScope)await ready();
  const accepted=(privateScope?result?.status==='provider_accepted':isOwnerMailboxCapture(delivery)&&result?.status==='accepted')&&time()<row.expiresAt.valueOf();
  const update=accepted?{$set:{state:'awaiting_code'}}:{$set:{state:'delivery_failed'},$unset:{digest:''}};
  const settled=await rows().updateOne({_id:row._id,state:'prepared',digest:row.digest},update);
  if(settled.modifiedCount!==1)fail();
  return accepted?{state:'awaiting_code',expiresAt:row.expiresAt,attemptsRemaining:MAX_ATTEMPTS} :{state:'delivery_failed',...(result?.status==='sandbox_validated'?{category:'sandbox_validated'}:{})};
 }
 async function verifyCode(handle,csrf,body){
  if(!exact(body,['code'])||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))fail();
  await ready();const at=time(),p=await readCeremony(handle,csrf,at);if(!allowed(p))fail();
  return txn(async s=>{
   let now=time();await currentPrepared(p,s,now);if(privateScope)now=time();
   const row=await rows().findOne({...scope(p),state:'awaiting_code',expiresAt:{$gt:new Date(now)},attempts:{$lt:MAX_ATTEMPTS},verifiedAt:null,consumedAt:null},{session:s});
   if(!row)fail();
   const matched=eq(row.digest,otpDigest(p,row,body.code)),attempts=row.attempts+1,state=matched?'verified':attempts>=MAX_ATTEMPTS?'locked':'awaiting_code';
   const update={$set:{attempts,state,...(matched?{verifiedAt:new Date(now)}:{})},...(state!=='awaiting_code'?{$unset:{digest:''}}:{})};
   const changed=await rows().updateOne({_id:row._id,...scope(p),state:'awaiting_code',attempts:row.attempts,digest:row.digest,expiresAt:row.expiresAt},update,{session:s});
   if(changed.modifiedCount!==1)fail();
   return {state,attemptsRemaining:state==='awaiting_code'?MAX_ATTEMPTS-attempts:0};
  });
 }
 async function receipt(p){
  if(privateScope)fail();
  const now=time(),row=await rows().findOne({...scope(p),state:'verified',expiresAt:{$gt:new Date(now)},consumedAt:null,digest:{$exists:false}});
  if(!row||!(row.verifiedAt instanceof Date)||row.verifiedAt.valueOf()>now)fail();
  const payload={purpose:PURPOSE,institutionId:String(p.institutionId),email:p.email,ceremonyId:p.ceremonyId,issuedAt:row.verifiedAt.valueOf(),expiresAt:row.verifiedAt.valueOf()+PROOF_TTL};
  return {row,receipt:{payload,signature:sign(null,proofPayload(payload),privateKey).toString('base64url')}};
 }
 async function consume(p,issued,s,now){
  if(privateScope)fail();
  const r=issued.row;
  const changed=await rows().updateOne({_id:r._id,...scope(p),state:'verified',attempts:r.attempts,verifiedAt:r.verifiedAt,expiresAt:{$eq:r.expiresAt,$gt:new Date(now)},consumedAt:null,digest:{$exists:false}},{$set:{state:'consumed',consumedAt:new Date(now)}},{session:s});
  if(changed.modifiedCount!==1)fail();
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch(e){if(e?.code==='THROTTLED')throw e;fail();}};
 return Object.freeze({start:safe(start),verify:safe(verifyCode),receipt:safe(receipt),consume,dispose:()=>key.fill(0)});
}
// Real mailbox verification is deliberately not an account-activation capability.
// The signed delivery scope fixes the connection, tenant and approved mailbox.
// No caller-supplied database, clock, authorization callback or recipient.
async function createPrivateOwnerMailboxChallenge({delivery,material,ceremonyKey}={}){
 const privateScope=assertCanonicalOwnerMailboxDelivery(delivery);
 if(!Buffer.isBuffer(material)||material.length!==32||!Buffer.isBuffer(ceremonyKey)||ceremonyKey.length!==32||material.equals(ceremonyKey))throw Error('Mailbox issuer unavailable');
 const initial=await privateScope.authorize(),connection=initial.connection;initial.assertMailboxKeys(material,ceremonyKey);
 let at=initial.now,disposed=false;
 const handleKey=createHmac('sha256',ceremonyKey).update('grs:pilot-owner-ceremony:handle-key:v2').digest();
 const digest=(key,purpose,value)=>createHmac('sha256',key).update('grs:pilot-auth:v1:'+purpose+':'+value).digest('hex');
 const quotaKey=createHmac('sha256',material).update('grs:private-owner-mailbox:quota:v8').digest();
 const deny=code=>{throw Object.assign(Error(code),{code});};
 const fail=()=>deny('OWNER_BOOTSTRAP_UNAVAILABLE');
 const ready=async()=>{if(disposed)fail();const observed=await privateScope.authorize();if(observed.connection!==connection||observed.now<at)fail();at=observed.now;};
 const time=()=>at;
 const collection=n=>connection.db.collection('pilot_'+n);
 const txn=async fn=>{await ready();const session=await connection.startSession();try{return await session.withTransaction(async()=>{await ready();return fn(session);},{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}finally{await session.endSession();}};
 const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
 const readCeremony=async(handle,csrf,now)=>{if(!token(handle)||!token(csrf))fail();const row=await collection('owner_ceremonies').findOne({institutionId:new ObjectId(privateScope.institutionId),email:privateScope.email,handleDigest:digest(handleKey,'owner-handle',handle),csrfDigest:digest(handleKey,'owner-csrf',csrf),state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)}});if(!row||!(row.createdAt instanceof Date)||!(row.expiresAt instanceof Date)||!Number.isFinite(row.createdAt.valueOf())||row.createdAt.valueOf()>now||row.expiresAt-row.createdAt!==PROOF_TTL)fail();return row;};
 const limit=async(scope,value,max,now,window)=>{const start=new Date(Math.floor(now/window)*window),keyHash=createHmac('sha256',quotaKey).update(JSON.stringify([scope,value])).digest('hex'),r=collection('rate_limits');let row;try{row=await r.findOneAndUpdate({keyHash,windowStart:start},{$inc:{hits:1},$setOnInsert:{_id:new ObjectId(),expiresAt:new Date(start.valueOf()+window)}},{upsert:true,returnDocument:'after'});}catch(e){if(e?.code!==11000)fail();row=await r.findOneAndUpdate({keyHash,windowStart:start},{$inc:{hits:1}},{returnDocument:'after'});}if(!row||!Number.isSafeInteger(row.hits)||row.hits>max)deny('THROTTLED');};
 const issuer=buildOwnerMailboxIssuer({material,delivery,collection,ready,time,txn,limit,readCeremony,registry:{signer:async()=>ready()},deny,oid:()=>new ObjectId(),privateScope});
 return Object.freeze({start:issuer.start,verify:issuer.verify,dispose(){disposed=true;handleKey.fill(0);quotaKey.fill(0);issuer.dispose();}});
}
module.exports={createOwnerMailboxIssuer,createPrivateOwnerMailboxChallenge,MAX_ATTEMPTS};
