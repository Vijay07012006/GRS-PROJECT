'use strict';
const {randomBytes,randomInt,createHmac,timingSafeEqual,createPublicKey,sign}=require('node:crypto');
const {exact,syntheticKey}=require('./policy');
const {proofPayload,PROOF_TTL}=require('./production-owner-proof');
const {isOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {isPilotBrevoRehearsal}=require('../notifications/canonical-brevo-sandbox');
const MAX_ATTEMPTS=5,DAY=86400000,PURPOSE='mailbox-owner-possession';
function createOwnerMailboxIssuer({privateKey,publicKey,material,delivery,collection,ready,time,txn,limit,readCeremony,registry,deny,oid}){
 if(privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519'||publicKey?.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'||
 !createPublicKey(privateKey).export({type:'spki',format:'der'}).equals(publicKey.export({type:'spki',format:'der'}))||!Buffer.isBuffer(material)||material.length!==32||(!isOwnerMailboxCapture(delivery)&&!isPilotBrevoRehearsal(delivery)))throw Error('Mailbox issuer unavailable');
 const key=Buffer.from(material),rows=()=>collection('owner_mailbox_proofs');
 const hash=(purpose,value)=>createHmac('sha256',key).update('grs:pilot-owner-mailbox:v4:'+purpose+':'+value).digest('hex');
 const emailDigest=p=>hash('email',p.email);
 const scope=p=>({ceremonyRecordId:p._id,ceremonyId:p.ceremonyId,institutionId:p.institutionId,emailDigest:emailDigest(p),purpose:PURPOSE});
 const otpDigest=(p,row,otp)=>hash('otp',JSON.stringify([String(p._id),p.ceremonyId,String(p.institutionId),p.email,row.challengeId,row.expiresAt.valueOf(),otp]));
 const eq=(a,b)=>typeof a==='string'&&/^[a-f0-9]{64}$/.test(a)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
 const fail=()=>deny('OWNER_BOOTSTRAP_UNAVAILABLE');
 async function currentPrepared(p,s,now){
  await registry.signer(s,p.institutionId,'owner',now);
  const row=await collection('owner_ceremonies').findOne({_id:p._id,ceremonyId:p.ceremonyId,institutionId:p.institutionId,email:p.email,state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)}},{session:s});
  if(!row||!syntheticKey(row.email))fail();
 }
 async function start(handle,csrf,body){
  if(!exact(body,[]))fail();await ready();const at=time(),p=await readCeremony(handle,csrf,at);
  // Quota counts ambiguous/failed and racing requests before any capture.
  await limit('mailbox-global-day','global',30,at,DAY);await limit('mailbox-email-day',p.email,3,at,DAY);
  const otp=String(randomInt(0,1000000)).padStart(6,'0');
  const row={_id:oid(),...scope(p),challengeId:randomBytes(24).toString('hex'),state:'prepared',attempts:0,createdAt:new Date(at),expiresAt:new Date(Math.min(at+PROOF_TTL,p.expiresAt.valueOf())),verifiedAt:null,consumedAt:null};
  if(row.expiresAt.valueOf()-at<30000)fail();
  row.digest=otpDigest(p,row,otp);
  await txn(async s=>{await currentPrepared(p,s,time());await rows().insertOne(row,{session:s});});
  // Outside Mongo transaction retries. No provider calls or real recipient.
  const result=await delivery.send({email:p.email,purpose:PURPOSE,otp,expiresAt:row.expiresAt.valueOf(),requestId:row.challengeId});
  const accepted=isOwnerMailboxCapture(delivery)&&result?.status==='accepted'&&time()<row.expiresAt.valueOf();
  const update=accepted?{$set:{state:'awaiting_code'}}:{$set:{state:'delivery_failed'},$unset:{digest:''}};
  const settled=await rows().updateOne({_id:row._id,state:'prepared',digest:row.digest},update);
  if(settled.modifiedCount!==1)fail();
  return accepted?{state:'awaiting_code',expiresAt:row.expiresAt,attemptsRemaining:MAX_ATTEMPTS} :{state:'delivery_failed',...(result?.status==='sandbox_validated'?{category:'sandbox_validated'}:{})};
 }
 async function verifyCode(handle,csrf,body){
  if(!exact(body,['code'])||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))fail();
  await ready();const at=time(),p=await readCeremony(handle,csrf,at);
  return txn(async s=>{
   const now=time();await currentPrepared(p,s,now);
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
  const now=time(),row=await rows().findOne({...scope(p),state:'verified',expiresAt:{$gt:new Date(now)},consumedAt:null,digest:{$exists:false}});
  if(!row||!(row.verifiedAt instanceof Date)||row.verifiedAt.valueOf()>now)fail();
  const payload={purpose:PURPOSE,institutionId:String(p.institutionId),email:p.email,ceremonyId:p.ceremonyId,issuedAt:row.verifiedAt.valueOf(),expiresAt:row.verifiedAt.valueOf()+PROOF_TTL};
  return {row,receipt:{payload,signature:sign(null,proofPayload(payload),privateKey).toString('base64url')}};
 }
 async function consume(p,issued,s,now){
  const r=issued.row;
  const changed=await rows().updateOne({_id:r._id,...scope(p),state:'verified',attempts:r.attempts,verifiedAt:r.verifiedAt,expiresAt:{$eq:r.expiresAt,$gt:new Date(now)},consumedAt:null,digest:{$exists:false}},{$set:{state:'consumed',consumedAt:new Date(now)}},{session:s});
  if(changed.modifiedCount!==1)fail();
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch(e){if(e?.code==='THROTTLED')throw e;fail();}};
 return Object.freeze({start:safe(start),verify:safe(verifyCode),receipt:safe(receipt),consume,dispose:()=>key.fill(0)});
}
module.exports={createOwnerMailboxIssuer,MAX_ATTEMPTS};
