'use strict';
const {createHash,createHmac}=require('node:crypto'),{Types:{ObjectId}}=require('mongoose');
const {normalizeStaffEmail}=require('../identity/policy');
const {ENDPOINT}=require('../config/production-email-config');
const {assertPrivateIdentityProviderGate}=require('../identity/private-pilot-runtime');
const PURPOSE='mailbox-owner-possession',DAY=86400000,TIMEOUT=10000,MAX_DAILY=3;
const LIVE_MAILBOX=new WeakMap(),LIVE_ACCOUNT=new WeakMap(),LIVE_MEMBERSHIP=new WeakMap();
const ACCOUNT_PURPOSES=Object.freeze(['staff-account','student-account']);
const MEMBERSHIP_PURPOSES=Object.freeze(['staff-invite-email-verification','student-email-verification']);
const HEX=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const refuse=()=>{throw Error('Private provider unavailable');};
const address=v=>typeof v==='string'&&normalizeStaffEmail(v)===v&&!/(?:^|\.)(?:invalid|test|example|localhost|local|internal)$/.test(v.split('@')[1])&&!/(?:^|\.)example\.(?:com|net|org)$/.test(v.split('@')[1]);
// Review material contains no API key. The signed provider record must bind
// exactly this consented recipient, verified sender, purpose, tenant and mode.
function providerPolicyDigest(policy){
 if(!exact(policy,['mode','sender','domain','recipient','institutionId','purpose','consentDigest','dailyLimit','endpoint'])||!['live','sandbox'].includes(policy.mode)||!address(policy.sender)||!address(policy.recipient)||policy.sender.split('@')[1]!==policy.domain||policy.recipient===policy.sender||! /^[a-f0-9]{24}$/.test(policy.institutionId)||![PURPOSE,...ACCOUNT_PURPOSES,...MEMBERSHIP_PURPOSES].includes(policy.purpose)||!HEX(policy.consentDigest)||!Number.isInteger(policy.dailyLimit)||policy.dailyLimit<1||policy.dailyLimit>MAX_DAILY||policy.endpoint!==ENDPOINT)refuse();
 return createHash('sha256').update(JSON.stringify(['grs:pilot-delivery-policy:v8',policy.mode,policy.sender,policy.domain,policy.recipient,policy.institutionId,policy.purpose,policy.consentDigest,policy.dailyLimit,policy.endpoint])).digest('hex');
}
// Dedicated secret input object only; never reuse staging/legacy environment.
// The caller separates these names from the health-only base environment.
const PROVIDER_ENV=['GRS_PILOT_PROVIDER_MODE','GRS_PILOT_PROVIDER_BREVO_API_KEY','GRS_PILOT_PROVIDER_SENDER','GRS_PILOT_PROVIDER_DOMAIN','GRS_PILOT_PROVIDER_RECIPIENT','GRS_PILOT_PROVIDER_INSTITUTION_ID','GRS_PILOT_PROVIDER_CONSENT_DIGEST','GRS_PILOT_PROVIDER_DAILY_LIMIT','GRS_PILOT_PROVIDER_RESERVATION_KEY'];
function readCanonicalProviderConfig(values){
 if(!exact(values,PROVIDER_ENV)||PROVIDER_ENV.some(k=>typeof values[k]!=='string')||!HEX(values.GRS_PILOT_PROVIDER_RESERVATION_KEY)||! /^[1-3]$/.test(values.GRS_PILOT_PROVIDER_DAILY_LIMIT)||! /^[\x21-\x7e]{20,256}$/.test(values.GRS_PILOT_PROVIDER_BREVO_API_KEY))refuse();
 const policy=Object.freeze({mode:values.GRS_PILOT_PROVIDER_MODE,sender:values.GRS_PILOT_PROVIDER_SENDER,domain:values.GRS_PILOT_PROVIDER_DOMAIN,recipient:values.GRS_PILOT_PROVIDER_RECIPIENT,institutionId:values.GRS_PILOT_PROVIDER_INSTITUTION_ID,purpose:PURPOSE,consentDigest:values.GRS_PILOT_PROVIDER_CONSENT_DIGEST,dailyLimit:Number(values.GRS_PILOT_PROVIDER_DAILY_LIMIT),endpoint:ENDPOINT});
 providerPolicyDigest(policy);
 return Object.freeze({policy,apiKey:values.GRS_PILOT_PROVIDER_BREVO_API_KEY,reservationKey:Buffer.from(values.GRS_PILOT_PROVIDER_RESERVATION_KEY,'hex')});
}
// Durable at-most-once reservation: claim before quota and transport. A crash
// between operations is conservative (claim lost, never auto-retry). The
// fixed unique (keyHash,windowStart) index backs both operations. Request IDs
// use one fixed window; TTL retention covers the bounded proof lifetime.
// Never store raw address, OTP, request ID or API credential.
async function reserveDeliveryAttempt(collection,{key,requestId,policyDigest,now,limit}){
 if(!Buffer.isBuffer(key)||key.length!==32||!HEX(policyDigest)||typeof requestId!=='string'||! /^[a-f0-9]{48}$/.test(requestId)||!Number.isSafeInteger(now)||now<0||!Number.isInteger(limit)||limit<1||limit>MAX_DAILY)refuse();
 const digest=(...parts)=>createHmac('sha256',key).update(JSON.stringify(['grs:provider-reservation:v8',...parts])).digest('hex');
 const requestHash=digest('request',requestId),dayStart=Math.floor(now/DAY)*DAY,day=new Date(dayStart),dayEnd=new Date(dayStart+DAY),quotaHash=digest('quota',policyDigest);
 try{await collection.insertOne({_id:new ObjectId(),keyHash:requestHash,windowStart:new Date(0),hits:1,expiresAt:new Date(now+2*DAY)});}catch(e){if(e?.code===11000)return false;throw Error('Private reservation unavailable');}
 try{
  await collection.insertOne({_id:new ObjectId(),keyHash:quotaHash,windowStart:day,hits:0,expiresAt:dayEnd});
 }catch(e){if(e?.code!==11000)throw Error('Private reservation unavailable');}
 const row=await collection.findOneAndUpdate({keyHash:quotaHash,windowStart:day,hits:{$lt:limit}},{$inc:{hits:1}},{returnDocument:'after'});
 return Boolean(row&&row.hits>=1&&row.hits<=limit);
}
function createCanonicalBrevoDelivery({gate,policy,apiKey,reservationKey,fetchImpl,timeoutMs=TIMEOUT}={}){
 const policyDigest=providerPolicyDigest(policy);const stable=Object.freeze({...policy});
 if(typeof apiKey!=='string'||apiKey.length<20||apiKey.length>256||! /^[\x21-\x7e]+$/.test(apiKey)||!Buffer.isBuffer(reservationKey)||reservationKey.length!==32||typeof fetchImpl!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<10||timeoutMs>TIMEOUT)refuse();
 const authorize=assertPrivateIdentityProviderGate(gate,policyDigest,reservationKey),key=Buffer.from(reservationKey);
 const delivery=Object.freeze({async send(message){
  if(!exact(message,['email','institutionId','purpose','otp','requestId','expiresAt'])||message.email!==stable.recipient||message.institutionId!==stable.institutionId||message.purpose!==stable.purpose||typeof message.otp!=='string'||! /^\d{6}$/.test(message.otp)||typeof message.requestId!=='string'||! /^[a-f0-9]{48}$/.test(message.requestId)||!Number.isSafeInteger(message.expiresAt))return {status:'rejected'};
  // The runtime capability independently rechecks exact live authorization,
  // principal, marker, certificates, policy and registry for every attempt.
  try{const {collection,now}=await authorize();if(message.expiresAt-now<30000||message.expiresAt-now>(MEMBERSHIP_PURPOSES.includes(stable.purpose)?600000:300000))return {status:'rejected'};if(!await reserveDeliveryAttempt(collection,{key,requestId:message.requestId,policyDigest,now,limit:stable.dailyLimit}))return {status:'duplicate_or_quota'};}catch{return {status:'authorization_unavailable'};}
  // Recheck immediately before dispatch. A spent attempt is not retried.
  try{const {now}=await authorize();if(message.expiresAt-now<30000)return {status:'rejected'};}catch{return {status:'authorization_unavailable'};}
  const controller=new AbortController();let timer;
  try{
   const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('Provider timeout'));},timeoutMs);});
   const payload={sender:{email:stable.sender,name:'GRS Notifications'},to:[{email:stable.recipient}],subject:stable.purpose===PURPOSE?'Verify your GRS owner mailbox':MEMBERSHIP_PURPOSES.includes(stable.purpose)?'Verify your GRS membership mailbox':'Verify your GRS account mailbox',textContent:'Your private GRS '+(stable.purpose===PURPOSE?'owner mailbox':MEMBERSHIP_PURPOSES.includes(stable.purpose)?'membership mailbox':'account')+' verification code is '+message.otp+'. Never share it. It does not grant school authority.',tags:['grs-pilot-'+(stable.purpose===PURPOSE?'owner-mailbox':stable.purpose)+(stable.mode==='sandbox'?'-sandbox':'')],...(stable.mode==='sandbox'?{headers:{'X-Sib-Sandbox':'drop'}}:{})};
   const response=await Promise.race([Promise.resolve().then(()=>fetchImpl(ENDPOINT,{method:'POST',redirect:'error',signal:controller.signal,headers:{accept:'application/json','api-key':apiKey,'content-type':'application/json'},body:JSON.stringify(payload)})),deadline]);
   // Acceptance is transport evidence only, never verified mailbox possession.
   if(response?.status===201)return {status:stable.mode==='live'?'provider_accepted':'sandbox_validated'};
   if(response?.status===429)return {status:'throttled'};
   if([401,403].includes(response?.status))return {status:'configuration_error'};
   if(Number.isInteger(response?.status)&&response.status>=400&&response.status<500)return {status:'rejected'};
   return {status:'unknown'};
  }catch{return {status:'unknown'};}finally{clearTimeout(timer);}
 }});
 if(stable.mode==='live'){const scope=Object.freeze({institutionId:stable.institutionId,email:stable.recipient,purpose:stable.purpose,policyDigest,authorize});(stable.purpose===PURPOSE?LIVE_MAILBOX:MEMBERSHIP_PURPOSES.includes(stable.purpose)?LIVE_MEMBERSHIP:LIVE_ACCOUNT).set(delivery,scope);}
 return delivery;
}
// Only a real, exact-policy adapter minted by the signed provider boundary.
function assertCanonicalOwnerMailboxDelivery(delivery){const scope=LIVE_MAILBOX.get(delivery);if(!scope)refuse();return scope;}
function assertCanonicalAccountDelivery(delivery){const scope=LIVE_ACCOUNT.get(delivery);if(!scope)refuse();return scope;}
function assertCanonicalMembershipDelivery(delivery){const scope=LIVE_MEMBERSHIP.get(delivery);if(!scope)refuse();return scope;}
module.exports={providerPolicyDigest,readCanonicalProviderConfig,reserveDeliveryAttempt,createCanonicalBrevoDelivery,assertCanonicalOwnerMailboxDelivery,assertCanonicalAccountDelivery,assertCanonicalMembershipDelivery,ACCOUNT_PURPOSES,MEMBERSHIP_PURPOSES};
