'use strict';
const bcrypt=require('bcrypt');
const {id,exact,fail}=require('../identity/policy');
const {mfaKey,decryptSecret,matchedStep}=require('../identity/mfa-crypto');
const {createEmailChallenge,matchesEmailChallenge,MAX_ATTEMPTS}=require('../identity/email-challenge');
const {controlledEmailConfig}=require('./controlled-email-test-config');
const PURPOSE='staging-email-test';
function createControlledEmailTestService(repo,{config=controlledEmailConfig,clock=Date.now,keyProvider=mfaKey,passwords=bcrypt}={}){
 const aOK=(a,org)=>a?.role==='Admin'&&id(a.id)&&id(org)&&Number.isSafeInteger(a.sessionVersion)&&a.sessionVersion>=0;
 const scope=(a,org,email)=>({institutionId:org,pendingId:a.id,purpose:PURPOSE,email});
 const get=(a,org)=>{if(!aOK(a,org))fail('FORBIDDEN');const c=config();if(!c)fail('TEST_DISABLED');return c;};
 function summary(a,org,r){
  if(!r||String(r.institutionId)!==org||r.sessionVersion!==a.sessionVersion)return {state:'ready'};
  if(r.state==='verified')return {state:'verified'};
  if(r.expiresAt<=clock())return {state:'expired'};
  if(r.state==='accepted')return {state:'awaiting_code',expiresAt:r.expiresAt,attemptsRemaining:MAX_ATTEMPTS-r.attempts};
  return {state:r.state};
 }
 async function status(a,org){get(a,org);const row=await repo.read(a,org);return summary(a,org,row.emailDeliveryTest);}
 async function start(a,org,body){
  const c=get(a,org);
  if(!exact(body,['currentPassword','authenticatorCode','confirm'])||body.confirm!==true||typeof body.currentPassword!=='string'||body.currentPassword.length===0||Buffer.byteLength(body.currentPassword)>72||typeof body.authenticatorCode!=='string'||!/^\d{6}$/.test(body.authenticatorCode))fail('INVALID_INPUT');
  const snapshot=await repo.read(a,org),now=clock();
  if(!snapshot?.mfaCipher||typeof snapshot.password!=='string'||!Number.isSafeInteger(snapshot.mfaLastStep))fail('TEST_PROOF_FAILED');
  let secret,step;try{secret=decryptSecret(snapshot.mfaCipher,keyProvider(),a.id);step=matchedStep(secret,body.authenticatorCode,now,snapshot.mfaLastStep);}catch{fail('TEST_PROOF_FAILED');}finally{secret?.fill(0);}
  if(step===null||!await passwords.compare(body.currentPassword,snapshot.password))fail('TEST_PROOF_FAILED');
  const {record,otp}=createEmailChallenge(c.key,scope(a,org,c.email),now);
  await repo.begin(a,org,snapshot,step,record,now);
  // An external send must NEVER execute inside a Mongo transaction/retry callback.
  const delivery=await c.sender.send({email:c.email,purpose:PURPOSE,otp,expiresAt:record.expiresAt}).catch(()=>({status:'unknown'}));
  if(!await repo.settle(a,org,record.challengeId,delivery.status))fail('TEST_NOT_CONFIRMED');
  return delivery.status==='accepted'?{state:'awaiting_code',expiresAt:record.expiresAt,attemptsRemaining:MAX_ATTEMPTS}:{state:'failed',category:delivery.status==='test_quota_exhausted'?'daily_limit':delivery.status==='configuration_error'?'provider_configuration':delivery.status==='throttled'?'provider_throttled':'delivery_unconfirmed'};
 }
 async function verify(a,org,body){
  const c=get(a,org);if(!exact(body,['code'])||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))fail('INVALID_INPUT');
  const now=clock(),ok=await repo.verify(a,org,now,r=>matchesEmailChallenge(c.key,scope(a,org,c.email),r,body.code,now));
  if(!ok)fail('EMAIL_CODE_INVALID');return {state:'verified'};
 }
 return {status,start,verify};
}
module.exports={createControlledEmailTestService};
