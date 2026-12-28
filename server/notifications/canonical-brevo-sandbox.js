'use strict';
const {readPilotEmailConfig,rehearsalEmailConfig,ENDPOINT}=require('../config/production-email-config');
const REHEARSAL=new WeakSet(),PURPOSE='mailbox-owner-possession',TIMEOUT=10000;
function adapter(config,{fetchImpl,reserveAttempt,clock=Date.now,timeoutMs=TIMEOUT}={}){
 // No default global fetch, no live configuration and no hidden network path.
 // The explicit transport and durable attempt reservation are future runtime
 // dependencies; reservation must atomically claim each ID and quota once.
 if(!['sandbox','sandbox-rehearsal'].includes(config.mode)||typeof fetchImpl!=='function'||config.mode==='sandbox-rehearsal'&&fetchImpl===globalThis.fetch||typeof reserveAttempt!=='function'||typeof clock!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<10||timeoutMs>TIMEOUT||config.mode==='sandbox'&&timeoutMs!==TIMEOUT)throw Error('Pilot sandbox transport unavailable');
 const delivery=Object.freeze({async send(message){
  const now=clock();
  if(!message||message.email!==config.recipient||message.purpose!==PURPOSE||typeof message.otp!=='string'||!/^\d{6}$/.test(message.otp)||
    typeof message.requestId!=='string'||!/^[a-f0-9]{48}$/.test(message.requestId)||!Number.isSafeInteger(message.expiresAt)||!Number.isSafeInteger(now)||message.expiresAt-now<30000||message.expiresAt-now>300000)return {status:'rejected'};
  try{if(await reserveAttempt(Object.freeze({requestId:message.requestId,purpose:PURPOSE,day:new Date(now).toISOString().slice(0,10)}))!==true)return {status:'duplicate_or_quota'};}
  catch{return {status:'quota_unavailable'};}
  const controller=new AbortController();let timer;
  try{
   const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('Sandbox timeout'));},timeoutMs);});
   const request=Promise.resolve().then(()=>fetchImpl(ENDPOINT,{method:'POST',redirect:'error',signal:controller.signal,
    headers:{accept:'application/json','api-key':config.apiKey,'content-type':'application/json'},
    body:JSON.stringify({sender:{email:config.sender,name:'GRS Notifications'},to:[{email:config.recipient}],subject:'Verify your GRS owner mailbox',
      textContent:'Your private GRS owner mailbox verification code is '+message.otp+'. This code expires shortly and does not grant institution authority. Never share it.',
      tags:['grs-pilot-owner-mailbox-sandbox'],headers:{'X-Sib-Sandbox':'drop'}})}));
   const response=await Promise.race([request,deadline]);
   // Never inspect, return or log response bodies, recipient or provider ID.
   if(response?.status===201)return {status:'sandbox_validated'};
   if(response?.status===429)return {status:'throttled'};
   if([401,403].includes(response?.status))return {status:'configuration_error'};
   if(Number.isInteger(response?.status)&&response.status>=400&&response.status<500)return {status:'rejected'};
   return {status:'unknown'};
  }catch{return {status:'unknown'};}finally{clearTimeout(timer);}
 }});
 if(config.mode==='sandbox-rehearsal')REHEARSAL.add(delivery);
 return delivery;
}
function createPilotBrevoSandbox(env,dependencies){return adapter(readPilotEmailConfig(env),dependencies);}
function createPilotBrevoRehearsal(config,dependencies){return adapter(rehearsalEmailConfig(config),dependencies);}
const isPilotBrevoRehearsal=value=>REHEARSAL.has(value);
module.exports={createPilotBrevoSandbox,createPilotBrevoRehearsal,isPilotBrevoRehearsal};
