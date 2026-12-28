'use strict';
const {hasEdgePreviewEnv}=require('./production-reservation');
const {normalizeStaffEmail,syntheticKey}=require('../identity/policy');
const ENDPOINT='https://api.brevo.com/v3/smtp/email';
const ENV_NAMES=Object.freeze(['GRS_PILOT_EMAIL_MODE','GRS_PILOT_BREVO_API_KEY','GRS_PILOT_BREVO_SENDER','GRS_PILOT_BREVO_VERIFIED_DOMAIN','GRS_PILOT_BREVO_APPROVED_RECIPIENT','GRS_PILOT_BREVO_ENDPOINT']);
const configError=()=>{throw Error('Pilot email configuration refused');};
const keyOK=v=>typeof v==='string'&&v.length>=20&&v.length<=256&&/^[\x21-\x7e]+$/.test(v);
const domainOf=v=>v.split('@')[1];
function approvedAddress(v){
 if(typeof v!=='string'||normalizeStaffEmail(v)!==v)return false;
 const domain=domainOf(v);
 return !/(?:^|\.)(?:invalid|test|example|localhost|local|internal)$/.test(domain)&&!/(?:^|\.)example\.(?:com|net|org)$/.test(domain);
}
// Environment values are inspected only by offline preflight currently.
// No live mode, arbitrary endpoint or address list is accepted.
function readPilotEmailConfig(env=process.env){
 if(!env||typeof env!=='object'||hasEdgePreviewEnv(env))configError();
 if(Object.keys(env).some(k=>k.startsWith('GRS_BREVO_')))configError();
 const mode=env.GRS_PILOT_EMAIL_MODE??'off';
 if(mode==='off'){
  if(ENV_NAMES.slice(1).some(k=>env[k]!==undefined))configError();
  return Object.freeze({mode:'off'});
 }
 if(mode!=='sandbox'||!keyOK(env.GRS_PILOT_BREVO_API_KEY)||!approvedAddress(env.GRS_PILOT_BREVO_SENDER)||!approvedAddress(env.GRS_PILOT_BREVO_APPROVED_RECIPIENT)||
   env.GRS_PILOT_BREVO_VERIFIED_DOMAIN!==domainOf(env.GRS_PILOT_BREVO_SENDER)||env.GRS_PILOT_BREVO_ENDPOINT!==ENDPOINT)configError();
 return Object.freeze({mode,apiKey:env.GRS_PILOT_BREVO_API_KEY,sender:env.GRS_PILOT_BREVO_SENDER,recipient:env.GRS_PILOT_BREVO_APPROVED_RECIPIENT,verifiedDomain:env.GRS_PILOT_BREVO_VERIFIED_DOMAIN,endpoint:ENDPOINT});
}
// Separate synthetic input contract: never accepted as an environment mode.
// Only the disposable adapter may use reserved .invalid addresses.
function rehearsalEmailConfig({apiKey,sender,recipient}={}){
 if(!keyOK(apiKey)||!syntheticKey(sender)||!syntheticKey(recipient))configError();
 return Object.freeze({mode:'sandbox-rehearsal',apiKey,sender,recipient,verifiedDomain:domainOf(sender),endpoint:ENDPOINT});
}
module.exports={readPilotEmailConfig,rehearsalEmailConfig,ENV_NAMES,ENDPOINT};
