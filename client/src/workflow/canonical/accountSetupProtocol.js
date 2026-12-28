// Exact private canonical nonowner account provisioning API; no default fetch,
// route registration, provider, session issuance or role grant.
import {opaqueId,syntheticInvitationEmail} from './staffInvitationProtocol.js';
const root='/api/pilot/account',TTL=300000;
const purposes=Object.freeze(['staff-account','student-account']);
const exact=(v,fields)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k));
const millis=v=>Number.isSafeInteger(v)&&v>=0;
const codeOK=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
const signOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{85}[AQgw]$/.test(v);
const passwordOK=v=>typeof v==='string'&&v.length>=16&&new TextEncoder().encode(v).length<=72&&!/^\s+$/.test(v)&&!v.includes('\u0000');
const fields={prepare:['approval'],verify:['code'],complete:['password','authenticatorCode'],revoke:[]};
const errors=Object.freeze({
 INVALID_INPUT:'Review the exact signed approval or the required private proof.',
 AUTH_UNAVAILABLE:'The setup action could not be confirmed. The receipt, mailbox proof or authenticator may have expired, changed or been refused.',
 REQUEST_REFUSED:'The private setup request was refused.',
 THROTTLED:'Too many attempts. Wait and obtain guidance from the school operator rather than repeatedly requesting codes.',
 REQUEST_UNAVAILABLE:'The outcome could not be confirmed. Do not automatically retry a setup or delivery request.'
});
export const accountSetupError=code=>Object.hasOwn(errors,code)?errors[code]:errors.REQUEST_UNAVAILABLE;
const problem=code=>{const error=new Error(accountSetupError(code));error.code=Object.hasOwn(errors,code)?code:'REQUEST_UNAVAILABLE';return error;};
export const accountPasswordValid=(password,confirmation)=>passwordOK(password)&&password===confirmation;
export function validSetupKey(value){return typeof value==='string'&&/^[A-Z2-7]{32}$/.test(value);}
export function accountApproval(value){
 if(!exact(value,['payload','signature'])||!signOK(value.signature))throw problem('INVALID_INPUT');
 const p=value.payload;
 if(!exact(p,['purpose','institutionId','email','approvalId','issuedAt','expiresAt'])||!purposes.includes(p.purpose)||!opaqueId(p.institutionId)||!syntheticInvitationEmail(p.email)||!tokenOK(p.approvalId)||!millis(p.issuedAt)||!millis(p.expiresAt)||p.expiresAt-p.issuedAt!==TTL)throw problem('INVALID_INPUT');
 // Structural check only: actual per-school registry signer, signature,
 // approval ID uniqueness and time/authority are independently server-verified.
 return value;
}
export function parseAccountApproval(raw){
 if(typeof raw!=='string'||raw.length<1||raw.length>4096)throw problem('INVALID_INPUT');
 let value;try{value=JSON.parse(raw);}catch{throw problem('INVALID_INPUT');}
 return accountApproval(value);
}
export function accountSetupRequest(action,input){
 if(!Object.hasOwn(fields,action)||!exact(input,fields[action]))throw problem('INVALID_INPUT');
 if(action==='prepare')accountApproval(input.approval);
 if(action==='verify'&&!codeOK(input.code))throw problem('INVALID_INPUT');
 if(action==='complete'&&(!passwordOK(input.password)||!codeOK(input.authenticatorCode)))throw problem('INVALID_INPUT');
 return {method:'POST',path:root+'/'+action,body:{...input}};
}
export function accountSetupReceipt(action,input,value,expected){
 if(action==='prepare'){
  if(!exact(value,['state','expiresAt'])||value.state!=='awaiting_code'||typeof value.expiresAt!=='string'||Date.parse(value.expiresAt)!==input.approval.payload.expiresAt)throw problem('REQUEST_UNAVAILABLE');
 }else if(action==='verify'){
  if(!value||!['awaiting_code','locked','verified'].includes(value.state)||!Number.isSafeInteger(value.attemptsRemaining)||value.attemptsRemaining<0||value.attemptsRemaining>5)throw problem('REQUEST_UNAVAILABLE');
  const verified=value.state==='verified',keys=['state','attemptsRemaining',...(verified?['setupKey']:[])];
  if(!exact(value,keys)||verified&&!validSetupKey(value.setupKey)||value.state==='awaiting_code'&&(value.attemptsRemaining<1||value.attemptsRemaining>4)||value.state!=='awaiting_code'&&value.attemptsRemaining!==0)throw problem('REQUEST_UNAVAILABLE');
 }else if(action==='complete'){
  if(!exact(value,['status','identityId','institutionId','purpose'])||value.status!=='created'||!opaqueId(value.identityId)||!opaqueId(value.institutionId)||!purposes.includes(value.purpose)||!expected||value.institutionId!==expected.institutionId||value.purpose!==expected.purpose)throw problem('REQUEST_UNAVAILABLE');
 }else if(action==='revoke'){
  if(!exact(value,['status'])||value.status!=='revoked')throw problem('REQUEST_UNAVAILABLE');
 }else throw problem('REQUEST_UNAVAILABLE');
 return Object.freeze({...value});
}
export async function performAccountSetup(transport,action,fields,{signal,expected}={}){
 if(typeof transport!=='function'||signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 const request=accountSetupRequest(action,fields);let response,value;
 try{response=await transport(request,{signal});value=await response.json();}catch{throw problem('REQUEST_UNAVAILABLE');}
 if(signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 if(response?.ok!==true)throw problem(exact(value,['error'])?value.error:'REQUEST_UNAVAILABLE');
 return accountSetupReceipt(action,fields,value,expected);
}
