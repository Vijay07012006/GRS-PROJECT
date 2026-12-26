// Exact private canonical account security requests and receipt validation.
// No generic URL, session token exposure, local persistence or automatic retry.
import {opaqueId,syntheticInvitationEmail} from './staffInvitationProtocol.js';
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const password=v=>typeof v==='string'&&v.length>0&&new TextEncoder().encode(v).length<=72&&!v.includes('\u0000');
export const strongPassword=(v,confirm)=>password(v)&&v.length>=16&&!/^\s+$/.test(v)&&v===confirm;
const label=v=>typeof v==='string'&&v.length>=1&&v.length<=60&&v.trim()===v&&Array.from(v).every(ch=>{const n=ch.codePointAt(0);return n>31&&n!==127;});
const rev=v=>Number.isSafeInteger(v)&&v>=0;
const stringToken=v=>typeof v==='string'&&/^[A-Za-z0-9_-]+$/.test(v)&&v.length<=1400;
const date=v=>typeof v==='string'&&Number.isFinite(Date.parse(v));
const proof=v=>password(v.currentPassword)&&code(v.authenticatorCode);
const passkeyProof=v=>password(v.password)&&code(v.authenticatorCode);
const response=v=>v&&typeof v==='object'&&!Array.isArray(v)&&stringToken(v.id)&&v.rawId===v.id&&v.type==='public-key'&&v.response&&typeof v.response==='object'&&Object.keys(v).every(k=>['id','rawId','type','response','clientExtensionResults','authenticatorAttachment'].includes(k));
const contracts=Object.freeze({
 'passkey-list':['GET','/api/pilot/passkeys/list',[],()=>true],
 'passkey-register-options':['POST','/api/pilot/passkeys/register/options',['password','authenticatorCode','label'],v=>passkeyProof(v)&&label(v.label)],
 'passkey-register-verify':['POST','/api/pilot/passkeys/register/verify',['response'],v=>response(v.response)],
 'passkey-login-options':['POST','/api/pilot/passkeys/login/options',['email'],v=>syntheticInvitationEmail(v.email)],
 'passkey-login-verify':['POST','/api/pilot/passkeys/login/verify',['email','response'],v=>syntheticInvitationEmail(v.email)&&response(v.response)],
 'passkey-revoke':['POST','/api/pilot/passkeys/revoke',['credentialId','password','authenticatorCode'],v=>stringToken(v.credentialId)&&passkeyProof(v)],
 'email-start':['POST','/api/pilot/security/email/start',['newEmail','currentPassword','authenticatorCode'],v=>syntheticInvitationEmail(v.newEmail)&&proof(v)],
 'email-verify':['POST','/api/pilot/security/email/verify',['requestId','side','code'],v=>opaqueId(v.requestId)&&['old','new'].includes(v.side)&&code(v.code)],
 'email-status':['POST','/api/pilot/security/email/status',['requestId'],v=>opaqueId(v.requestId)],
 'email-revoke':['POST','/api/pilot/security/email/revoke',['requestId','expectedRevision'],v=>opaqueId(v.requestId)&&rev(v.expectedRevision)],
 'email-commit':['POST','/api/pilot/security/email/commit',['requestId','expectedRevision','currentPassword','authenticatorCode'],v=>opaqueId(v.requestId)&&rev(v.expectedRevision)&&proof(v)],
 'password-change':['POST','/api/pilot/security/password/change',['currentPassword','newPassword','authenticatorCode'],v=>proof(v)&&strongPassword(v.newPassword,v.newPassword)&&v.newPassword!==v.currentPassword],
 'recovery-policy':['GET','/api/pilot/security/recovery-policy',[],()=>true]
});
const errors=Object.freeze({INVALID_INPUT:'Check the exact required fields and use a fresh authenticator code.',AUTH_UNAVAILABLE:'The operation was not confirmed. Check your private proof, current session or request expiry.',REQUEST_REFUSED:'The private security request was refused.',THROTTLED:'Too many attempts. Wait before requesting another action.',REQUEST_UNAVAILABLE:'The outcome could not be confirmed. Do not automatically retry a security action.'});
export function securityError(c){const code=Object.hasOwn(errors,c)?c:'REQUEST_UNAVAILABLE';return Object.assign(Error(errors[code]),{code});}
export function securityRequest(action,fields={}){
 const contract=Object.hasOwn(contracts,action)&&contracts[action];
 if(!contract||!exact(fields,contract[2])||!contract[3](fields))throw securityError('INVALID_INPUT');
 return {method:contract[0],path:contract[1],...(contract[0]==='POST'?{body:{...fields}}:{})};
}
export const publicSecurityAction=action=>['passkey-login-options','passkey-login-verify'].includes(action);
export const endsSecuritySession=action=>['passkey-revoke','email-commit','password-change'].includes(action);
const item=v=>exact(v,['credentialId','label','createdAt','lastUsedAt'])&&stringToken(v.credentialId)&&label(v.label)&&date(v.createdAt)&&(v.lastUsedAt===null||date(v.lastUsedAt));
const emailStates=['prepared','awaiting_codes','verified','changed','locked','delivery_failed','revoked','expired'];
export function securityReceipt(action,fields,value){
 if(action==='passkey-list'){
  if(!exact(value,['items'])||!Array.isArray(value.items)||value.items.length>8||!value.items.every(item)||new Set(value.items.map(x=>x.credentialId)).size!==value.items.length)throw securityError();
 }else if(action==='passkey-register-options'||action==='passkey-login-options'){
  if(!exact(value,['options'])||!value.options||typeof value.options!=='object'||Array.isArray(value.options)||typeof value.options.challenge!=='string')throw securityError();
 }else if(action==='passkey-register-verify'){
  if(!exact(value,['item'])||!item(value.item)||value.item.credentialId!==fields.response.id)throw securityError();
 }else if(action==='passkey-login-verify'){
  if(!exact(value,['status','expiresAt'])||value.status!=='authenticated'||!date(value.expiresAt))throw securityError();
 }else if(action==='passkey-revoke'){
  if(!exact(value,['status'])||value.status!=='revoked')throw securityError();
 }else if(action==='password-change'){
  if(!exact(value,['status'])||value.status!=='changed')throw securityError();
 }else if(action==='email-commit'){
  if(!exact(value,['status','requestId','revision'])||value.status!=='changed'||value.requestId!==fields.requestId||value.revision!==fields.expectedRevision+1)throw securityError();
 }else if(['email-start','email-verify','email-status','email-revoke'].includes(action)){
  if(!exact(value,['requestId','state','revision','expiresAt','oldVerified','newVerified'])||!opaqueId(value.requestId)||!emailStates.includes(value.state)||!rev(value.revision)||!date(value.expiresAt)||typeof value.oldVerified!=='boolean'||typeof value.newVerified!=='boolean'||fields.requestId!==undefined&&value.requestId!==fields.requestId)throw securityError();
  if(action==='email-start'&&(value.state!=='awaiting_codes'||value.oldVerified||value.newVerified)||action==='email-revoke'&&(value.state!=='revoked'||value.revision!==fields.expectedRevision+1)||value.state==='verified'&&(!value.oldVerified||!value.newVerified))throw securityError();
 }else if(action==='recovery-policy'){
  if(!exact(value,['status','automaticRecovery','reason'])||value.status!=='manual_review_required'||value.automaticRecovery!==false||value.reason!=='INDEPENDENT_IDENTITY_AND_SECURITY_REVIEW_REQUIRED')throw securityError();
 }else throw securityError();
 return value;
}
