// The current canonical invitation HTTP contract is disposable/loopback only.
// No default fetch, storage, session, provider, or runtime route is supplied.
export const staffInviteRoles=Object.freeze(['Triage','Resolver','Supervisor','Auditor']);
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
export const opaqueId=v=>typeof v==='string'&&/^[a-f0-9]{24}$/.test(v);
const revision=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const proofFields=['currentPassword','authenticatorCode'];
const fieldSets={status:['institutionId','invitationId'],issue:['institutionId','targetEmail','role',...proofFields],verify:['institutionId','invitationId','code',...proofFields],accept:['institutionId','invitationId','expectedRevision',...proofFields],revoke:['institutionId','invitationId','expectedRevision',...proofFields]};
const expectedStates={status:['prepared','awaiting_code','delivery_failed','locked','email_verified','accepted','revoked'],issue:['awaiting_code','delivery_failed'],verify:['email_verified'],accept:['accepted'],revoke:['revoked']};
const messages=Object.freeze({
 INVALID_INPUT:'Review the required fields and enter a fresh authenticator code.',
 AUTH_PROOF_FAILED:'The current credentials could not be confirmed. Use a fresh authenticator code.',
 AUTHENTICATION_FAILED:'Your sign-in could not be confirmed.',
 FORBIDDEN:'Your current school or account authority does not permit this operation.',
 INVITE_UNAVAILABLE:'This invitation is unavailable, expired, already used, or changed. Obtain current information from the authorized school operator.',
 EMAIL_CODE_INVALID:'The email code could not be verified. Do not request repeated codes; check the invitation and remaining validity.',
 UNAUTHORIZED:'Sign in again before continuing.',
 CSRF_REQUIRED:'The session could not be confirmed. Sign in again.',
 RATE_LIMITED:'Too many requests. Wait before trying again.',
 AUTH_UNAVAILABLE:'The server could not confirm this invitation, proof or current authority. Refresh the exact invitation status before any renewed action.',
 REQUEST_REFUSED:'The private invitation request was refused.',
 THROTTLED:'Too many attempts. Wait before another request.',
 REQUEST_UNAVAILABLE:'The request could not be confirmed. Do not automatically retry an invitation or verification.'
});
export function invitationErrorMessage(code){return Object.hasOwn(messages,code)?messages[code]:messages.REQUEST_UNAVAILABLE;}
function problem(code){const e=new Error(invitationErrorMessage(code));e.code=Object.hasOwn(messages,code)?code:'REQUEST_UNAVAILABLE';return e;}
const codeOK=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const credentialsOK=b=>typeof b.currentPassword==='string'&&b.currentPassword.length>0&&new TextEncoder().encode(b.currentPassword).length<=72&&!b.currentPassword.includes('\u0000')&&codeOK(b.authenticatorCode);
export function syntheticInvitationEmail(value){
 if(typeof value!=='string'||value.length>254||value!==value.trim().toLowerCase())return false;
 const parts=value.split('@');if(parts.length!==2)return false;
 const [local,domain]=parts;
 return /^[a-z0-9][a-z0-9._+-]{0,63}$/.test(local)&&!local.endsWith('.')&&!local.includes('..')&&domain.length<=189&&domain.endsWith('.invalid')&&domain.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}
export function invitationRequest(action,fields){
 if(!Object.hasOwn(fieldSets,action)||!exact(fields,fieldSets[action])||!opaqueId(fields.institutionId)||action!=='status'&&!credentialsOK(fields))throw problem('INVALID_INPUT');
 if(action==='status'){if(!opaqueId(fields.invitationId))throw problem('INVALID_INPUT');return {method:'GET',path:'/api/fixture/invitations/'+fields.institutionId+'/'+fields.invitationId+'/status'};}
 const body={institutionId:fields.institutionId,currentPassword:fields.currentPassword,authenticatorCode:fields.authenticatorCode};
 let path='/api/fixture/invitations';
 if(action==='issue'){
  if(!syntheticInvitationEmail(fields.targetEmail)||!staffInviteRoles.includes(fields.role))throw problem('INVALID_INPUT');
  Object.assign(body,{targetEmail:fields.targetEmail,role:fields.role});
 }else{
  if(!opaqueId(fields.invitationId))throw problem('INVALID_INPUT');
  path+='/'+fields.invitationId+'/'+action;
  if(action==='verify'){
   if(!codeOK(fields.code))throw problem('INVALID_INPUT');body.code=fields.code;
  }else{
   if(!revision(fields.expectedRevision))throw problem('INVALID_INPUT');body.expectedRevision=fields.expectedRevision;
  }
 }
 return {path,method:'POST',body};
}
export function invitationReceipt(action,fields,value){
 const base=['invitationId','institutionId','role','state','revision','expiresAt'];
 if(action==='accept')base.push('membershipId');
 if(action==='status')base.push('mailboxExpiresAt','mailboxCodeUsable','invitationExpired');
 if(!Object.hasOwn(expectedStates,action)||!exact(value,base)||!opaqueId(value.invitationId)||value.institutionId!==fields.institutionId||!staffInviteRoles.includes(value.role)||!expectedStates[action].includes(value.state)||!revision(value.revision)||typeof value.expiresAt!=='string'||!Number.isFinite(Date.parse(value.expiresAt)))throw problem('REQUEST_UNAVAILABLE');
 if(action==='status'&&(!(value.mailboxExpiresAt===null||typeof value.mailboxExpiresAt==='string'&&Number.isFinite(Date.parse(value.mailboxExpiresAt)))||typeof value.mailboxCodeUsable!=='boolean'||typeof value.invitationExpired!=='boolean'||value.mailboxCodeUsable&&(value.state!=='awaiting_code'||value.mailboxExpiresAt===null||value.invitationExpired)))throw problem('REQUEST_UNAVAILABLE');
 if(action==='issue'&&value.role!==fields.role)throw problem('REQUEST_UNAVAILABLE');
 if(action!=='issue'&&value.invitationId!==fields.invitationId)throw problem('REQUEST_UNAVAILABLE');
 if((action==='accept'||action==='revoke')&&value.revision!==fields.expectedRevision+1)throw problem('REQUEST_UNAVAILABLE');
 if(action==='accept'&&!opaqueId(value.membershipId))throw problem('REQUEST_UNAVAILABLE');
 return Object.freeze({...value});
}
// Transport must be independently supplied by an authenticated, exact
// loopback fixture shell. It alone owns the session/CSRF header and abort
// handling. Never pass credentials or CSRF to logs or browser storage.
export async function performInvitationAction(transport,action,fields,signal){
 if(typeof transport!=='function'||signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 const request=invitationRequest(action,fields);
 let response,value;
 try{response=await transport(request,{signal});value=await response.json();}
 catch{throw problem('REQUEST_UNAVAILABLE');}
 if(signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 if(response?.ok!==true)throw problem(exact(value,['error'])?value.error:'REQUEST_UNAVAILABLE');
 return invitationReceipt(action,fields,value);
}
