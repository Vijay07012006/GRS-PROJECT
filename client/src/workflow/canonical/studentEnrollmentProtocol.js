// Exact private canonical pilot membership HTTP contract. No default fetch,
// public route, session or provider. The reviewed shell supplies transport.
import {opaqueId,syntheticInvitationEmail} from './staffInvitationProtocol.js';
const prefix='/api/pilot/memberships';
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const integer=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const codeOK=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const proof=['currentPassword','authenticatorCode'],scope=['institutionId','departmentId'],pending=[...scope,'pendingId'];
const fieldsByAction={begin:[...scope,...proof],verify:[...pending,'code',...proof],status:pending,review:[...pending,'expectedRevision','eligibility',...proof],activate:[...pending,'expectedRevision','eligibility',...proof],context:scope};
export const enrollmentStates=Object.freeze(['prepared','awaiting_code','delivery_failed','email_verified','locked','review_approved','review_denied','enrollment_activated']);
const statesByAction={begin:['awaiting_code','delivery_failed'],verify:['email_verified'],status:enrollmentStates,review:['review_approved','review_denied'],activate:['enrollment_activated']};
const payloadKeys=['institutionId','departmentId','pendingId','identityId','email','emailRevision','sessionVersion','expectedRevision','decision','reason','issuedAt','expiresAt'];
const errorMessages=Object.freeze({
 INVALID_INPUT:'Review the required fields, exact pending reference and fresh account proof.',
 AUTH_UNAVAILABLE:'The action or current authority could not be confirmed. It may have expired or changed. Refresh the pending status before attempting another action.',
 REQUEST_REFUSED:'The request was not confirmed. Refresh the current status before trying again.',
 THROTTLED:'Too many requests. Wait before trying again; do not repeatedly request email codes.',
 REQUEST_UNAVAILABLE:'The result could not be confirmed. Do not automatically retry a delivery, review or activation.'
});
export const enrollmentErrorMessage=code=>Object.hasOwn(errorMessages,code)?errorMessages[code]:errorMessages.REQUEST_UNAVAILABLE;
const problem=code=>{const error=new Error(enrollmentErrorMessage(code));error.code=Object.hasOwn(errorMessages,code)?code:'REQUEST_UNAVAILABLE';return error;};
const credentialOK=b=>typeof b.currentPassword==='string'&&b.currentPassword.length>0&&new TextEncoder().encode(b.currentPassword).length<=72&&!b.currentPassword.includes('\u0000')&&codeOK(b.authenticatorCode);
const decisionOK=(decision,reason)=>decision==='approve'&&reason==='enrollment_verified'||decision==='deny'&&['enrollment_unconfirmed','duplicate_application','ineligible'].includes(reason);
export function validateEnrollmentEligibility(action,fields,value){
 if(!['review','activate'].includes(action)||!integer(fields?.expectedRevision)||!exact(value,['payload','signature'])||typeof value.signature!=='string'||!/^[A-Za-z0-9_-]{85}[AQgw]$/.test(value.signature))throw problem('INVALID_INPUT');
 const p=value.payload,reviewRevision=action==='activate'?fields.expectedRevision-1:fields.expectedRevision;
 if(!exact(p,payloadKeys)||!['institutionId','departmentId','pendingId','identityId'].every(k=>opaqueId(p[k]))||scope.some(k=>p[k]!==fields[k])||p.pendingId!==fields.pendingId||
 !syntheticInvitationEmail(p.email)||!['emailRevision','sessionVersion','expectedRevision','issuedAt','expiresAt'].every(k=>integer(p[k]))||p.expectedRevision!==reviewRevision||reviewRevision<1||
 !decisionOK(p.decision,p.reason)||p.expiresAt-p.issuedAt!==86400000||action==='activate'&&p.decision!=='approve')throw problem('INVALID_INPUT');
 // Structural/binding validation only. The server verifies the Ed25519
 // signature, issuer independence, validity window and persisted proof.
 return value;
}
export function parseEnrollmentEligibility(raw){
 if(typeof raw!=='string'||raw.length<1||raw.length>8192)throw problem('INVALID_INPUT');
 try{return JSON.parse(raw);}catch{throw problem('INVALID_INPUT');}
}
export function enrollmentRequest(action,fields){
 if(!Object.hasOwn(fieldsByAction,action)||!exact(fields,fieldsByAction[action])||!scope.every(k=>opaqueId(fields[k]))||fieldsByAction[action].includes('pendingId')&&!opaqueId(fields.pendingId))throw problem('INVALID_INPUT');
 if(action==='status')return {method:'GET',path:prefix+'/student/status/'+fields.institutionId+'/'+fields.departmentId+'/'+fields.pendingId};
 if(action==='context')return {method:'GET',path:prefix+'/context/'+fields.institutionId+'/student'};
 if(!credentialOK(fields))throw problem('INVALID_INPUT');
 if(action==='verify'&&!codeOK(fields.code))throw problem('INVALID_INPUT');
 if(['review','activate'].includes(action))validateEnrollmentEligibility(action,fields,fields.eligibility);
 return {method:'POST',path:prefix+'/student/'+action,body:{...fields}};
}
export function enrollmentReceipt(action,fields,value){
 if(action==='context'){
  const keys=['institutionId','identityId','role','departmentId','enrollmentId','revision'];
  if(!exact(value,keys)||!scope.every(k=>value[k]===fields[k])||value.role!=='Student'||!opaqueId(value.identityId)||!opaqueId(value.enrollmentId)||!integer(value.revision))throw problem('REQUEST_UNAVAILABLE');
  // The shell needs only its own role, scope and stable enrollment reference.
  return Object.freeze({institutionId:value.institutionId,departmentId:value.departmentId,role:value.role,enrollmentId:value.enrollmentId,revision:value.revision});
 }
 const keys=['pendingId',...scope,'state','revision'];if(action==='activate')keys.push('enrollmentId');
 if(!Object.hasOwn(statesByAction,action)||!exact(value,keys)||!scope.every(k=>value[k]===fields[k])||!opaqueId(value.pendingId)||action!=='begin'&&value.pendingId!==fields.pendingId||
 !statesByAction[action].includes(value.state)||!integer(value.revision)||value.state!=='prepared'&&value.revision<1)throw problem('REQUEST_UNAVAILABLE');
 if(['review','activate'].includes(action)&&value.revision!==fields.expectedRevision+1)throw problem('REQUEST_UNAVAILABLE');
 if(action==='review'&&value.state!==(fields.eligibility.payload.decision==='approve'?'review_approved':'review_denied'))throw problem('REQUEST_UNAVAILABLE');
 if(action==='activate'&&!opaqueId(value.enrollmentId))throw problem('REQUEST_UNAVAILABLE');
 return Object.freeze({...value});
}
export async function performEnrollmentAction(transport,action,fields,signal){
 if(typeof transport!=='function'||signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 const request=enrollmentRequest(action,fields);let response,value;
 try{response=await transport(request,{signal});value=await response.json();}catch{throw problem('REQUEST_UNAVAILABLE');}
 if(signal?.aborted)throw problem('REQUEST_UNAVAILABLE');
 if(response?.ok!==true)throw problem(exact(value,['error'])?value.error:'REQUEST_UNAVAILABLE');
 return enrollmentReceipt(action,fields,value);
}
// Keep a receipt only if it is the same application and moves forward.
// Verify permits a revision jump after server-recorded failed code attempts.
export function consistentEnrollmentReceipt(previous,next){
 if(!previous)return true;
 if(!next||pending.some(k=>previous[k]!==next[k])||next.revision<previous.revision)return false;
 if(next.revision===previous.revision)return next.state===previous.state;
 const progress={
  prepared:['prepared','awaiting_code','delivery_failed','email_verified','locked','review_approved','review_denied','enrollment_activated'],
  awaiting_code:['awaiting_code','email_verified','locked','review_approved','review_denied','enrollment_activated'],
  email_verified:['email_verified','review_approved','review_denied','enrollment_activated'],
  review_approved:['review_approved','enrollment_activated'],
  delivery_failed:['delivery_failed'],locked:['locked'],review_denied:['review_denied'],enrollment_activated:['enrollment_activated']
 };
 return Object.hasOwn(progress,previous.state)&&progress[previous.state].includes(next.state);
}
