// Account-security changes are always tied to a verified session identity.
const bcrypt=require('bcrypt');
const {id,exact,fail,strongPassword,syntheticKey,safeName}=require('./policy');
const {mfaKey,studentMfaKey,requiresMfa,requiresStudentMfa,decryptSecret,matchedStep}=require('./mfa-crypto');
const validVersion=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const validDate=v=>v instanceof Date&&Number.isFinite(v.valueOf());
const validOld=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=72&&!v.includes('\u0000');
const kinds=new Set(['password_changed','passkey_registered','passkey_removed','passkey_login']);
function createAccountSecurityService(repo,{clock=()=>new Date(),keyProvider=role=>role==='Student'?studentMfaKey():mfaKey(),required=role=>role==='Student'?requiresStudentMfa():requiresMfa(),passwords=bcrypt}={}){
 function actor(auth){if(!auth||!id(auth.id)||!['Admin','Student'].includes(auth.role)||!validVersion(auth.sessionVersion))fail('SESSION_CHANGED');return auth;}
 function verify(a,row,at){
  if(!row||String(row._id)!==a.id||row.disabled===true||row.sessionVersion!==a.sessionVersion||!syntheticKey(row.loginKey)||row.email!==row.loginKey)fail('SESSION_CHANGED');
  if(a.role==='Student'&&(!id(String(row.collageId??''))||!validDate(row.verifiedEnrollmentAt)||row.verifiedEnrollmentAt>at))fail('SESSION_CHANGED');
  return row;
 }
 async function status(auth){
  const a=actor(auth),at=clock(),row=verify(a,await repo.read(a,false),at);
  const mfaEnabled=row.mfaEnabled===true,mfaRequired=required(a.role)===true;
  const events=Array.isArray(row.accountSecurityEvents)?row.accountSecurityEvents.filter(e=>e&&kinds.has(e.kind)&&validDate(e.at)).map(e=>({kind:e.kind,at:e.at})):[];
  if(repo.activity){const previous=await repo.activity(a);for(const e of previous)if(['login','logout'].includes(e?.kind)&&validDate(e.at))events.push({kind:e.kind,at:e.at});}
  if(mfaEnabled&&validDate(row.mfaEnabledAt))events.push({kind:'mfa_enrolled',at:row.mfaEnabledAt});
  return {name:safeName(row.name)?row.name:(a.role==='Admin'?'Staff':'Student'),email:row.email,role:a.role,mfaEnabled,mfaRequired,canChangePassword:mfaEnabled,sessionPolicy:'all_sessions_revoked_on_password_change',securityEvents:events.sort((x,y)=>y.at-x.at).slice(0,20)};
 }
 async function changePassword(auth,body){
  const a=actor(auth);
  if(!exact(body,['currentPassword','newPassword','code'])||!validOld(body.currentPassword)||!strongPassword(body.newPassword)||body.currentPassword===body.newPassword||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))fail('INVALID_INPUT');
  const at=clock(),row=verify(a,await repo.read(a,true),at);
  if(row.mfaEnabled!==true||typeof row.mfaCipher!=='string'||!Number.isSafeInteger(row.mfaLastStep)||row.mfaLastStep< -1)fail('ACCOUNT_VERIFICATION_FAILED');
  if(typeof row.password!=='string'||!row.password)fail('ACCOUNT_SECURITY_UNAVAILABLE');
  const material=keyProvider(a.role);if(!Buffer.isBuffer(material)||material.length!==32)fail('ACCOUNT_SECURITY_UNAVAILABLE');
  let secret,step;
  try{secret=decryptSecret(row.mfaCipher,material,a.id,a.role==='Student'?String(row.collageId):undefined);step=matchedStep(secret,body.code,at.valueOf(),row.mfaLastStep);}catch{fail('ACCOUNT_SECURITY_UNAVAILABLE');}finally{secret?.fill(0);}
  if(step===null||!await passwords.compare(body.currentPassword,row.password))fail('ACCOUNT_VERIFICATION_FAILED');
  // Bcrypt compares the exact previous credential as well as the new password
  // to reject same-password and UTF-8 equivalent password changes.
  if(await passwords.compare(body.newPassword,row.password))fail('INVALID_INPUT');
  const password=await passwords.hash(body.newPassword,12);
  // CAS fences a password change against logout, enrollment/revocation,
  // concurrent password changes, and already-consumed authenticator steps.
  if(!await repo.change(a,row,password,step,at))fail('SESSION_CHANGED');
  return {status:'password_changed',reauthenticate:true};
 }
 return {status,changePassword};
}
module.exports={createAccountSecurityService};
