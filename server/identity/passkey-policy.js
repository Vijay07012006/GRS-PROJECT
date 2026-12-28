const {createHash,randomBytes}=require('node:crypto');
const {id,syntheticKey,normalizeStaffEmail,exact,fail}=require('./policy');
const {workflowEnabled}=require('../workflow/feature');
const {hostedStagingConfig}=require('../config/hosted-staging');
const TTL=5*60*1000,MAX_CREDENTIALS=8,MAX_LOGIN_CHALLENGES=5;
const roleOK=role=>role==='Admin'||role==='Student';
const versionOK=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const timeOK=v=>v instanceof Date&&Number.isFinite(v.valueOf());
const countOK=v=>Number.isSafeInteger(v)&&v>=0&&v<=4294967295;
const digest=v=>createHash('sha256').update(v,'ascii').digest('hex');
const random=()=>randomBytes(32).toString('base64url');
function url64(v,min,max){
 if(typeof v!=='string'||v.length<min||v.length>max||!/^[A-Za-z0-9_-]+$/.test(v))return false;
 try{return Buffer.from(v,'base64url').toString('base64url')===v;}catch{return false;}
}
const challengeOK=v=>url64(v,43,43);
function rpConfig(env=process.env){
 if(!workflowEnabled(env))fail('PASSKEY_UNAVAILABLE');
 try{
  const u=new URL(env.FRONTEND_URL);
  if(u.origin!==env.FRONTEND_URL||u.username||u.password)fail('PASSKEY_UNAVAILABLE');
  if(env.GRS_HOSTED_STAGING_ENABLED==='true'){
   if(hostedStagingConfig(env).origin!==u.origin||u.protocol!=='https:')fail('PASSKEY_UNAVAILABLE');
  }else if(!['development','test'].includes(env.NODE_ENV)||u.protocol!=='http:'||u.hostname!=='localhost')fail('PASSKEY_UNAVAILABLE');
  return {origin:u.origin,rpID:u.hostname};
 }catch{fail('PASSKEY_UNAVAILABLE');}
}
const actor=auth=>{if(!auth||!id(auth.id)||!roleOK(auth.role)||!versionOK(auth.sessionVersion))fail('PASSKEY_SESSION_CHANGED');return auth;};
const validOld=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=72&&!v.includes('\u0000');
const labelOK=v=>typeof v==='string'&&v===v.trim()&&v.length>=1&&v.length<=60&&!/[\u0000-\u001f\u007f]/u.test(v);
const codeOK=v=>typeof v==='string'&&/^\d{6}$/.test(v);
function loginInput(body,verify=false){
 if(!exact(body,verify?['email','role','response']:['email','role'])||!roleOK(body.role)||typeof body.email!=='string'||body.email.length>254)fail('PASSKEY_INPUT');
 const normalized=normalizeStaffEmail(body.email);
 // Uniform options even for invalid/non-synthetic mailboxes.
 return {role:body.role,email:syntheticKey(normalized)?normalized:null};
}
function credentialResponse(response,registration){
 if(!response||typeof response!=='object'||Array.isArray(response)||!url64(response.id,2,1400)||response.rawId!==response.id||response.type!=='public-key'||!response.response||typeof response.response!=='object'||Array.isArray(response.response)||!url64(response.response.clientDataJSON,2,8192))fail('PASSKEY_INVALID');
 if(registration?!url64(response.response.attestationObject,2,40000):(!url64(response.response.authenticatorData,2,8192)||!url64(response.response.signature,2,4096)||!challengeOK(response.response.userHandle)))fail('PASSKEY_INVALID');
 let client;
 try{client=JSON.parse(Buffer.from(response.response.clientDataJSON,'base64url').toString('utf8'));}catch{fail('PASSKEY_INVALID');}
 if(!client||!challengeOK(client.challenge)||client.type!==(registration?'webauthn.create':'webauthn.get')||client.crossOrigin===true||Object.hasOwn(client,'topOrigin'))fail('PASSKEY_INVALID');
 return {challenge:client.challenge};
}
function credentials(row){
 if(row.passkeys===undefined||row.passkeys===null)return [];
 if(!Array.isArray(row.passkeys)||row.passkeys.length>MAX_CREDENTIALS)fail('PASSKEY_UNAVAILABLE');
 const seen=new Set();for(const c of row.passkeys){
  if(!c||!url64(c.id,2,1400)||seen.has(c.id)||!url64(c.publicKey,2,2048)||!countOK(c.counter)||!['singleDevice','multiDevice'].includes(c.deviceType)||typeof c.backedUp!=='boolean'||(c.deviceType==='singleDevice'&&c.backedUp)||!labelOK(c.label)||typeof c.rpID!=='string'||!timeOK(c.createdAt)||(c.lastUsedAt!==null&&c.lastUsedAt!==undefined&&!timeOK(c.lastUsedAt)))fail('PASSKEY_UNAVAILABLE');seen.add(c.id);
 }
 return row.passkeys;
}
const dto=c=>({id:c.id,label:c.label,createdAt:c.createdAt,lastUsedAt:c.lastUsedAt??null});
function validAccount(row,role,at,a){
 if(!row||!id(String(row._id??''))||!versionOK(row.sessionVersion)||row.disabled===true||row.mfaEnabled!==true||!syntheticKey(row.loginKey)||row.email!==row.loginKey||typeof row.mfaCipher!=='string'||!Number.isSafeInteger(row.mfaLastStep)||row.mfaLastStep< -1)return false;
 if(a&&(String(row._id)!==a.id||a.role!==role||row.sessionVersion!==a.sessionVersion))return false;
 if(role==='Student'&&(!id(String(row.collageId??''))||!id(String(row.departmentId??''))||!timeOK(row.verifiedEnrollmentAt)||row.verifiedEnrollmentAt>at))return false;
 return true;
}
module.exports={TTL,MAX_CREDENTIALS,MAX_LOGIN_CHALLENGES,roleOK,versionOK,timeOK,countOK,digest,random,url64,challengeOK,rpConfig,actor,validOld,labelOK,codeOK,loginInput,credentialResponse,credentials,dto,validAccount};
