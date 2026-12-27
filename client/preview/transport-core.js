// Gated preview only. The server owns access, session and authorization; no
// browser persistence, arbitrary URLs, token exports or mutation retries.
import {securityRequest,securityReceipt,securityError,publicSecurityAction,endsSecuritySession} from '../src/workflow/canonical/securityProtocol.js';
import {opaqueId,syntheticInvitationEmail} from '../src/workflow/canonical/staffInvitationProtocol.js';
import {roleReceipt} from './workspace-roles.js';
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
const accountPath=/^\/api\/pilot\/account\/(prepare|verify|complete|revoke)$/;
const membershipPost=/^\/api\/pilot\/memberships\/(?:student\/(?:begin|verify|review|activate)|staff\/(?:issue|verify|accept|revoke-invite))$/;
const membershipGet=/^\/api\/pilot\/memberships\/(?:context\/[a-f0-9]{24}\/(?:student|staff)|student\/status\/[a-f0-9]{24}\/[a-f0-9]{24}\/[a-f0-9]{24}|staff\/status\/[a-f0-9]{24}\/[a-f0-9]{24})$/;
const cases='/api/pilot/grievances/[a-f0-9]{24}/(?:student|staff)/cases';
const caseGet=new RegExp('^'+cases+'(?:\\?limit=25(?:&before=[a-f0-9]{24})?|/[a-f0-9]{24}(?:/audit)?)$');
const casePost=new RegExp('^'+cases+'(?:/[a-f0-9]{24}/transition)?$');
export function cookieState(header,name){if(typeof header!=='string'||header.length>4096)return {present:true,token:null};let found=false,value=null;for(const part of header.split(';')){const raw=part.trim(),i=raw.indexOf('='),key=i<0?raw:raw.slice(0,i).trim();if(key!==name)continue;if(found||i<0||raw.slice(0,i)!==name||!token(raw.slice(i+1)))return {present:true,token:null};found=true;value=raw.slice(i+1);}return {present:found,token:value};}
export function mapStaffRequest(request){if(exact(request,['method','path'])&&request.method==='GET'){const match=typeof request.path==='string'&&request.path.match(/^\/api\/fixture\/invitations\/([a-f0-9]{24})\/([a-f0-9]{24})\/status$/);if(!match)throw Error('Unavailable');return {method:'GET',path:'/api/pilot/memberships/staff/status/'+match[1]+'/'+match[2]};}if(!exact(request,['method','path','body'])||request.method!=='POST')throw Error('Unavailable');const p='/api/fixture/invitations',body=request.body;if(request.path===p&&exact(body,['institutionId','targetEmail','role','currentPassword','authenticatorCode']))return {...request,path:'/api/pilot/memberships/staff/issue'};const match=typeof request.path==='string'&&request.path.match(/^\/api\/fixture\/invitations\/([a-f0-9]{24})\/(verify|accept|revoke)$/);if(!match||!exact(body,['institutionId','currentPassword','authenticatorCode',match[2]==='verify'?'code':'expectedRevision']))throw Error('Unavailable');return {method:'POST',path:'/api/pilot/memberships/staff/'+(match[2]==='revoke'?'revoke-invite':match[2]),body:{...body,invitationId:match[1]}};}
// Internal engine; entry-specific modules supply closed cookie-reader functions, never names.
export function createTransport({fetchImpl,onSessionChange,sessionCookie,accountCookie}){if([fetchImpl,onSessionChange,sessionCookie,accountCookie].some(v=>typeof v!=='function'))throw Error('Unavailable');let current=null,epoch=0,accountBusy=false,securityBusy=false;const same=(a,b)=>a&&b&&a.identityId===b.identityId&&a.csrf===b.csrf;
 function publish(next){if((!next&&!current)||same(current,next))return;current=next;epoch++;onSessionChange({authenticated:Boolean(current),epoch});}
 function call(path,method='GET',body,signal,headers={}){return fetchImpl(path,{method,credentials:'same-origin',cache:'no-store',redirect:'error',signal,headers:{'X-GRS-Pilot':'1',Accept:'application/json',...(body===undefined?{}:{'Content-Type':'application/json'}),...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});}
 async function session(signal){try{const r=await call('/api/pilot/session','GET',undefined,signal),v=await r.json(),csrf=sessionCookie().token;if(!r.ok||signal?.aborted||!exact(v,['identityId','expiresAt'])||!opaqueId(v.identityId)||!Number.isFinite(Date.parse(v.expiresAt))||!csrf)return null;return {identityId:v.identityId,csrf};}catch{return null;}}
 async function restore(signal){const before=epoch,next=await session(signal);if(!signal?.aborted&&before===epoch)publish(next);return Boolean(current)&&!signal?.aborted;}
 async function login(fields,signal){if(!exact(fields,['email','password','authenticatorCode'])||!syntheticInvitationEmail(fields.email)||typeof fields.password!=='string'||!fields.password||new TextEncoder().encode(fields.password).length>72||!/^\d{6}$/.test(fields.authenticatorCode))return false;const before=epoch;try{const r=await call('/api/pilot/login','POST',fields,signal),v=await r.json();return !signal?.aborted&&before===epoch&&r.ok&&exact(v,['status','expiresAt'])&&v.status==='authenticated'&&Number.isFinite(Date.parse(v.expiresAt))&&await restore(signal);}catch{return false;}}
 async function protectedAction(request,{signal}={}){const valid=request&&typeof request.path==='string'&&(request.method==='GET'&&exact(request,['method','path'])&&(membershipGet.test(request.path)||caseGet.test(request.path))||request.method==='POST'&&exact(request,['method','path','body'])&&(membershipPost.test(request.path)||casePost.test(request.path)));if(!valid||!current||signal?.aborted)throw Error('Unavailable');const before=current,old=epoch;if(sessionCookie().token!==before.csrf){publish(null);throw Error('Unavailable');}const response=await call(request.path,request.method,request.body,signal,{'X-GRS-CSRF':before.csrf});if(signal?.aborted||old!==epoch||sessionCookie().token!==before.csrf){if(!signal?.aborted&&old===epoch)publish(null);throw Error('Unavailable');}if([401,403].includes(response.status)&&!same(before,await session(signal))&&!signal?.aborted&&old===epoch)publish(null);return response;}
 async function account(request,{signal}={}){const action=typeof request?.path==='string'&&request.path.match(accountPath)?.[1];if(!action||!exact(request,['method','path','body'])||request.method!=='POST'||current||accountBusy||signal?.aborted)throw Error('Unavailable');const before=accountCookie();if(action==='prepare'?before.present:!before.token)throw Error('Unavailable');accountBusy=true;try{const response=await call(request.path,'POST',request.body,signal,action==='prepare'?{}:{'X-GRS-Account-CSRF':before.token}),after=accountCookie();if(signal?.aborted||response.ok&&(action==='prepare'&&!after.token||['complete','revoke'].includes(action)&&after.present)||action==='verify'&&after.present&&after.token!==before.token)throw Error('Unavailable');return response;}finally{accountBusy=false;}}
 async function security(action,fields={}, {signal}={}){
  const req=securityRequest(action,fields),publicRoute=publicSecurityAction(action),ends=endsSecuritySession(action);
  if(signal?.aborted||securityBusy||(publicRoute?Boolean(current):!current))throw securityError();
  const before=current,old=epoch;
  if(!publicRoute&&sessionCookie().token!==before.csrf){publish(null);throw securityError();}
  securityBusy=true;let confirmedCurrent=false;
  try{
   const response=await call(req.path,req.method,req.body,signal,publicRoute?{}:{'X-GRS-CSRF':before.csrf});
   const data=await response.json();
   if(signal?.aborted||old!==epoch)throw securityError();
   if(!response.ok){
    if(!publicRoute&&[401,403,429].includes(response.status)){const checked=await session(signal);if(!signal?.aborted&&old===epoch){confirmedCurrent=Boolean(same(before,checked));if(!confirmedCurrent)publish(null);}}
    throw securityError(exact(data,['error'])?data.error:undefined);
   }
   const receipt=securityReceipt(action,fields,data);
   if(ends){if(sessionCookie().present)throw securityError();publish(null);}
   else if(action==='passkey-login-verify'){if(!await restore(signal))throw securityError();}
   else if(!publicRoute&&(!same(current,before)||sessionCookie().token!==before.csrf)){publish(null);throw securityError();}
   return receipt;
  }catch(err){
   // A sign-out mutation may have committed despite a lost/invalid response.
   // Drop the local session view rather than displaying potentially stale data.
   if(ends&&!confirmedCurrent&&old===epoch&&!signal?.aborted)publish(null);
   throw securityError(err?.code);
  }finally{securityBusy=false;}
 }
 async function workspaceRoles(institutionId,{signal}={}){
  if(!opaqueId(institutionId)||!current||signal?.aborted)throw Error('Unavailable');
  const before=current,old=epoch,roles=[];
  const valid=()=>!signal?.aborted&&old===epoch&&same(current,before)&&sessionCookie().token===before.csrf;
  const check=()=>{if(!valid()){if(!signal?.aborted&&old===epoch)publish(null);throw Error('Unavailable');}};
  const paths=[['owner','/api/pilot/context/'+institutionId,false],['staff','/api/pilot/memberships/context/'+institutionId+'/staff',true],['student','/api/pilot/memberships/context/'+institutionId+'/student',true]];
  let refused=false;
  for(const [kind,path,csrf] of paths){
   check();const response=await call(path,'GET',undefined,signal,csrf?{'X-GRS-CSRF':before.csrf}:{}),value=await response.json();check();
   if(response.ok!==true){
    if([401,403].includes(response.status)&&exact(value,['error'])&&value.error==='AUTH_UNAVAILABLE'){refused=true;continue;}
    throw Error('Unavailable');
   }
   roles.push(roleReceipt(kind,institutionId,before.identityId,value));
  }
  if(refused){const verified=await session(signal);check();if(!same(verified,before)){publish(null);throw Error('Unavailable');}}
  check();return Object.freeze(roles);
 }
 async function logout(signal){const before=current;if(!before)return false;try{const r=await call('/api/pilot/logout','POST',{},signal,{'X-GRS-CSRF':before.csrf}),v=await r.json();if(signal?.aborted||current!==before)return false;publish(null);return r.ok&&exact(v,['status'])&&v.status==='revoked';}catch{if(!signal?.aborted&&current===before)publish(null);return false;}}
 return Object.freeze({restore,login,logout,security,protectedAction,workspaceRoles,staff:(request,options)=>protectedAction(mapStaffRequest(request),options),account,hasCeremony:()=>accountCookie().present});}
