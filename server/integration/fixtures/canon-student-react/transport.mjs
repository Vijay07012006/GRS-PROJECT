// Test-only live same-origin adapter for the guarded canonical pilot HTTP API.
// Never imported by the deployed or fictional app. No cookies/tokens in UI state.
import {opaqueId,syntheticInvitationEmail} from '../../../../client/src/workflow/canonical/staffInvitationProtocol.js';
const prefix='/api/pilot/memberships';
const csrfName='__Host-grs_pilot_csrf';
const tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
const exact=(v,ks)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const date=v=>typeof v==='string'&&Number.isFinite(Date.parse(v));
const postPath=new RegExp('^'+prefix+'/student/(?:begin|verify|review|activate)$');
const getPath=new RegExp('^'+prefix+'/(?:student/status/[a-f0-9]{24}/[a-f0-9]{24}/[a-f0-9]{24}|context/[a-f0-9]{24}/student)$');
function loopback(origin){try{const u=new URL(origin);return u.origin===origin&&u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)&&Number(u.port)>=1024&&Number(u.port)<=65535&&!u.username&&!u.password;}catch{return false;}}
export function readStudentFixtureCsrf(header){
 if(typeof header!=='string'||header.length>4096)return null;
 let found=null;
 for(const chunk of header.split(';')){
  const raw=chunk.trim(),at=raw.indexOf('='),key=at<0?raw:raw.slice(0,at).trim();
  if(key!==csrfName)continue;
  if(found!==null||at<0||raw.slice(0,at)!==csrfName||!tokenOK(raw.slice(at+1)))return null;
  found=raw.slice(at+1);
 }
 return found;
}
export function createStudentFixtureTransport({origin,fetchImpl,readCookie,onSessionChange}){
 if(!loopback(origin)||[fetchImpl,readCookie,onSessionChange].some(v=>typeof v!=='function'))throw Error('Student fixture transport unavailable');
 let current=null,epoch=0;
 const readCsrf=()=>readStudentFixtureCsrf(readCookie());
 const same=(a,b)=>a&&b&&a.identityId===b.identityId&&a.csrf===b.csrf;
 function publish(next){
  if((!next&&!current)||same(current,next))return;
  current=next;epoch++;onSessionChange(Object.freeze({authenticated:current!==null,epoch}));
 }
 async function call(path,method='GET',body,signal,csrf){
  return fetchImpl(path,{method,credentials:'same-origin',cache:'no-store',redirect:'error',signal,headers:{'X-GRS-Pilot':'1',Accept:'application/json',...(body===undefined?{}:{'Content-Type':'application/json'}),...(csrf?{'X-GRS-CSRF':csrf}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
 }
 async function session(signal){
  try{
   const response=await call('/api/pilot/session','GET',undefined,signal),value=await response.json(),csrf=readCsrf();
   if(signal?.aborted||!response.ok||!exact(value,['identityId','expiresAt'])||!opaqueId(value.identityId)||!date(value.expiresAt)||!csrf)return null;
   return {identityId:value.identityId,csrf};
  }catch{return null;}
 }
 async function restore(signal){
  const before=epoch,next=await session(signal);
  if(!signal?.aborted&&epoch===before)publish(next);
  return !signal?.aborted&&epoch>=before&&Boolean(current);
 }
 async function login(fields,signal){
  if(!exact(fields,['email','password','authenticatorCode'])||!syntheticInvitationEmail(fields.email)||typeof fields.password!=='string'||fields.password.length<1||new TextEncoder().encode(fields.password).length>72||fields.password.includes('\u0000')||typeof fields.authenticatorCode!=='string'||!/^\d{6}$/.test(fields.authenticatorCode))return false;
  const before=epoch;
  try{
   const response=await call('/api/pilot/login','POST',fields,signal),value=await response.json();
   if(!response.ok||!exact(value,['status','expiresAt'])||value.status!=='authenticated'||!date(value.expiresAt)||signal?.aborted||before!==epoch)return false;
   return restore(signal);
  }catch{return false;}
 }
 async function membership(request,{signal}={}){
  if(!current||signal?.aborted||!request||typeof request.path!=='string'||!(request.method==='POST'&&exact(request,['path','method','body'])&&postPath.test(request.path)||request.method==='GET'&&exact(request,['path','method'])&&getPath.test(request.path)))throw Error('Student fixture action unavailable');
  if(readCsrf()!==current.csrf){publish(null);throw Error('Student fixture session changed');}
  const before=current,beforeEpoch=epoch,response=await call(request.path,request.method,request.body,signal,request.method==='POST'?before.csrf:undefined);
  if(signal?.aborted||beforeEpoch!==epoch||readCsrf()!==before.csrf){if(!signal?.aborted&&beforeEpoch===epoch)publish(null);throw Error('Student fixture session changed');}
  // Canonical API uses generic 401 for permission/proof rejection as well as
  // stale sessions. Check the real session, never retry a protected action.
  if(response.status===401&&!same(before,await session(signal))&&!signal?.aborted&&epoch===beforeEpoch)publish(null);
  return response;
 }
 async function logout(signal){
  const before=current;if(!before)return false;
  try{
   const response=await call('/api/pilot/logout','POST',{},signal,before.csrf),value=await response.json();
   if(signal?.aborted||current!==before)return false;
   publish(null);return response.ok&&exact(value,['status'])&&value.status==='revoked';
  }catch{if(!signal?.aborted&&current===before)publish(null);return false;}
 }
 return Object.freeze({restore,login,membership,logout});
}
