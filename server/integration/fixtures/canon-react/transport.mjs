// Exact disposable loopback adapter; no default production transport.
// The CSRF value is closure-local, not UI state, URL, storage or response output.
import {opaqueId,staffInviteRoles,syntheticInvitationEmail} from '../../../../client/src/workflow/canonical/staffInvitationProtocol.js';
const isLoopback=origin=>typeof origin==='string'&&/^http:\/\/127\.0\.0\.1:[0-9]{4,5}$/.test(origin)&&Number(origin.split(':').at(-1))>=1024&&Number(origin.split(':').at(-1))<=65535;
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const csrfOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const actionPath=/^\/api\/fixture\/invitations(?:\/[a-f0-9]{24}\/(?:verify|accept|revoke))?$/;
export function createCanonReactTransport({origin,fetchImpl,onSessionChange}){
 if(!isLoopback(origin)||typeof fetchImpl!=='function'||typeof onSessionChange!=='function')throw Error('Fixture transport unavailable');
 let csrf=null,epoch=0;
 const current=()=>Object.freeze({authenticated:csrf!==null,epoch});
 function setSession(value){if(value===null&&csrf===null)return;csrf=value;epoch++;onSessionChange(current());}
 async function call(path,method='GET',body,signal,token=null){
  const headers={'X-GRS-Fixture':'1',Accept:'application/json'};
  if(body!==undefined)headers['Content-Type']='application/json';
  if(token)headers['X-GRS-CSRF']=token;
  return fetchImpl(path,{method,headers,credentials:'same-origin',cache:'no-store',redirect:'error',signal,...(body===undefined?{}:{body:JSON.stringify(body)})});
 }
 async function readAuth(path,body,signal){
  const initial=epoch;
  try{
   const response=await call(path,body===undefined?'GET':'POST',body,signal),value=await response.json();
   if(signal?.aborted||epoch!==initial)return false;
   if(response.ok&&exact(value,['state','csrfToken'])&&value.state==='authenticated'&&csrfOK(value.csrfToken)){setSession(value.csrfToken);return true;}
  }catch{}
  if(!signal?.aborted&&epoch===initial)setSession(null);
  return false;
 }
 const restore=signal=>readAuth('/api/fixture/session',undefined,signal);
 const login=(fields,signal)=>exact(fields,['email','currentPassword','authenticatorCode'])&&syntheticInvitationEmail(fields.email)&&typeof fields.currentPassword==='string'&&fields.currentPassword.length>0&&new TextEncoder().encode(fields.currentPassword).length<=72&&!fields.currentPassword.includes('\u0000')&&typeof fields.authenticatorCode==='string'&&/^\d{6}$/.test(fields.authenticatorCode)?readAuth('/api/fixture/login',fields,signal):Promise.resolve(false);
 async function invitation(request,{signal}={}){
  if(!csrf||signal?.aborted||!exact(request,['path','method','body'])||request.method!=='POST'||typeof request.path!=='string'||!actionPath.test(request.path))throw Error('Fixture operation unavailable');
  const initial=epoch,response=await call(request.path,'POST',request.body,signal,csrf);
  if(epoch!==initial||signal?.aborted)throw Error('Fixture session changed');
  if(response.status===401)setSession(null);
  return response;
 }
 async function context(institutionId,signal){
  if(!csrf||!opaqueId(institutionId))return null;
  const initial=epoch;
  try{
   const response=await call('/api/fixture/context/'+institutionId,'GET',undefined,signal),value=await response.json();
   if(epoch!==initial||signal?.aborted)return null;
   if(response.status===401){setSession(null);return null;}
   if(response.ok&&exact(value,['institutionId','role','membershipId','membershipRevision'])&&value.institutionId===institutionId&&staffInviteRoles.includes(value.role)&&opaqueId(value.membershipId)&&Number.isSafeInteger(value.membershipRevision)&&value.membershipRevision>=0)return Object.freeze({...value});
  }catch{}
  return null;
 }
 async function logout(signal){
  if(!csrf)return false;
  const initial=epoch;
  try{
   const response=await call('/api/fixture/logout','POST',{},signal,csrf),value=await response.json();
   if(initial!==epoch||signal?.aborted)return false;
   if(response.ok&&exact(value,['state'])&&value.state==='signed_out'){setSession(null);return true;}
  }catch{}
  // Unknown sign-out outcome never leaves an active UI transport. The shell
  // tells the user it was not confirmed; it does not claim cookie revocation.
  if(initial===epoch&&!signal?.aborted)setSession(null);
  return false;
 }
 return Object.freeze({restore,login,invitation,context,logout});
}
