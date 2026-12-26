// Exact same-origin account ceremony fixture transport. The separate account
// CSRF cookie is read only for its own ceremony, not a sign-in session.
const csrfName='__Host-grs_pilot_account_csrf';
const pathOK=/^\/api\/pilot\/account\/(?:prepare|verify|complete|revoke)$/;
const tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(v);
const exact=(v,ks)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
function loopback(origin){try{const u=new URL(origin);return u.origin===origin&&u.protocol==='http:'&&['localhost','127.0.0.1'].includes(u.hostname)&&Number(u.port)>=1024&&Number(u.port)<=65535&&!u.username&&!u.password;}catch{return false;}}
export function accountCookieState(header){
 if(typeof header!=='string'||header.length>4096)return {present:true,token:null};
 let present=false,token=null;
 for(const chunk of header.split(';')){
  const raw=chunk.trim(),at=raw.indexOf('='),key=at<0?raw:raw.slice(0,at).trim();
  if(key!==csrfName)continue;
  if(present||at<0||raw.slice(0,at)!==csrfName||!tokenOK(raw.slice(at+1)))return {present:true,token:null};
  present=true;token=raw.slice(at+1);
 }
 return {present,token};
}
export function createAccountFixtureTransport({origin,fetchImpl,readCookie}){
 if(!loopback(origin)||typeof fetchImpl!=='function'||typeof readCookie!=='function')throw Error('Fixture account transport unavailable');
 let busy=false;
 const cookie=()=>accountCookieState(readCookie());
 function hasCeremony(){return cookie().present;}
 async function account(request,{signal}={}){
  if(busy||signal?.aborted||!exact(request,['path','method','body'])||request.method!=='POST'||typeof request.path!=='string'||!pathOK.test(request.path))throw Error('Fixture account request unavailable');
  const action=request.path.split('/').at(-1),before=cookie();
  if(action==='prepare'?before.present:!before.token)throw Error('Fixture account capability unavailable');
  const headers={'X-GRS-Pilot':'1',Accept:'application/json','Content-Type':'application/json',...(action==='prepare'?{}:{'X-GRS-Account-CSRF':before.token})};
  busy=true;
  try{
   const response=await fetchImpl(request.path,{method:'POST',headers,credentials:'same-origin',cache:'no-store',redirect:'error',body:JSON.stringify(request.body),signal});
   if(signal?.aborted)throw Error('Fixture account action aborted');
   const after=cookie();
   if(response.ok&&action==='prepare'&&!after.token)throw Error('Fixture account cookie not confirmed');
   if(action==='verify'&&after.present&&after.token!==before.token)throw Error('Fixture account session changed');
   if(response.ok&&['complete','revoke'].includes(action)&&after.present)throw Error('Fixture account closure not confirmed');
   return response;
  }finally{busy=false;}
 }
 return Object.freeze({account,hasCeremony});
}
