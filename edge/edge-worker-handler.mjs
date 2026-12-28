// B1 isolated fetch handler. No deployed Worker, provider setup or origin mount.
import {APP_HEADER_FIELDS,EDGE_COOKIE_NAMES,canonicalRequestTarget,canonicalAppHeaderValues,canonicalEdgeCookieHeader,
 trustedEdgePolicy,createEdgeSigner,freshNonce,fieldsFromRequest,edgeEnvelopeHeaders} from './edge-request-protocol.mjs';

import {isGithubOAuthGate,consumeGithubOAuthAdmission} from './github-oauth-gate.mjs';
import {GRIEVANCE_REQUEST_BYTES,grievanceResponseLimit} from '../server/workflow/grievance-transport-limits.mjs';
const deny=()=>{throw Error('EDGE_WORKER_REFUSED');};
const I='[a-f0-9]{24}', K='(?:student|staff)', p='/api/pilot', m=p+'/memberships';
const rules=[];
const add=(method,path,required=[],optional=[],type='json',max=8192)=>rules.push(Object.freeze({method,path,required:Object.freeze(required),optional:Object.freeze(optional),type,max}));
const get=(path,required=[],type='html')=>add('GET',path,required,[],type,0);
const post=(path,required=[],optional=[],type='json',max=8192)=>add('POST',path,required,optional,type,max);
const pilot=['xGrsPilotOrEmpty'], csrf=[...pilot,'xGrsCsrfOrEmpty'], ceremony=[...pilot,'xGrsCeremonyCsrfOrEmpty'], account=[...pilot,'xGrsAccountCsrfOrEmpty'], operator=['xGrsPreviewOperatorOrEmpty'];
for(const path of ['/','/access','/operator','/preview','/owner'])get(path);
for(const path of ['/preview-gate.css','/owner.css'])get(path,[],'css');
for(const path of ['/preview-operator.js','/owner.js','/owner-qr.js'])get(path,[],'js');
post('/access',[],[],'form',1024);post('/operator',[],[],'form',1024);
post('/access/logout',[],csrf,'logout',8192);
get('/api/preview/operator/context',operator,'json');
for(const path of ['mailbox','proof'])post('/api/preview/operator/'+path,operator,[],'json',4096);
post(p+'/owner/prepare',pilot,['xGrsCeremonyCsrfOrEmpty']);
for(const path of ['mailbox/start','mailbox/verify','complete'])post(p+'/owner/'+path,ceremony);
for(const path of ['login','account/prepare'])post(p+'/'+path,pilot);
for(const path of ['account/verify','account/complete','account/revoke'])post(p+'/'+path,account);
for(const path of ['session'])get(p+'/'+path,pilot,'json');
get(new RegExp('^'+p+'/context/'+I+'$'),pilot,'json');
for(const path of ['logout','revoke-all','security/email/start','security/email/verify','security/email/revoke','security/email/status','security/email/commit','security/password/change'])post(p+'/'+path,csrf);
get(p+'/security/recovery-policy',csrf,'json');
get(p+'/passkeys/list',csrf,'json');
for(const path of ['register/options','register/verify','revoke'])post(p+'/passkeys/'+path,csrf,[],'json',65536);
for(const path of ['login/options','login/verify'])post(p+'/passkeys/'+path,pilot,[],'json',65536);
for(const path of ['staff/issue','staff/verify','staff/accept','staff/revoke-invite','student/begin','student/verify','student/review','student/activate','revoke'])post(m+'/'+path,csrf);
for(const pattern of ['staff/status/'+I+'/'+I,'student/status/'+I+'/'+I+'/'+I,'context/'+I+'/'+K])get(new RegExp('^'+m+'/'+pattern+'$'),csrf,'json');
const cases=p+'/grievances/'+I+'/'+K+'/cases';
get(new RegExp('^'+cases+'(?:\\?limit=(?:[1-9]|[1-4][0-9]|50)(?:&before='+I+')?)?$'),csrf,'json');
get(new RegExp('^'+cases+'/'+I+'$'),csrf,'json');
get(new RegExp('^'+p+'/grievances/'+I+'/staff/cases/'+I+'/audit$'),csrf,'json');
post(new RegExp('^'+p+'/grievances/'+I+'/student/cases$'),csrf,[],'json',GRIEVANCE_REQUEST_BYTES);
post(new RegExp('^'+cases+'/'+I+'/transition$'),csrf,[],'json',GRIEVANCE_REQUEST_BYTES);
const assetPattern=/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.(?:js|css|woff2|png|svg)$/;
function assetType(path){return path.split('.').at(-1);}
function validatedAssets(paths){
 if(!Array.isArray(paths)||paths.length>128||paths.some(v=>typeof v!=='string'||!assetPattern.test(v)||v.length>200)||new Set(paths).size!==paths.length)deny();
 return Object.freeze([...paths]);
}
export function edgeRouteRule(method,target,assetPaths=[]){
 canonicalRequestTarget(target);
 const result=rules.find(r=>r.method===method&&(typeof r.path==='string'?target===r.path:r.path.test(target)));
 if(result)return result;
 if(method==='GET'&&validatedAssets(assetPaths).includes(target))return Object.freeze({method,path:target,required:Object.freeze([]),optional:Object.freeze([]),type:assetType(target),max:0});
 deny();
}
export function assertEdgeRouteHeaders(rule,selected){
 for(const key of Object.values(APP_HEADER_FIELDS)){
  const value=selected[key];
  if(typeof value!=='string'||rule.required.includes(key)&&!value||!rule.required.includes(key)&&!rule.optional.includes(key)&&value)deny();
 }
 if(rule.type==='json'&&selected.secFetchSiteOrEmpty==='none')deny();
 // Logout with a current session requires the original independent app CSRF.
 if(rule.path==='/access/logout'){
  const session=selected.canonicalCookieHeader.split('; ').some(v=>v.startsWith('__Host-grs_edge_session='));
  const supplied=Boolean(selected.xGrsPilotOrEmpty)&&Boolean(selected.xGrsCsrfOrEmpty);
  if(session&&!supplied||Boolean(selected.xGrsPilotOrEmpty)!==Boolean(selected.xGrsCsrfOrEmpty))deny();
 }
}
const inbound=new Set(['content-type','content-length','origin','sec-fetch-site','cookie']);
const forbidden=new Set(['content-encoding','transfer-encoding','upgrade','x-http-method','x-http-method-override','x-method-override']);
function selectHeaders(request){
 const entries=[];let count=0,total=0;
 for(const [name,value] of request.headers){
  count++;total+=name.length+value.length;if(count>96||total>32768||forbidden.has(name))deny();
  if(inbound.has(name)||name.startsWith('x-grs-'))entries.push([name,value]);
 }
 return entries;
}
async function boundedBody(request,rule,signal){
 if(rule.method==='GET'){if(request.body!==null)deny();return new Uint8Array();}
 if(request.body===null)return new Uint8Array();
 const len=request.headers.get('content-length');if(len!==null&&(!/^(?:0|[1-9][0-9]{0,5})$/.test(len)||Number(len)>rule.max))deny();
 const reader=request.body.getReader(),chunks=[];let size=0;
 const abort=()=>{void reader.cancel().catch(()=>{});};signal.addEventListener('abort',abort,{once:true});
 try{for(;;){const {done,value}=await reader.read();if(done)break;if(!(value instanceof Uint8Array)||size+value.byteLength>rule.max){void reader.cancel().catch(()=>{});deny();}size+=value.byteLength;chunks.push(value);}}
 finally{signal.removeEventListener('abort',abort);reader.releaseLock();}
 if(signal.aborted)deny();const out=new Uint8Array(size);let pos=0;for(const v of chunks){out.set(v,pos);pos+=v.byteLength;}return out;
}
const emailPattern=/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,63}$/;
const audiencePattern=/^[a-f0-9]{64}$/;
const stablePattern=/^[A-Za-z0-9_-]{1,128}$/;
const hex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const encoder=new TextEncoder();
function exactEmail(v){return typeof v==='string'&&v.length<=254&&emailPattern.test(v)&&!v.includes('..');}
const cookieSet=new Set(EDGE_COOKIE_NAMES);
const isCsrf=name=>name.endsWith('_csrf');
const validDate=v=>typeof v==='string'&&/^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toUTCString()===v;
function validateSetCookie(line){
 if(typeof line!=='string'||line.length>1024||!/^[\x20-\x7e]+$/.test(line))deny();const [pair,...attrs]=line.split('; ');
 const at=pair.indexOf('='),name=pair.slice(0,at),value=pair.slice(at+1);if(at<1||!cookieSet.has(name))deny();
 const map=new Map();for(const attr of attrs){const i=attr.indexOf('='),k=(i<0?attr:attr.slice(0,i)).toLowerCase(),v=i<0?'':attr.slice(i+1);if(map.has(k)||!['path','secure','httponly','samesite','max-age','expires'].includes(k))deny();map.set(k,v);}
 if(map.get('path')!=='/'||map.get('samesite')!=='Strict'||map.get('secure')!==''||(map.has('httponly')===isCsrf(name))||map.has('httponly')&&map.get('httponly')!=='')deny();
 const age=map.get('max-age'),expires=map.get('expires');
 if(age!==undefined&&(!/^(?:0|[1-9][0-9]{0,4})$/.test(age)||Number(age)>28800)||expires!==undefined&&!validDate(expires))deny();
 if(value===''){if(age!=='0'&&!(expires&&Date.parse(expires)===0))deny();}
 else {if(!age||age==='0'||canonicalEdgeCookieHeader(pair)!==pair)deny();}
 return name;
}
function cookieLines(headers){
 if(typeof headers.getSetCookie==='function')return headers.getSetCookie();
 if(typeof headers.getAll==='function')return headers.getAll('Set-Cookie');
 if(headers.has('set-cookie'))deny();return [];
}
const CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'";
function responseHeaders({form=false}={}){
 return new Headers({'cache-control':'no-store, private','pragma':'no-cache','referrer-policy':form?'same-origin':'no-referrer','x-content-type-options':'nosniff','x-frame-options':'DENY','x-robots-tag':'noindex, nofollow, noarchive','content-security-policy':CSP,'strict-transport-security':'max-age=31536000','cross-origin-resource-policy':'same-origin','cross-origin-opener-policy':'same-origin','permissions-policy':'camera=(), microphone=(), geolocation=()'});
}
function generic(status){const headers=responseHeaders();headers.set('content-type','application/json; charset=utf-8');return new Response(JSON.stringify({error:'UNAVAILABLE'}),{status,headers});}
const media={woff2:/^font\/woff2$/i,png:/^image\/png$/i,svg:/^image\/svg\+xml(?:; charset=utf-8)?$/i,html:/^text\/html(?:; charset=utf-8)?$/i,css:/^text\/css(?:; charset=utf-8)?$/i,js:/^(?:text|application)\/javascript(?:; charset=utf-8)?$/i,json:/^application\/json(?:; charset=utf-8)?$/i};
function redirectAllowed(rule,target,location){
 if(location==='/access'&&(rule.method==='GET'&&rule.type!=='json'||target==='/access/logout'))return true;
 return location==='/preview'&&(target==='/'||target==='/access'&&rule.method==='POST')||location==='/operator'&&target==='/operator'&&rule.method==='POST';
}
async function safeResponse(upstream,rule,target,signal){
 if(!(upstream instanceof Response)||upstream.type==='opaqueredirect'||upstream.status<200||![200,201,303,400,401,403,404,413,415,429,503].includes(upstream.status))deny();
 const headers=responseHeaders({form:target==='/access'||target==='/operator'});
 if(target==='/owner')headers.set('content-security-policy',CSP.replace("form-action 'self'","form-action 'none'"));
 const location=upstream.headers.get('location');
 if(upstream.status===303){if(!redirectAllowed(rule,target,location))deny();headers.set('location',location);}
 else {if(location!==null)deny();const contentType=upstream.headers.get('content-type');if(!contentType||!(upstream.status>=400?media.json:media[rule.type==='form'||rule.type==='logout'?'json':rule.type]).test(contentType))deny();headers.set('content-type',contentType);}
 const d=upstream.headers.get('date');if(d!==null){if(!validDate(d))deny();headers.set('date',d);}
 const seen=new Set();for(const line of cookieLines(upstream.headers)){const name=validateSetCookie(line);if(seen.has(name))deny();seen.add(name);headers.append('set-cookie',line);}
 if(upstream.status===303){if(upstream.body)void upstream.body.cancel().catch(()=>{});return new Response(null,{status:303,headers});}
 const limit=upstream.status>=400?262144:rule.type==='json'?(grievanceResponseLimit(rule.method,target)??262144):rule.type==='html'?20000:5000000;
 const reader=upstream.body?.getReader(); const chunks=[];let size=0;
 if(reader){const abort=()=>{void reader.cancel().catch(()=>{});};signal.addEventListener('abort',abort,{once:true});try{for(;;){const {done,value}=await reader.read();if(done)break;if(!(value instanceof Uint8Array)||size+value.byteLength>limit){void reader.cancel().catch(()=>{});deny();}size+=value.byteLength;chunks.push(value);}}finally{signal.removeEventListener('abort',abort);reader.releaseLock();}}
 if(signal.aborted)deny();const bytes=new Uint8Array(size);let pos=0;for(const chunk of chunks){bytes.set(chunk,pos);pos+=chunk.byteLength;}
 return new Response(bytes,{status:upstream.status,headers});
}
// Shared signer remains private. Only the two exact named authority
// factories below can supply admission; no exported arbitrary verifier.
async function createSignedHandler({policy,privateKey,publicKeySpki,assetPaths,fetchOrigin,clock,cryptoImpl,timeoutMs},authorize){
 const p=trustedEdgePolicy(policy),assets=validatedAssets(assetPaths);
 if(typeof fetchOrigin!=='function'||!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>25000)deny();
 const signer=await createEdgeSigner({privateKey,publicKeySpki,policy:p,clock,cryptoImpl});
 return async function handle(request,ctx){
  let phase='admission',timer,controller;
  try{
   if(!(request instanceof Request))deny();const u=new URL(request.url);
   if(u.origin!==p.externalOrigin||u.username||u.password||u.hash||u.href!==p.externalOrigin+u.pathname+u.search)deny();
   const host=request.headers.get('host');if(host!==null&&host!==u.host)deny();
   const target=canonicalRequestTarget(u.pathname+u.search),rule=edgeRouteRule(request.method,target,assets);
   const selectedEntries=selectHeaders(request),selected=canonicalAppHeaderValues(selectedEntries);assertEdgeRouteHeaders(rule,selected);
   controller=new AbortController();const admissionDeadline=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('EDGE_TIMEOUT'));},timeoutMs);});
   if(await Promise.race([authorize(request,ctx),admissionDeadline])!==true)deny();
   const body=await Promise.race([boundedBody(request,rule,controller.signal),admissionDeadline]);
   const fields=await fieldsFromRequest({policy:p,method:request.method,target,headers:selectedEntries,body,timestampMs:clock(),nonceHex:freshNonce(cryptoImpl),cryptoImpl});
   const signature=await signer.sign(fields),headers=new Headers();
   for(const [name,value] of selectedEntries){if(name!=='cookie'&&name!=='content-length')headers.set(name,value);}
   if(selected.canonicalCookieHeader)headers.set('cookie',selected.canonicalCookieHeader);
   for(const [name,value] of edgeEnvelopeHeaders(fields,signature,p))headers.set(name,value);
   // Fixed origin and reconstructed headers only. Never forward CF identity,
   // credentials, Authorization or arbitrary routing/forwarding headers.
   clearTimeout(timer);phase='origin';controller=new AbortController();
   const deadline=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error('EDGE_TIMEOUT'));},timeoutMs);});
   const response=await Promise.race([fetchOrigin(p.backendOrigin+target,{method:request.method,headers,...(request.method==='POST'&&body.length?{body}:{}),redirect:'manual',cache:'no-store',signal:controller.signal}),deadline]);
   return await Promise.race([safeResponse(response,rule,target,controller.signal),deadline]);
  }catch{return generic(phase==='origin'?503:403);}finally{if(timer!==undefined)clearTimeout(timer);}
 };
}

export async function createEdgeWorkerHandler({policy,privateKey,publicKeySpki,accessAudience,approvedEmail,approvedStableId=null,assetPaths=[],fetchOrigin=globalThis.fetch,clock=Date.now,cryptoImpl=globalThis.crypto,timeoutMs=20000}={}){
 const p=trustedEdgePolicy(policy);
 if(typeof accessAudience!=='string'||!audiencePattern.test(accessAudience)||!exactEmail(approvedEmail)||approvedStableId!==null&&(typeof approvedStableId!=='string'||!stablePattern.test(approvedStableId)))deny();
 if(hex(new Uint8Array(await cryptoImpl.subtle.digest('SHA-256',encoder.encode(accessAudience))))!==p.accessAudienceDigestHex)deny();
 return createSignedHandler({policy:p,privateKey,publicKeySpki,assetPaths,fetchOrigin,clock,cryptoImpl,timeoutMs},async(_request,ctx)=>{
  const access=ctx?.access;if(!access||access.aud!==accessAudience||typeof access.getIdentity!=='function')deny();
  const identity=await access.getIdentity();
  if(!identity||!exactEmail(identity.email)||identity.email!==approvedEmail||approvedStableId!==null&&identity.user_uuid!==approvedStableId)deny();
  return true;
 });
}
export async function createGithubOAuthSignedHandler({gate,policy,privateKey,publicKeySpki,assetPaths=[],fetchOrigin=globalThis.fetch,clock=Date.now,cryptoImpl=globalThis.crypto,timeoutMs=20000}={}){
 const p=trustedEdgePolicy(policy);if(!isGithubOAuthGate(gate,p))deny();
 return createSignedHandler({policy:p,privateKey,publicKeySpki,assetPaths,fetchOrigin,clock,cryptoImpl,timeoutMs},(request,grant)=>consumeGithubOAuthAdmission(gate,request,grant));
}
