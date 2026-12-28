// Separate private GitHub OAuth authority; no emulated Cloudflare Access,
// no browser-supplied identity and no token/session persistence on Worker.
import {canonicalEdgeCookieHeader,EDGE_COOKIE_NAMES,trustedEdgePolicy} from './edge-request-protocol.mjs';
import {SESSION_TTL_MS,STATE_TTL_MS} from './github-oauth-state.mjs';
const deny=()=>{throw Error('GITHUB_OAUTH_REFUSED');};
const encoder=new TextEncoder(),HEX=/^[a-f0-9]{64}$/,TOKEN=/^[A-Za-z0-9_-]{43}$/,CLIENT=/^[A-Za-z0-9_.-]{16,64}$/,SECRET=/^[A-Za-z0-9]{20,128}$/,ID=/^[1-9][0-9]{0,15}$/;
const STATE='__Host-grs_oauth_state',SESSION='__Host-grs_oauth_session',CSRF='__Host-grs_oauth_csrf';
const OUTER=new Set([STATE,SESSION,CSRF]),GATES=new WeakMap(),GRANTS=new WeakMap();
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const b64url=b=>btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,'0')).join('');
const digest=async(crypto,s)=>new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(s)));
const nonce=crypto=>b64url(crypto.getRandomValues(new Uint8Array(32)));
function validToken(v){if(typeof v!=='string'||!TOKEN.test(v))return false;try{return b64url(Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')+'='),c=>c.charCodeAt(0)))===v;}catch{return false;}}
const oauthAccessToken=v=>typeof v==='string'&&/^gho_[A-Za-z0-9]{20,256}$/.test(v);
const oauthRefreshToken=v=>typeof v==='string'&&/^ghr_[A-Za-z0-9]{20,256}$/.test(v);
export async function githubOAuthPolicyDigest({clientId,approvedUserId,externalOrigin},crypto=globalThis.crypto){
 if(typeof clientId!=='string'||!CLIENT.test(clientId)||typeof approvedUserId!=='string'||!ID.test(approvedUserId)||!Number.isSafeInteger(Number(approvedUserId))||typeof externalOrigin!=='string')deny();
 const u=new URL(externalOrigin);if(u.origin!==externalOrigin||u.protocol!=='https:'||u.port||u.username||u.password||!/^grs-canonical-edge-preview\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev$/.test(u.hostname))deny();
 return hex(await digest(crypto,JSON.stringify(['grs:github-oauth-edge-policy:v1',clientId,approvedUserId,externalOrigin])));
}
// Same strict decoded-duplicate JSON grammar as B2, portable Web API only.
function assertUniqueJsonBytes(bytes){
 let text;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}catch{deny();}
 let pos=0,nodes=0;const literal=/(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?)/y;const ws=()=>{while(pos<text.length&&/[\x20\t\r\n]/.test(text[pos]))pos++;};
 function str(){if(text[pos++]!=='"')deny();const start=pos-1;while(pos<text.length){const ch=text[pos++];if(ch==='"'){try{return JSON.parse(text.slice(start,pos));}catch{deny();}}if(ch.charCodeAt(0)<0x20)deny();if(ch==='\\'){if(pos>=text.length)deny();const esc=text[pos++];if(esc==='u'){if(!/^[0-9A-Fa-f]{4}$/.test(text.slice(pos,pos+4)))deny();pos+=4;}else if(!'"\\/bfnrt'.includes(esc))deny();}}deny();}
 function value(depth){if(depth>32||++nodes>8192)deny();ws();const ch=text[pos];if(ch==='{'){pos++;ws();const keys=new Set();if(text[pos]==='}'){pos++;return;}while(true){ws();const key=str();if(keys.has(key))deny();keys.add(key);ws();if(text[pos++]!==':')deny();value(depth+1);ws();const n=text[pos++];if(n==='}')return;if(n!==',')deny();}}
  else if(ch==='['){pos++;ws();if(text[pos]===']'){pos++;return;}while(true){value(depth+1);ws();const n=text[pos++];if(n===']')return;if(n!==',')deny();}}
  else if(ch==='"')str();else{literal.lastIndex=pos;const m=literal.exec(text);if(!m)deny();pos=literal.lastIndex;}}
 ws();if(text[pos]!=='{')deny();value(0);ws();if(pos!==text.length)deny();return true;
}

async function bytes(response,max,signal){
 const reader=response.body?.getReader();if(!reader)deny();const chunks=[];let n=0;
 const cancel=()=>{void reader.cancel().catch(()=>{});};signal?.addEventListener('abort',cancel,{once:true});
 try{if(signal?.aborted){cancel();deny();}for(;;){const {done,value}=await reader.read();if(signal?.aborted)deny();if(done)break;if(!(value instanceof Uint8Array)||(n+=value.length)>max){cancel();deny();}chunks.push(value);}}finally{signal?.removeEventListener('abort',cancel);reader.releaseLock();}
 const out=new Uint8Array(n);let i=0;for(const c of chunks){out.set(c,i);i+=c.length;}return out;
}
async function json(response,max,signal){if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(response.headers.get('content-type')||''))deny();const b=await bytes(response,max,signal);try{assertUniqueJsonBytes(b);return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));}finally{b.fill(0);}}
async function deadline(work,ms=8000){let timer;const c=new AbortController();try{return await Promise.race([work(c.signal),new Promise((_,reject)=>{timer=setTimeout(()=>{c.abort();reject(Error('GITHUB_OAUTH_REFUSED'));},ms);})]);}finally{clearTimeout(timer);c.abort();}}
function cookies(raw=''){
 if(typeof raw!=='string'||raw.length>4096||! /^[\x20-\x7e]*$/.test(raw))deny();
 const out=Object.create(null),remaining=[];
 if(raw)for(const part of raw.split(';')){
  const trimmed=part.trim(),i=trimmed.indexOf('=');if(i<1)deny();const name=trimmed.slice(0,i),value=trimmed.slice(i+1);
  if(OUTER.has(name)){if(Object.hasOwn(out,name)||!validToken(value))deny();out[name]=value;}
  else{if(/^(?:__host-|__secure-)?grs[_-]oauth(?:[_-]|$)/i.test(name))deny();remaining.push(part);}
 }
 // Validate remaining GRS/third-party syntax using unchanged B1 canonical
 // parser before any gate operation. Only our exact outer cookies removed.
 const canonical=canonicalEdgeCookieHeader(remaining.join(';'));return {outer:out,canonical};
}
const cookie=(name,value,age,lax=false)=>name+'='+value+'; Path=/; Max-Age='+age+'; Secure; HttpOnly; SameSite='+(lax?'Lax':'Strict');
const clearOuter=()=>[cookie(STATE,'',0,true),cookie(SESSION,'',0),cookie(CSRF,'',0)];
const clearEdge=()=>EDGE_COOKIE_NAMES.map(name=>name+'=; Path=/; Max-Age=0; Secure; '+(name.endsWith('_csrf')?'':'HttpOnly; ')+'SameSite=Strict');
function response(status,body=null,{location,cookieLines=[],html=false,form=false,githubForm=false}={}){
 const h=new Headers({'cache-control':'no-store, private','pragma':'no-cache','referrer-policy':form?'same-origin':'no-referrer','x-content-type-options':'nosniff','x-frame-options':'DENY','x-robots-tag':'noindex, nofollow, noarchive','strict-transport-security':'max-age=31536000','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action "+(githubForm?"'self' https://github.com":form?"'self'":"'none'")});
 if(location)h.set('location',location);if(body!==null)h.set('content-type',html?'text/html; charset=utf-8':'application/json; charset=utf-8');for(const line of cookieLines)h.append('set-cookie',line);
 return new Response(body,{status,headers:h});
}
const unavailable=()=>response(403,'{"error":"UNAVAILABLE"}');
const page=(title,content)=>'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+title+'</title><main><h1>'+title+'</h1>'+content+'</main></html>';
const loginPage=()=>response(200,page('Private synthetic preview','<p>Sign in with the approved GitHub account. Private preview sessions last 15 minutes. If your session ended, sign in again and reopen the workspace or operator page; do not repeat account creation. No private GitHub permissions are requested.</p><form method="post" action="/oauth/start"><input type="hidden" name="start" value="1"><button type="submit">Continue with GitHub</button></form>'),{html:true,form:true,githubForm:true});
const completePage=()=>response(200,page('Continue to private preview','<p>Continue using your private preview session.</p><a href="/oauth/account">Continue</a>'),{html:true});
const accountPage=csrf=>response(200,page('Private preview session','<p>Your short-lived private preview session is active.</p><a href="/preview">Open GRS</a><form method="post" action="/oauth/logout"><input type="hidden" name="csrf" value="'+csrf+'"><button type="submit">Sign out of private preview</button></form>'),{html:true,form:true});
function strictRequest(request,origin){
 if(!(request instanceof Request))deny();const u=new URL(request.url),host=request.headers.get('host');
 if(u.origin!==origin||u.username||u.password||u.hash||u.href!==origin+u.pathname+u.search||host!==null&&host!==u.host)deny();
 if([...request.headers.keys()].some(k=>['authorization','proxy-authorization','content-encoding','transfer-encoding','upgrade','x-http-method','x-http-method-override','x-method-override'].includes(k)||k.startsWith('x-grs-edge-')))deny();
 return u;
}
function sameOriginForm(request,origin){
 if(request.method!=='POST'||request.headers.get('origin')!==origin||request.headers.get('sec-fetch-site')!=='same-origin'||!/^application\/x-www-form-urlencoded(?:; charset=utf-8)?$/.test(request.headers.get('content-type')||''))deny();
}
async function form(request){const b=await deadline(signal=>bytes(request,256,signal),2000);try{return new TextDecoder('utf-8',{fatal:true}).decode(b);}finally{b.fill(0);}}
function callbackQuery(u){
 // GitHub RFC 9207 issuer identification. Validate the provider exactly;
 // never use a callback-controlled issuer to select a token endpoint.
 const q=u.search.slice(1),parts=q.split('&');if(parts.length!==3||q.length>400)deny();
 const map=Object.create(null);for(const part of parts){const [k,v,...extra]=part.split('=');if(extra.length||!['code','state','iss'].includes(k)||Object.hasOwn(map,k)||!v)deny();map[k]=v;}
 let issuer;try{issuer=decodeURIComponent(map.iss);}catch{deny();}
 if(issuer!=='https://github.com/login/oauth'||!/^[A-Za-z0-9_-]{1,128}$/.test(map.code||'')||!validToken(map.state))deny();
 return {code:map.code,state:map.state};
}
function tokenShape(v){
 // GitHub newly registered apps require expiring user tokens. Exact
 // documented refresh metadata accepted but never used or retained.
 const keys=['access_token','expires_in','refresh_token','refresh_token_expires_in','scope','token_type'];
 return exact(v,keys)&&oauthAccessToken(v.access_token)&&oauthRefreshToken(v.refresh_token)&&v.scope===''&&v.token_type==='bearer'&&Number.isSafeInteger(v.expires_in)&&v.expires_in>0&&v.expires_in<=28800&&Number.isSafeInteger(v.refresh_token_expires_in)&&v.refresh_token_expires_in>0&&v.refresh_token_expires_in<=16000000;
}
const restHeaders=Object.freeze({'accept':'application/vnd.github+json','x-github-api-version':'2026-03-10','user-agent':'GRS-Private-Preview'});
async function verifyAndRevoke({clientId,clientSecret,approvedUserId,redirectUri,code,verifier,fetchProvider}){
 let grant,valid=false,revoked=false;
 try{
  const value=await deadline(async signal=>{const r=await fetchProvider('https://github.com/login/oauth/access_token',{method:'POST',redirect:'error',cache:'no-store',signal,headers:{accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:clientId,client_secret:clientSecret,code,redirect_uri:redirectUri,code_verifier:verifier}).toString()});if(r.status!==200||r.redirected)deny();return json(r,16384,signal);});
  // Retain only structurally usable access token for grant revocation, even
  // when the identity or token shape later fails. Never retain refresh.
  if(oauthAccessToken(value?.access_token))grant=value.access_token;
  const shape=tokenShape(value);if(value&&typeof value==='object'){delete value.access_token;delete value.refresh_token;}
  if(!shape||!grant)deny();
  valid=await deadline(async signal=>{const r=await fetchProvider('https://api.github.com/user',{method:'GET',redirect:'error',cache:'no-store',signal,headers:{...restHeaders,authorization:'Bearer '+grant}});if(r.status!==200||r.redirected||r.headers.get('x-oauth-scopes')!=='')deny();const user=await json(r,65536,signal);return Number.isSafeInteger(user?.id)&&user.id>0&&String(user.id)===approvedUserId&&user.type==='User';});
 }catch{valid=false;}
 finally{if(grant){try{
  revoked=await deadline(async signal=>{const r=await fetchProvider('https://api.github.com/applications/'+encodeURIComponent(clientId)+'/grant',{method:'DELETE',redirect:'error',cache:'no-store',signal,headers:{...restHeaders,authorization:'Basic '+btoa(clientId+':'+clientSecret),'content-type':'application/json'},body:JSON.stringify({access_token:grant})});return r.status===204&&!r.redirected;});
 }catch{revoked=false;}grant=undefined;}}
 return valid===true&&revoked===true;
}
export function isGithubOAuthGate(gate,policy){const m=GATES.get(gate);return !!m&&['keyIdHex','externalOrigin','backendOrigin','opaqueSubjectAliasHex','accessAudienceDigestHex'].every(k=>m.policy[k]===policy?.[k]);}
export function consumeGithubOAuthAdmission(gate,request,grant){
 const m=GATES.get(gate),g=GRANTS.get(grant);if(!m||!g||g.gate!==gate||g.request!==request)deny();
 GRANTS.delete(grant);const now=m.clock();if(!Number.isSafeInteger(now)||now<g.issuedAt||now>=g.expiresAt||now-g.issuedAt>5000)deny();return true;
}
export async function createGithubOAuthGate({policy,clientId,clientSecret,approvedUserId,store,cryptoImpl=globalThis.crypto,clock=Date.now,fetchProvider=globalThis.fetch}={}){
 const p=trustedEdgePolicy(policy);if(typeof clientSecret!=='string'||!SECRET.test(clientSecret)||typeof store?.invoke!=='function'||typeof clock!=='function'||typeof fetchProvider!=='function'||await githubOAuthPolicyDigest({clientId,approvedUserId,externalOrigin:p.externalOrigin},cryptoImpl)!==p.accessAudienceDigestHex)deny();
 const keyHash=async(s,purpose)=>hex(await digest(cryptoImpl,'grs:oauth:'+purpose+':v1:'+s));
 const invoke=(op,body)=>deadline(()=>store.invoke(op,body),2000);
 const now=()=>{const n=clock();if(!Number.isSafeInteger(n)||n<=0)deny();return n;};
 const expires=(r,ttl)=>{const n=now();if(r?.ok!==true||!Number.isSafeInteger(r.expiresAt)||r.expiresAt<=n||r.expiresAt-n>ttl)deny();return r.expiresAt;};
 const redirectUri=p.externalOrigin+'/oauth/callback';
 const gate=Object.freeze({async admit(request){
 try{
  const u=strictRequest(request,p.externalOrigin),path=u.pathname,{outer,canonical}=cookies(request.headers.get('cookie')||'');
  const session=outer[SESSION],csrf=outer[CSRF],binding=outer[STATE];
  const current=async()=>session?await invoke('check',{sessionHash:await keyHash(session,'session')}):{ok:false};
  if(path.startsWith('/oauth/')){
   // No GRS edge headers, body on GET, or alternate query except callback.
   if([...request.headers.keys()].some(k=>k.startsWith('x-grs-'))||request.method==='GET'&&request.body!==null||path!=='/oauth/callback'&&u.search)deny();
   if(path==='/oauth/login'&&request.method==='GET')return responseOr(await current().then(r=>r.ok===true?response(303,null,{location:'/oauth/account'}):loginPage()));
   if(path==='/oauth/complete'&&request.method==='GET')return responseOr(completePage());
   if(path==='/oauth/account'&&request.method==='GET'){const r=await current();if(r.ok!==true||!csrf)return responseOr(response(303,null,{location:'/oauth/login'}));expires(r,SESSION_TTL_MS);return responseOr(accountPage(csrf));}
   if(path==='/oauth/start'){sameOriginForm(request,p.externalOrigin);if(await form(request)!=='start=1')deny();if((await current()).ok===true)return responseOr(response(303,null,{location:'/oauth/account'}));
    const state=nonce(cryptoImpl),verifier=nonce(cryptoImpl),stateHash=await keyHash(state,'state'),bindingHash=await keyHash(verifier,'pkce');
    expires(await invoke('begin',{stateHash,bindingHash}),STATE_TTL_MS);
    const authorize=new URL('https://github.com/login/oauth/authorize');
    authorize.search=new URLSearchParams({client_id:clientId,redirect_uri:redirectUri,scope:'',state,code_challenge:b64url(await digest(cryptoImpl,verifier)),code_challenge_method:'S256'}).toString();
    return responseOr(response(303,null,{location:authorize.href,cookieLines:[cookie(STATE,verifier,STATE_TTL_MS/1000,true)]}));
   }
   if(path==='/oauth/callback'&&request.method==='GET'){
    if(!binding||request.headers.get('origin')!==null&&request.headers.get('origin')!==p.externalOrigin)deny();const {code,state}=callbackQuery(u),stateHash=await keyHash(state,'state'),bindingHash=await keyHash(binding,'pkce');
    if((await invoke('consume',{stateHash,bindingHash,codeHash:await keyHash(code,'code')})).ok!==true)deny();
    let done=false;
    try{
     if(!await verifyAndRevoke({clientId,clientSecret,approvedUserId,redirectUri,code,verifier:binding,fetchProvider}))deny();
     const s=nonce(cryptoImpl),c=nonce(cryptoImpl),result=await invoke('complete',{stateHash,bindingHash,sessionHash:await keyHash(s,'session'),csrfHash:await keyHash(c,'csrf')});const end=expires(result,SESSION_TTL_MS),age=Math.floor((end-now())/1000);if(age<1)deny();done=true;
     return responseOr(response(303,null,{location:'/oauth/complete',cookieLines:[cookie(STATE,'',0,true),cookie(SESSION,s,age),cookie(CSRF,c,age),...clearEdge()]}));
    }finally{if(!done)await invoke('abort',{stateHash,bindingHash}).catch(()=>{});}
   }
   if(path==='/oauth/logout'){
    sameOriginForm(request,p.externalOrigin);if(!session||!csrf||await form(request)!=='csrf='+csrf)deny();
    if((await invoke('logout',{sessionHash:await keyHash(session,'session'),csrfHash:await keyHash(csrf,'csrf')})).ok!==true)deny();
    return responseOr(response(303,null,{location:'/oauth/login',cookieLines:[...clearOuter(),...clearEdge()]}));
   }
   deny();
  }
  const r=await current();if(r.ok!==true){if(request.method==='GET'&&!u.search&&['/','/preview','/access','/owner','/operator'].includes(path))return responseOr(response(303,null,{location:'/oauth/login'}));deny();}
  const end=expires(r,SESSION_TTL_MS),headers=new Headers(request.headers);if(canonical)headers.set('cookie',canonical);else headers.delete('cookie');
  const clean=new Request(request,{headers}),grant=Object.freeze({scope:'github-oauth-edge-admission'});GRANTS.set(grant,{gate,request:clean,issuedAt:now(),expiresAt:end});return Object.freeze({request:clean,grant});
 }catch{return responseOr(unavailable());}
 }});
 GATES.set(gate,{policy:p,clock});return gate;
}
const responseOr=response=>Object.freeze({response});
