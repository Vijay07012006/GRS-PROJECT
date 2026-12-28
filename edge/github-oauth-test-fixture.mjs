import assert from 'node:assert/strict';
import {randomBytes,webcrypto as crypto,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import http from 'node:http';
import defaultWorker,{createGithubOAuthWorkerEntrypoint,GithubOAuthState} from './github-oauth-worker-entrypoint.mjs';
import {githubOAuthPolicyDigest} from './github-oauth-gate.mjs';
import {createOAuthStateStore,STATE_TTL_MS,SESSION_TTL_MS} from './github-oauth-state.mjs';
import {createOriginAdmission,rejectOriginHttp} from './origin-admission.mjs';
import {edgeRouteRule,assertEdgeRouteHeaders} from './edge-worker-handler.mjs';
const hex=n=>randomBytes(n).toString('hex'),external='https://grs-canonical-edge-preview.synthetic-account.workers.dev',backend='https://grs-canonical-edge-preview-fixture.onrender.com',assetPaths=['/preview-assets/assets/index-fixture.js','/preview-assets/assets/index-fixture.css'];
const b64=b=>Buffer.from(b).toString('base64url'),sha=s=>createHash('sha256').update(s).digest('hex'),token=prefix=>prefix+hex(24);
function sqlite(){
 const db=new DatabaseSync(':memory:');
 return {db,storage:{sql:{exec(q,...p){const stmt=db.prepare(q);return {toArray:()=>stmt.all(...p)};}},transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}},sync:async()=>{}}};
}
function cookieJar(){const m=new Map();return {header:()=>[...m].map(([k,v])=>k+'='+v).join('; '),apply(r){for(const line of r.headers.getSetCookie()){const [pair,...attrs]=line.split('; '),i=pair.indexOf('='),name=pair.slice(0,i),v=pair.slice(i+1);if(attrs.includes('Max-Age=0'))m.delete(name);else m.set(name,v);}},get:name=>m.get(name),set:(name,v)=>m.set(name,v)};}
async function fixture(){
 const pair=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']),pub=new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)),priv=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),clientId=hex(10),clientSecret=hex(20),approvedUserId='123456789',policy={externalOrigin:external,backendOrigin:backend,keyIdHex:sha(pub),opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:await githubOAuthPolicyDigest({clientId,approvedUserId,externalOrigin:external},crypto)};
 const {db,storage}=sqlite(),doState=new GithubOAuthState({storage}),id=hex(32),binding={idFromName:()=>({toString:()=>id}),get:()=>({fetch:(url,init)=>doState.fetch(new Request(url,init))})};
 const env={GRS_WORKER_MODE:'private-synthetic-github-oauth-v1',GRS_EDGE_EXTERNAL_ORIGIN:external,GRS_EDGE_BACKEND_ORIGIN:backend,GRS_EDGE_PUBLIC_SPKI:b64(pub),GRS_EDGE_KEY_ID:policy.keyIdHex,GRS_EDGE_AUDIENCE_DIGEST:policy.accessAudienceDigestHex,GRS_EDGE_SUBJECT_ALIAS:policy.opaqueSubjectAliasHex,GRS_GITHUB_OAUTH_CLIENT_ID:clientId,GRS_GITHUB_OAUTH_CLIENT_SECRET:clientSecret,GRS_GITHUB_APPROVED_USER_ID:approvedUserId,GRS_WORKER_SIGNING_PKCS8:b64(priv),GRS_OAUTH_STATE:binding};priv.fill(0);
 const behavior={scope:'',scopesHeader:'',owner:Number(approvedUserId),revoke:204,failUser:false,tokenExtra:false},calls={token:0,user:0,revoke:0,origin:0,dispatch:0};let lastAuthorize,offset=0;
 const usedCodes=new Set();let access,refresh;
 const mockProvider=async(url,init)=>{
  assert(init.redirect==='error'&&init.cache==='no-store');
  if(url==='https://github.com/login/oauth/access_token'){
   calls.token++;const p=new URLSearchParams(init.body);assert(init.method==='POST'&&p.get('client_id')===clientId&&p.get('client_secret')===clientSecret&&p.get('redirect_uri')===external+'/oauth/callback');assert(lastAuthorize&&b64(createHash('sha256').update(p.get('code_verifier')).digest())===lastAuthorize.searchParams.get('code_challenge'));
   if(usedCodes.has(p.get('code')))return new Response('{"error":"bad_verification_code"}',{headers:{'content-type':'application/json'}});usedCodes.add(p.get('code'));
   access=token('gh'+'o_');refresh=token('gh'+'r_');
   const output={access_token:access,refresh_token:refresh,expires_in:28800,refresh_token_expires_in:15897600,scope:behavior.scope,token_type:'bearer'};if(behavior.tokenExtra)output.surplus='unexpected';if(behavior.missingScope)delete output.scope;
   return new Response(JSON.stringify(output),{headers:{'content-type':'application/json'}});
  }
  if(url==='https://api.github.com/user'){
   calls.user++;assert(init.method==='GET'&&init.headers.authorization==='Bearer '+access);
   if(behavior.failUser)throw Error('mock failure');const headers={'content-type':'application/json'};if(behavior.scopesHeader!==null)headers['x-oauth-scopes']=behavior.scopesHeader;
   return new Response(JSON.stringify({id:behavior.owner,type:'User',login:'fictional'}),{headers});
  }
  if(url==='https://api.github.com/applications/'+clientId+'/grant'){
   calls.revoke++;assert(init.method==='DELETE'&&init.headers.authorization==='Basic '+btoa(clientId+':'+clientSecret)&&JSON.parse(init.body).access_token===access);return new Response(null,{status:behavior.revoke});
  }
  throw Error('unexpected transport');
 };
 const ledger=new Set(),admission=createOriginAdmission({policy,publicKeySpki:pub,assetPaths,edgeRouteRule,assertEdgeRouteHeaders,reserveQuota:async()=>true,reserveNonce:async row=>{if(ledger.has(row.nonceDigest))return false;ledger.add(row.nonceDigest);return true;}});
 const server=http.createServer(async(req,res)=>{const r=await admission.admit(req);if(r.status!=='admitted')return rejectOriginHttp(req,res,r);const v=admission.take(r.token);assert(v.headers.every(([k,val])=>!k.includes('oauth')&&!k.includes('authorization')&&!val.includes('__Host-grs_oauth')));calls.dispatch++;res.setHeader('content-type',v.target==='/api/pilot/login'?'application/json':'text/html');res.end(v.target==='/api/pilot/login'?'{}':'<h1>synthetic</h1>');});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const rawSend=(url,init)=>new Promise((resolve,reject)=>{const u=new URL(url);assert(u.origin===backend);const r=http.request({host:'127.0.0.1',port:server.address().port,path:u.pathname+u.search,method:init.method,headers:['host',u.host,...[...init.headers].flat()],signal:init.signal},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:res.headers})));});r.on('error',reject);r.end(init.body?Buffer.from(init.body):undefined);});
 const app=createGithubOAuthWorkerEntrypoint({assetManifest:{assetPaths,digest:hex(32)},cryptoImpl:crypto,clock:()=>Date.now()+offset,fetchProvider:mockProvider,fetchOrigin:(url,init)=>{calls.origin++;return rawSend(url,init);}});
 const jar=cookieJar();
 async function call(path,{method='GET',body,headers={},base=external,cookies=true,apply=true,ctx}={}){
  const h=new Headers(headers);if(cookies&&jar.header())h.set('cookie',jar.header());const request=new Request(base+path,{method,headers:h,...(body===undefined?{}:{body})});const r=await app.fetch(request,env,ctx);if(apply)jar.apply(r);return r;
 }
 async function start(){const r=await call('/oauth/start',{method:'POST',body:'start=1',headers:{origin:external,'sec-fetch-site':'same-origin','content-type':'application/x-www-form-urlencoded'}});if(r.status===303){const loc=r.headers.get('location');if(loc?.startsWith('https://github.com/')){lastAuthorize=new URL(loc);assert(lastAuthorize.searchParams.get('scope')===''&&lastAuthorize.searchParams.get('code_challenge_method')==='S256'&&lastAuthorize.searchParams.get('redirect_uri')===external+'/oauth/callback');return lastAuthorize.searchParams.get('state');}}return null;}
 const callback=(state,code=hex(10),opts={})=>call('/oauth/callback?code='+code+'&iss='+encodeURIComponent('https://github.com/login/oauth')+'&state='+state,opts);
 return {app,env,jar,behavior,calls,call,start,callback,rawSend,db,storage,policy,noteAuthorize:url=>{lastAuthorize=new URL(url);},advance:ms=>offset+=ms,close:async()=>{admission.dispose();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));db.close();}};
}
const formHeaders={origin:external,'sec-fetch-site':'same-origin','content-type':'application/x-www-form-urlencoded'};

export {fixture,sqlite,hex,b64,external,backend,formHeaders};
