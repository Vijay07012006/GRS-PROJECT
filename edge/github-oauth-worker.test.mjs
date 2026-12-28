import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import defaultWorker from './github-oauth-worker-entrypoint.mjs';
import {createOAuthStateStore,STATE_TTL_MS,SESSION_TTL_MS} from './github-oauth-state.mjs';
import {fixture,sqlite,hex,b64,external,backend,formHeaders} from './github-oauth-test-fixture.mjs';
test('actual OAuth Worker entrypoint + SQLite state + actual raw signed B2; PKCE, revoke, cookie and no direct bypass',async()=>{
 const f=await fixture();try{
  const unsigned=await f.rawSend(backend+'/preview',{method:'GET',headers:new Headers()});assert.equal(unsigned.status,403);assert.equal(f.calls.dispatch,0);
  assert.equal((await f.call('/preview',{ctx:{access:{aud:'spoof',getIdentity:async()=>({email:'spoof@example.invalid'})}}})).status,303);assert.equal(f.calls.origin,0);
  for(const path of ['/owner','/operator']){const denied=await f.call(path,{cookies:false});assert.equal(denied.status,303);assert.equal(denied.headers.get('location'),'/oauth/login');assert.equal(denied.headers.get('cache-control'),'no-store, private');}
  for(const path of ['/owner?next=/operator','/api/pilot/session','/preview-assets/assets/index-fixture.js'])assert.equal((await f.call(path,{cookies:false})).status,403);
  assert.equal((await f.call('/owner',{method:'POST',body:'ignored',cookies:false})).status,403);assert.equal(f.calls.origin,0);
  assert.equal((await f.call('/oauth/login')).status,200);
  assert.equal((await f.call('/oauth/start',{method:'GET'})).status,403);assert.equal((await f.call('/oauth/start',{method:'POST',body:'start=1',headers:{...formHeaders,origin:'https://other.invalid'}})).status,403);
  const state=await f.start();assert(state);const verifier=f.jar.get('__Host-grs_oauth_state');assert(verifier);
  assert.equal(await f.start(),null); // single outstanding
  assert.equal((await f.callback(state,hex(10),{cookies:false})).status,403);assert.equal(f.calls.token,0);
  const code=hex(10),r=await f.callback(state,code);assert.equal(r.status,303);assert.equal(r.headers.get('location'),'/oauth/complete');assert.equal(r.headers.get('referrer-policy'),'no-referrer');assert.equal(f.calls.token,1);assert.equal(f.calls.user,1);assert.equal(f.calls.revoke,1);assert(r.headers.getSetCookie().some(c=>c.startsWith('__Host-grs_oauth_session=')&&c.includes('HttpOnly')&&c.includes('SameSite=Strict')));
  assert.equal((await f.callback(state,code,{headers:{cookie:'__Host-grs_oauth_state='+verifier},cookies:false})).status,403);assert.equal(f.calls.token,1);
  assert.equal((await f.call('/oauth/complete')).status,200);assert.equal((await f.call('/oauth/account')).status,200);
  const preview=await f.call('/preview');assert.equal(preview.status,200);assert.equal(f.calls.dispatch,1);
  const body=JSON.stringify({fictional:true});assert.equal((await f.call('/api/pilot/login',{method:'POST',body,headers:{origin:external,'sec-fetch-site':'same-origin','content-type':'application/json','x-grs-pilot':'1'}})).status,200);
  assert.equal(f.calls.dispatch,2);assert.equal((await f.call('/preview',{base:'https://alias.synthetic-account.workers.dev'})).status,403);
  assert.equal((await f.call('/oauth/logout')).status,403);const csrf=f.jar.get('__Host-grs_oauth_csrf');
  assert.equal((await f.call('/oauth/logout',{method:'POST',body:'csrf='+csrf,headers:{...formHeaders,'sec-fetch-site':'cross-site'}})).status,403);
  assert.equal((await f.call('/oauth/logout',{method:'POST',body:'csrf=wrong',headers:formHeaders})).status,403);
  assert.equal((await f.call('/preview')).status,200);
  const previous=f.jar.header();const out=await f.call('/oauth/logout',{method:'POST',body:'csrf='+csrf,headers:formHeaders});assert.equal(out.status,303);assert.equal(f.jar.header(),'');
  assert.equal((await f.call('/preview',{cookies:false,headers:{cookie:previous}})).status,303);assert.equal((await f.call('/preview',{cookies:false,headers:{cookie:'__Host-grs_edge_session='+b64(randomBytes(32))}})).status,303);
  assert.equal(f.calls.dispatch,3);
 }finally{await f.close();}
});
test('wrong account, surplus/omitted scope, missing scope header, extra provider authorization and revoke failure never issue sessions',async()=>{
 for(const changes of [{owner:999},{scope:'repo'},{missingScope:true},{scopesHeader:null},{scopesHeader:'read:user'},{tokenExtra:true},{revoke:422},{failUser:true}]){
  const f=await fixture();try{Object.assign(f.behavior,changes);const state=await f.start();assert(state);const r=await f.callback(state);assert.equal(r.status,403);assert.equal(f.jar.get('__Host-grs_oauth_session'),undefined);assert.equal(f.calls.revoke,1);assert.equal(f.calls.origin,0);assert.equal((await f.call('/preview')).status,303);}finally{await f.close();}
 }
});
test('callback malformed/duplicate query, forged cookie/state, GET logout, login attempts while owner active, expiry and state/code replay',async()=>{
 const f=await fixture();try{
  const state=await f.start();assert(state);const code=hex(10);
  const base='/oauth/callback?code='+code+'&state='+state,issuer='&iss='+encodeURIComponent('https://github.com/login/oauth');
  for(const path of [base,base+'&iss='+encodeURIComponent('https://other.invalid'),base+'&iss='+encodeURIComponent('https://github.com'),base+'&iss=%ZZ',base+issuer+issuer,base+issuer+'&unknown=x',base+issuer+'&state='+state,'/oauth/callback?code='+code+'&state=%'+state+issuer,'/oauth/callback?code='+code+'&state='+b64(randomBytes(32))+issuer])assert.equal((await f.call(path)).status,403);
  assert.equal((await f.call(base+issuer,{cookies:false,headers:{cookie:'__Host-grs_oauth_state='+b64(randomBytes(32))}})).status,403);assert.equal(f.calls.token,0);
  assert.equal((await f.callback(state,code)).status,303);const existing=f.jar.header();
  assert.equal((await f.call('/oauth/start',{cookies:false,method:'POST',body:'start=1',headers:formHeaders})).status,403);assert.equal(f.jar.header(),existing);
  assert.equal((await f.call('/oauth/callback?code='+hex(10)+'&state='+b64(randomBytes(32)),{cookies:false})).status,403);assert.equal((await f.call('/preview')).status,200);
  f.advance(SESSION_TTL_MS+1000);assert.equal((await f.call('/preview')).status,403);
 }finally{await f.close();}
});
test('actual SQLite transaction store expiry, restart, one-use state and code, session single-flight and fixed rate cap',()=>{
 const {db,storage}=sqlite();let now=Date.now();
 try{let s=createOAuthStateStore(storage,{clock:()=>now}),a={stateHash:hex(32),bindingHash:hex(32)},codeHash=hex(32);
  assert(s.invoke('begin',a).ok);assert(!s.invoke('begin',{stateHash:hex(32),bindingHash:hex(32)}).ok);
  assert(!s.invoke('consume',{...a,bindingHash:hex(32),codeHash}).ok);assert(s.invoke('consume',{...a,codeHash}).ok);
  s=createOAuthStateStore(storage,{clock:()=>now});assert(!s.invoke('consume',{...a,codeHash}).ok);
  assert(s.invoke('abort',a).ok);
  const b={stateHash:hex(32),bindingHash:hex(32)};assert(s.invoke('begin',b).ok);assert(!s.invoke('consume',{...b,codeHash}).ok);
  assert(s.invoke('consume',{...b,codeHash:hex(32)}).ok);
  const sessionHash=hex(32),csrfHash=hex(32);assert(s.invoke('complete',{...b,sessionHash,csrfHash}).ok);assert(!s.invoke('complete',{...b,sessionHash:hex(32),csrfHash:hex(32)}).ok);assert(!s.invoke('begin',a).ok);
  assert(s.invoke('check',{sessionHash}).ok);assert(!s.invoke('logout',{sessionHash,csrfHash:hex(32)}).ok);assert(s.invoke('check',{sessionHash}).ok);assert(s.invoke('logout',{sessionHash,csrfHash}).ok);assert(!s.invoke('check',{sessionHash}).ok);
  now+=STATE_TTL_MS+1000;const c={stateHash:hex(32),bindingHash:hex(32)};assert(s.invoke('begin',c).ok);now+=STATE_TTL_MS+1;assert(!s.invoke('consume',{...c,codeHash:hex(32)}).ok);
  for(let i=0;i<5;i++){const x={stateHash:hex(32),bindingHash:hex(32)};assert(s.invoke('begin',x).ok);assert(s.invoke('consume',{...x,codeHash:hex(32)}).ok);assert(s.invoke('abort',x).ok);}assert(!s.invoke('begin',{stateHash:hex(32),bindingHash:hex(32)}).ok);
 }finally{db.close();}
});
test('inert default and mixed env wrong policy/host never reach any transport',async()=>{
 const f=await fixture();try{
  assert.equal((await defaultWorker.fetch(new Request(external+'/'),{},{})).status,503);
  const r=await f.app.fetch(new Request(external+'/'),{...f.env,GRS_WORKER_ACCESS_AUDIENCE:'fixture'},{});assert.equal(r.status,503);
  assert.equal((await f.app.fetch(new Request(external+'/'),{...f.env,GRS_EDGE_AUDIENCE_DIGEST:hex(32)},{})).status,503);
  assert.equal(f.calls.origin,0);assert.equal(f.calls.token,0);
 }finally{await f.close();}
});

test('oversized or stalled native login form stream is cancelled before state/provider admission',async()=>{
 const f=await fixture();try{
  for(const oversized of [true,false]){
   let cancelled=false;const body=new ReadableStream({start(controller){if(oversized)controller.enqueue(new Uint8Array(257));},cancel(){cancelled=true;}});
   const req=new Request(external+'/oauth/start',{method:'POST',headers:formHeaders,body,duplex:'half'});
   const r=await f.app.fetch(req,f.env,{});assert.equal(r.status,403);assert(cancelled);
  }
  assert.equal(f.calls.token,0);assert.equal(f.calls.origin,0);assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM oauth_attempt').get().n,0);
 }finally{await f.close();}
});

test('durable client stub never crosses request I/O scope',async()=>{
 const f=await fixture();try{
  let requestScope=0;const binding=f.env.GRS_OAUTH_STATE;
  f.env.GRS_OAUTH_STATE={idFromName:binding.idFromName,get(id){
   const scope=requestScope,stub=binding.get(id);
   return {fetch(url,init){if(scope!==requestScope)throw Error('request scoped I/O refused');return stub.fetch(url,init);}};
  }};
  requestScope++;assert.equal((await f.call('/oauth/login')).status,200);
  requestScope++;const state=await f.start();assert(state);
  requestScope++;assert.equal((await f.callback(state)).status,303);
  requestScope++;assert.equal((await f.call('/preview')).status,200);
  requestScope++;const csrf=f.jar.get('__Host-grs_oauth_csrf');
  assert.equal((await f.call('/oauth/logout',{method:'POST',headers:formHeaders,body:'csrf='+csrf})).status,303);
  requestScope++;assert.equal((await f.call('/preview')).status,303);
 }finally{await f.close();}
});
