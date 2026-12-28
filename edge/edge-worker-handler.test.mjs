import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto as crypto} from 'node:crypto';
import {createEdgeWorkerHandler,edgeRouteRule} from './edge-worker-handler.mjs';
import {edgePublicKeyId,fieldsFromWireHeaders,verifyEdgeRequest} from './edge-request-protocol.mjs';
const text=new TextEncoder(), now=1800000000000;
const rand=n=>Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('hex');
const token=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
const email='reviewer@example.invalid', audience=rand(32), stable='synthetic-id';
const keys=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
const publicKeySpki=new Uint8Array(await crypto.subtle.exportKey('spki',keys.publicKey));
const policy={externalOrigin:'https://review.example.workers.dev',backendOrigin:'https://grs-canonical-edge-preview-review.onrender.com',
 keyIdHex:await edgePublicKeyId(publicKeySpki,crypto),opaqueSubjectAliasHex:rand(32),
 accessAudienceDigestHex:Buffer.from(await crypto.subtle.digest('SHA-256',text.encode(audience))).toString('hex')};
const ctx={access:{aud:audience,getIdentity:async()=>({email,user_uuid:stable})}};
const asset='/preview-assets/assets/index-AbCd.js', args={policy,privateKey:keys.privateKey,publicKeySpki,accessAudience:audience,approvedEmail:email,approvedStableId:stable,assetPaths:[asset],clock:()=>now,cryptoImpl:crypto};
const req=(path,method='GET',headers={},body)=>new Request(policy.externalOrigin+path,{method,headers,...(body===undefined?{}:{body})});
const form=path=>req(path,'POST',{origin:policy.externalOrigin,'content-type':'application/x-www-form-urlencoded'},'key='+rand(32));
const api=(path,headers={},body)=>req(path,body===undefined?'GET':'POST',{'x-grs-pilot':'1','sec-fetch-site':'same-origin',...(body===undefined?{}:{origin:policy.externalOrigin,'content-type':'application/json'}),...headers},body);
const json=(status=200,headers={})=>new Response('{}',{status,headers:{'content-type':'application/json; charset=utf-8',...headers}});
async function harness(reply=()=>json()){
 const calls=[];const handler=await createEdgeWorkerHandler({...args,fetchOrigin:async(url,init)=>{calls.push({url,init});return reply(url,init);}});
 return {calls,handler};
}
test('exact Access audience and identity, no origin calls for any denied context/alias',async()=>{
 const {handler,calls}=await harness();
 for(const value of [undefined,{}, {access:{aud:rand(32),getIdentity:ctx.access.getIdentity}}, {access:{aud:audience,getIdentity:async()=>({email:'other@example.invalid',user_uuid:stable})}}, {access:{aud:audience,getIdentity:async()=>({email})}}, {access:{aud:audience,getIdentity:async()=>{throw Error('hidden');}}}])assert.equal((await handler(api('/api/pilot/session'),value)).status,403);
 assert.equal((await handler(new Request('https://wrong.example.workers.dev/api/pilot/session',{headers:{'x-grs-pilot':'1'}}),ctx)).status,403);
 assert.equal(calls.length,0);
 assert.equal((await handler(api('/api/pilot/session'),ctx)).status,200);assert.equal(calls.length,1);
 await assert.rejects(createEdgeWorkerHandler({...args,accessAudience:rand(32)}));
});
test('route, method, query and unrelated headers deny; explicit manifest only',async()=>{
 const {handler,calls}=await harness();
 const bad=[req('/health'),req('/api/users'),req('/preview-assets/assets/other.js'),req('/preview','HEAD'),req('/preview','OPTIONS'),req('/preview?x=1'),req('/preview%2f'),req('//preview'),req('/api/pilot/session','GET'),api('/api/pilot/session',{'x-grs-preview-operator':'1'}),api('/api/pilot/session',{'x-grs-unknown':'1'}),api('/api/pilot/session',{'x-grs-edge-version':'1'}),api('/api/pilot/session',{'x-grs-pilot':'1, 1'}),api('/api/pilot/session',{'x-http-method-override':'POST'}),api('/api/pilot/login',{'content-encoding':'gzip'},'{}'),api('/api/pilot/login',{origin:'https://foreign.invalid'},'{}'),api('/api/pilot/login',{origin:'null'},'{}'),api('/api/pilot/login',{'content-type':'text/plain'},'{}'),api('/api/pilot/login',{'content-length':'1'},'{}'),api('/api/pilot/login',{},'x'.repeat(8193)),req('/api/preview/operator/context')];
 for(const request of bad)assert.equal((await handler(request,ctx)).status,403,request.method+' '+new URL(request.url).pathname);
 assert.equal(calls.length,0);
 assert.equal(edgeRouteRule('GET',asset,[asset]).type,'js');
 assert.equal(edgeRouteRule('GET','/preview-assets/assets/font-Ab.woff2',['/preview-assets/assets/font-Ab.woff2']).type,'woff2');
 assert.throws(()=>edgeRouteRule('GET',asset,[]));
});
test('all five app headers plus exact bytes/cookie hash are signed, only constructed origin headers forwarded',async()=>{
 const {handler,calls}=await harness();const t=token(),c=token();
 const requests=[
 api('/api/pilot/login',{'cookie':'CF_Authorization='+rand(32)+'; __Host-grs_edge_csrf='+c,'authorization':'Bearer '+rand(32),'x-forwarded-for':'192.0.2.1','cf-access-authenticated-user-email':email},'{}'),
 api('/api/pilot/logout',{'x-grs-csrf':t},'{}'),
 api('/api/pilot/owner/mailbox/verify',{'x-grs-ceremony-csrf':t},'{}'),
 api('/api/pilot/account/verify',{'x-grs-account-csrf':t},'{}'),
 req('/api/preview/operator/proof','POST',{'x-grs-preview-operator':'1',origin:policy.externalOrigin,'content-type':'application/json'},'{}')];
 for(const request of requests)assert.equal((await handler(request,ctx)).status,200);
 for(const [i,{url,init}] of calls.entries()){
  const headers=[...init.headers], target=url.slice(policy.backendOrigin.length);
  const wire=await fieldsFromWireHeaders({policy,method:init.method,target,headers,cryptoImpl:crypto});
  assert.equal(await verifyEdgeRequest({...wire,publicKeySpki,policy,request:{method:init.method,target,headers,body:new Uint8Array(init.body)},clock:()=>now,cryptoImpl:crypto}),true);
  assert.equal(init.redirect,'manual');assert.equal(init.cache,'no-store');assert.equal(new URL(url).origin,policy.backendOrigin);
  for(const h of ['authorization','x-forwarded-for','cf-access-authenticated-user-email'])assert.equal(init.headers.has(h),false);
  assert.equal(init.headers.get('cookie'),i===0?'__Host-grs_edge_csrf='+c:null);
  const field=['xGrsPilotOrEmpty','xGrsCsrfOrEmpty','xGrsCeremonyCsrfOrEmpty','xGrsAccountCsrfOrEmpty','xGrsPreviewOperatorOrEmpty'][i];
  assert.equal(wire.fields[field],i===0||i===4?'1':t);
 }
 assert.equal(new Set(calls.map(c=>c.init.headers.get('x-grs-edge-nonce'))).size,5);
});
test('manual relative redirects only, no replay, header leakage, or auto retry',async()=>{
 const {handler,calls}=await harness(()=>new Response('discard',{status:303,headers:{location:'/preview','x-grs-edge-signature':rand(32),'access-control-allow-origin':'*','cf-access-jwt-assertion':rand(32)}}));
 const result=await handler(form('/access'),ctx);
 assert.equal(result.status,303);assert.equal(result.headers.get('location'),'/preview');assert.equal(await result.text(),'');
 for(const h of ['x-grs-edge-signature','access-control-allow-origin','cf-access-jwt-assertion'])assert.equal(result.headers.has(h),false);
 assert.equal(calls.length,1);
 for(const location of ['https://other.invalid','//other.invalid','/api/pilot/session','/operator','/preview?foo=1']){
  const h=await harness(()=>new Response(null,{status:303,headers:{location}}));assert.equal((await h.handler(form('/access'),ctx)).status,503);assert.equal(h.calls.length,1);
 }
 const h=await harness(()=>{throw Error('network');});assert.equal((await h.handler(api('/api/pilot/login',{},'{}'),ctx)).status,503);assert.equal(h.calls.length,1);
 const slow=await createEdgeWorkerHandler({...args,timeoutMs:5,fetchOrigin:async()=>new Promise(()=>{})});
 assert.equal((await slow(api('/api/pilot/login',{},'{}'),ctx)).status,503);
});
test('preserve only exact edge cookie headers, expiry, independent access/operator; generic private errors',async()=>{
 const t=token(),c=token(), date='Thu, 01 Jan 1970 00:00:00 GMT';
 const valid=['__Host-grs_edge_session='+t+'; Max-Age=28800; Path=/; HttpOnly; Secure; SameSite=Strict',
  '__Host-grs_edge_csrf='+c+'; Max-Age=28800; Path=/; Secure; SameSite=Strict',
  '__Host-grs_edge_account=; Path=/; Expires='+date+'; HttpOnly; Secure; SameSite=Strict'];
 const response=lines=>{const h=new Headers({'content-type':'application/json','cache-control':'public','date':'Wed, 15 Jan 2025 00:00:00 GMT'});for(const line of lines)h.append('set-cookie',line);return new Response('{}',{headers:h});};
 const {handler}=await harness(()=>response(valid));const out=await handler(api('/api/pilot/login',{},'{}'),ctx);
 assert.equal(out.status,200);assert.deepEqual(out.headers.getSetCookie(),valid);
 assert.equal(out.headers.get('cache-control'),'no-store, private');assert.equal(out.headers.get('referrer-policy'),'no-referrer');assert.match(out.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.equal(out.headers.get('date'),'Wed, 15 Jan 2025 00:00:00 GMT');
 for(const altered of [[valid[0],valid[0]],[valid[0].replace('Secure; ','')],[valid[0].replace('Path=/','Domain=example.invalid; Path=/')],[valid[0].replace('grs_edge','grs_pilot')],[valid[0].replace('SameSite=Strict','SameSite=Lax')],[valid[1].replace('Secure;','HttpOnly; Secure;')],[valid[2].replace(date,'Wed, 15 Jan 2025 00:00:00 GMT')],['CF_Authorization='+t+'; Path=/; Secure; SameSite=Strict']]){
  const h=await harness(()=>response(altered));const r=await h.handler(api('/api/pilot/login',{},'{}'),ctx);assert.equal(r.status,503);assert.equal(r.headers.has('set-cookie'),false);
 }
 const h=await harness(()=>new Response('<script>bad</script>',{headers:{'content-type':'text/html'}}));assert.equal((await h.handler(api('/api/pilot/session'),ctx)).status,503);
});

test('scope-specific grievance limits carry maximum multilingual and escaped text with exact signatures',async()=>{
 const {GRIEVANCE_REQUEST_BYTES}=await import('../server/workflow/grievance-transport-limits.mjs');
 const org=rand(12),caseId=rand(12),student='/api/pilot/grievances/'+org+'/student/cases',staff='/api/pilot/grievances/'+org+'/staff/cases/'+caseId+'/transition',csrf={'x-grs-csrf':token()};
 const {handler,calls}=await harness();
 const bodies=[JSON.stringify({title:'शिक्षा'.repeat(20),description:'学'.repeat(5000),category:'academic'}),JSON.stringify({title:'\ud800'.repeat(160),description:'\ud800'.repeat(5000),category:'academic'}),JSON.stringify({action:'request_information',expectedRevision:12,input:{note:'\ud800'.repeat(2000)}})];
 for(const [i,body] of bodies.entries()){
  assert(Buffer.byteLength(body)>8192&&Buffer.byteLength(body)<=GRIEVANCE_REQUEST_BYTES);
  const route=i===2?staff:student;
  assert.equal((await handler(api(route,csrf,body),ctx)).status,200);
  const {url,init}=calls.at(-1),headers=[...init.headers],target=url.slice(policy.backendOrigin.length);
  const wire=await fieldsFromWireHeaders({policy,method:'POST',target,headers,cryptoImpl:crypto});
  assert.equal(await verifyEdgeRequest({...wire,publicKeySpki,policy,request:{method:'POST',target,headers,body:new Uint8Array(init.body)},clock:()=>now,cryptoImpl:crypto}),true);
  assert.equal(new TextDecoder().decode(init.body),body);
 }
 assert.equal(edgeRouteRule('POST',student).max,GRIEVANCE_REQUEST_BYTES);
 for(const path of [student,staff])assert.equal((await handler(api(path,csrf,'x'.repeat(GRIEVANCE_REQUEST_BYTES+1)),ctx)).status,403);
 assert.equal((await handler(api('/api/pilot/login',{},'x'.repeat(8193)),ctx)).status,403);
 assert.equal(calls.length,3);
});

test('bounded worst-case grievance history survives read and transition; unrelated and error caps stay strict',async()=>{
 const {GRIEVANCE_DETAIL_RESPONSE_BYTES}=await import('../server/workflow/grievance-transport-limits.mjs');
 const {MAX_CASE_EVENTS}=await import('../server/workflow/policy.js');
 const org=rand(12),id=rand(12),csrf={'x-grs-csrf':token()},cases='/api/pilot/grievances/'+org+'/staff/cases',detail=cases+'/'+id;
 // Maximum six-byte JSON escapes per UTF-16 unit plus generous valid DTO
 // metadata. The HTTP DTO only emits one role-visible note per event.
 const note='\ud800'.repeat(2000),history=[
  {kind:'submitted',actorRole:'Student',to:'submitted',revision:0,at:new Date(0)},
  {kind:'triage',actorRole:'Triage',from:'submitted',to:'triaged',revision:1,at:new Date(0)},
  {kind:'assign',actorRole:'Triage',from:'triaged',to:'assigned',revision:2,at:new Date(0)},
  {kind:'start',actorRole:'Resolver',from:'assigned',to:'in_progress',revision:3,at:new Date(0)},
  ...Array.from({length:MAX_CASE_EVENTS-4},(_,offset)=>{const revision=offset+4,request=offset%2===0;return {kind:request?'request_information':'provide_information',actorRole:request?'Resolver':'Student',from:request?'in_progress':'awaiting_student',to:request?'awaiting_student':'in_progress',revision,note,at:new Date(0)};})];
 const body=JSON.stringify({id,title:'\ud800'.repeat(160),description:'\ud800'.repeat(5000),category:'academic',state:'in_progress',priority:'normal',revision:MAX_CASE_EVENTS-1,departmentId:rand(12),assigneeId:rand(12),dueAt:new Date(0),slaState:'on_track',slaTargetHours:720,createdAt:new Date(0),updatedAt:new Date(0),events:history,feedback:{rating:5,note,submittedAt:new Date(0)}});
 assert(Buffer.byteLength(body)>262144&&Buffer.byteLength(body)<=GRIEVANCE_DETAIL_RESPONSE_BYTES);
 const h=await harness(()=>new Response(body,{headers:{'content-type':'application/json'}}));
 for(const request of [api(detail,csrf),api(detail+'/transition',csrf,'{}')]){
  const result=await h.handler(request,ctx);assert.equal(result.status,200);assert.equal((await result.json()).events.length,MAX_CASE_EVENTS);
 }
 for(const path of [cases,detail+'/audit','/api/pilot/session'])assert.equal((await h.handler(api(path,path.endsWith('/session')?{}:csrf),ctx)).status,503);
 const error=await harness(()=>new Response(body,{status:403,headers:{'content-type':'application/json'}}));assert.equal((await error.handler(api(detail,csrf),ctx)).status,503);
 const oversized=await harness(()=>new Response('x'.repeat(GRIEVANCE_DETAIL_RESPONSE_BYTES+1),{headers:{'content-type':'application/json'}}));assert.equal((await oversized.handler(api(detail,csrf),ctx)).status,503);
});
