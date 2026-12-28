// C3 combined synthetic transport exercise only. No production runtime import,
// real identities, network destination override or external provider requests.
import assert from 'node:assert/strict';
import http from 'node:http';
import {randomBytes,webcrypto as crypto} from 'node:crypto';
import {createEdgeWorkerHandler,edgeRouteRule,assertEdgeRouteHeaders} from './edge-worker-handler.mjs';
import {edgePublicKeyId,trustedEdgePolicy} from './edge-request-protocol.mjs';
import {createOriginAdmission,rejectOriginHttp} from './origin-admission.mjs';
const hex=n=>randomBytes(n).toString('hex');
const token=()=>randomBytes(32).toString('base64url');
const externalOrigin='https://fixture.synthetic-account.workers.dev';
const backendOrigin='https://grs-canonical-edge-preview-fixture.onrender.com';
const email='reviewer@example.invalid';
const stable='synthetic-reviewer';
const asset='/preview-assets/assets/fixture.js';
const text=new TextEncoder();
export async function exerciseCombinedEdge({primary,secondary,reopen,inspect}){
 assert.equal(typeof primary,'function');assert.equal(typeof secondary,'function');assert.equal(typeof reopen,'function');assert.equal(typeof inspect,'function');
 const pair=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
 const publicKeySpki=new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)),aud=hex(32),csrf=token();
 const policy=trustedEdgePolicy({keyIdHex:await edgePublicKeyId(publicKeySpki,crypto),externalOrigin,backendOrigin,opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:Buffer.from(await crypto.subtle.digest('SHA-256',text.encode(aud))).toString('hex')});
 const context={access:{aud,getIdentity:async()=>({email,user_uuid:stable})}};
 const expectedCookie='__Host-grs_edge_csrf='+csrf, issuedSession=token(),issuedCsrf=token();
 const grievanceTarget='/api/pilot/grievances/'+hex(12)+'/student/cases',grievanceBody=JSON.stringify({title:'Synthetic grievance',description:'学'.repeat(5000),category:'academic'});
 let quotaCount=0,dispatches=0,originCalls=0,next=0,captured=null,replicaResults=null,repeat=false,reopened=null,server;
 const admissions=[];
 const base={policy,publicKeySpki,assetPaths:[asset],edgeRouteRule,assertEdgeRouteHeaders,reserveQuota:async()=>{quotaCount++;return true;}};
 const makeAdapter=reserveNonce=>createOriginAdmission({...base,reserveNonce});
 admissions.push(makeAdapter(primary),makeAdapter(secondary));
 const observations=[];
 const send=(target,method,headers,body,signal)=>new Promise((resolve,reject)=>{
  assert.equal(server.address().address,'127.0.0.1');
  const request=http.request({host:'127.0.0.1',port:server.address().port,path:target,method,headers:['Host',new URL(backendOrigin).host,...headers.flat()],agent:false,signal},res=>{
   const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>{const out=new Headers();for(let i=0;i<res.rawHeaders.length;i+=2)out.append(res.rawHeaders[i],res.rawHeaders[i+1]);resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:out}));});
   res.on('error',reject);
  });
  request.once('error',reject);request.end(body);
 });
 try{
  server=http.createServer({maxHeaderSize:32768},async(req,res)=>{
   const a=admissions[next++%admissions.length],result=await a.admit(req);
   if(result.status!=='admitted')return rejectOriginHttp(req,res,result);
   const request=a.take(result.token);dispatches++;
   observations.push({target:request.target,method:request.method,headers:request.headers,body:request.body});
   // Deliberate inert fixture reply only; no session, account, school, role,
   // login or business authorization. Cookie values are random wire fixtures.
   res.setHeader('X-GRS-Edge-Signature',hex(32));
   res.setHeader('Access-Control-Allow-Origin','*');
   if(request.target==='/access'){
    res.statusCode=303;res.setHeader('Location','/preview');res.end();return;
   }
   if(request.target==='/preview'){res.setHeader('Content-Type','text/html');res.end('<!doctype html><title>Synthetic transport fixture</title>');return;}
   if(request.target==='/api/pilot/login'){
    res.setHeader('Content-Type','application/json');res.setHeader('Set-Cookie',[
     '__Host-grs_edge_session='+issuedSession+'; Max-Age=300; Path=/; HttpOnly; Secure; SameSite=Strict',
     '__Host-grs_edge_csrf='+issuedCsrf+'; Max-Age=300; Path=/; Secure; SameSite=Strict'
    ]);res.end('{"syntheticTransport":true}');return;
   }
   if(request.target===grievanceTarget){res.statusCode=201;res.setHeader('Content-Type','application/json');res.end('{"syntheticTransport":true}');return;}
   res.statusCode=403;res.setHeader('Content-Type','application/json');res.end('{"error":"UNAVAILABLE"}');
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const handler=await createEdgeWorkerHandler({policy,privateKey:pair.privateKey,publicKeySpki,accessAudience:aud,approvedEmail:email,approvedStableId:stable,assetPaths:[asset],cryptoImpl:crypto,fetchOrigin:async(url,init)=>{
   originCalls++;
   assert.equal(init.redirect,'manual');assert.equal(init.cache,'no-store');
   const u=new URL(url);assert.equal(u.origin,backendOrigin);assert.equal(u.href,backendOrigin+u.pathname+u.search);
   const headers=[...init.headers];const body=init.body?Buffer.from(init.body):Buffer.alloc(0),target=u.pathname+u.search;
   for(const h of ['authorization','cf-access-jwt-assertion','cf-access-authenticated-user-email','x-forwarded-for','forwarded'])assert.equal(init.headers.has(h),false);
   if(repeat){
    captured={target,method:init.method,headers,body};
    const responses=await Promise.all([send(target,init.method,headers,body,init.signal),send(target,init.method,headers,body,init.signal)]);
    replicaResults=responses.map(v=>v.status).sort();
    return responses.find(v=>v.status===200)??responses[0];
   }
   return send(target,init.method,headers,body,init.signal);
  }});
  const request=(path,method='GET',headers={},body)=>new Request(externalOrigin+path,{method,headers,...(body===undefined?{}:{body})});
  const login=()=>request('/api/pilot/login','POST',{'origin':externalOrigin,'sec-fetch-site':'same-origin','content-type':'application/json','x-grs-pilot':'1','cookie':'CF_Authorization='+token()+'; '+expectedCookie,'authorization':'Bearer '+token(),'cf-access-jwt-assertion':token(),'cf-access-authenticated-user-email':email,'x-forwarded-for':'192.0.2.6','forwarded':'for=192.0.2.6'},JSON.stringify({email:'synthetic@example.invalid'}));
  // Direct origin without signed envelope never touches quota, nonce or dispatch.
  assert.equal((await send('/api/pilot/login','POST',[['origin',externalOrigin],['x-grs-pilot','1'],['content-type','application/json']],Buffer.from('{}'))).status,403);
  assert.equal((await send('/preview','GET',[],undefined)).status,403);
  assert.equal(quotaCount,0);assert.equal(await inspect(),0);assert.equal(dispatches,0);
  assert.equal((await handler(login(),{})).status,403);
  assert.equal((await handler(login(),{access:{aud:hex(32),getIdentity:context.access.getIdentity}})).status,403);
  assert.equal((await handler(login(),{access:{aud,getIdentity:async()=>({email:'different@example.invalid',user_uuid:stable})}})).status,403);
  assert.equal(originCalls,0);assert.equal(await inspect(),0);
  // The actual B1 handler signs every hop. Follow only the private relative
  // redirect with a separate browser-like request and fresh signature.
  const gate=await handler(request('/access','POST',{'origin':externalOrigin,'content-type':'application/x-www-form-urlencoded'},'key='+hex(32)),context);
  assert.equal(gate.status,303);assert.equal(gate.headers.get('location'),'/preview');assert.equal(await gate.text(),'');assert.equal(originCalls,1);
  const page=await handler(request('/preview'),context);assert.equal(page.status,200);assert.match(await page.text(),/Synthetic transport fixture/);
  assert.equal(page.headers.get('cache-control'),'no-store, private');assert.equal(page.headers.has('x-grs-edge-signature'),false);assert.equal(page.headers.has('access-control-allow-origin'),false);
  // Duplicate the exact signed wire bytes across the distinct adapters for a
  // race. B1 is invoked once for this request (not two separately signed calls).
  repeat=true;const response=await handler(login(),context);repeat=false;
  assert.equal(response.status,200);assert.deepEqual(await response.json(),{syntheticTransport:true});
  assert.deepEqual(replicaResults,[200,403]);assert.equal(originCalls,3);assert.equal(dispatches,3);assert.equal(await inspect(),3);
  assert.deepEqual(response.headers.getSetCookie(),[
   '__Host-grs_edge_session='+issuedSession+'; Max-Age=300; Path=/; HttpOnly; Secure; SameSite=Strict',
   '__Host-grs_edge_csrf='+issuedCsrf+'; Max-Age=300; Path=/; Secure; SameSite=Strict']);
  assert.equal(response.headers.has('x-grs-edge-signature'),false);assert.equal(response.headers.has('access-control-allow-origin'),false);
  const loginObserved=observations.find(v=>v.target==='/api/pilot/login');
  assert.equal(loginObserved.headers.find(([k])=>k==='cookie')?.[1],expectedCookie);
  assert.deepEqual(JSON.parse(loginObserved.body.toString('utf8')),{email:'synthetic@example.invalid'});
  assert.equal(loginObserved.headers.some(([k])=>k.startsWith('x-grs-edge-')||k.startsWith('cf-')||k==='authorization'||k.startsWith('x-forwarded-')),false);
  // Tamper same length; authenticated body mismatch denies before quota.
  const before=quotaCount;
  const tampered=Buffer.from(captured.body);tampered[tampered.length-2]^=1;
  assert.equal((await send(captured.target,captured.method,captured.headers,tampered)).status,403);
  assert.equal(quotaCount,before);assert.equal(dispatches,3);assert.equal(await inspect(),3);
  // Destroy old admission adapters, recreate independent datastore client
  // (actual Mongo in CI) and resend exact existing envelope. No stale in-memory
  // authorization or nonce cache can be responsible for the result.
  for(const a of admissions)a.dispose();admissions.length=0;
  reopened=await reopen();admissions.push(makeAdapter(reopened.reserve));
  assert.equal((await send(captured.target,captured.method,captured.headers,captured.body)).status,403);
  assert.equal(dispatches,3);assert.equal(await inspect(),3);
  // A 5000-character multilingual request must survive Worker signing,
  // raw origin framing, body hash verification, syntax and nonce admission.
  assert(Buffer.byteLength(grievanceBody)>8192);
  const grievance=await handler(request(grievanceTarget,'POST',{'origin':externalOrigin,'sec-fetch-site':'same-origin','content-type':'application/json','x-grs-pilot':'1','x-grs-csrf':csrf,'cookie':expectedCookie},grievanceBody),context);
  assert.equal(grievance.status,201);assert.deepEqual(await grievance.json(),{syntheticTransport:true});
  assert.equal(observations.at(-1).body.toString('utf8'),grievanceBody);
  assert.equal(dispatches,4);assert.equal(originCalls,4);assert.equal(await inspect(),4);
  return {dispatches,originCalls,nonceRows:await inspect(),replayDeniedAfterReopen:true};
 }finally{
  admissions.forEach(a=>a.dispose());
  if(server)await new Promise(resolve=>server.close(resolve));
  await reopened?.close();
 }
}
