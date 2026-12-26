import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,webcrypto as crypto,randomUUID} from 'node:crypto';
import worker,{createWorkerEntrypoint,WORKER_BINDINGS} from './edge-worker-entrypoint.mjs';
import {edgePublicKeyId,fieldsFromWireHeaders,verifyEdgeRequest} from './edge-request-protocol.mjs';
const hex=n=>randomBytes(n).toString('hex');
const manifest=Object.freeze({assetPaths:Object.freeze(['/preview-assets/assets/index-Fixture.js','/preview-assets/assets/index-Fixture.css']),digest:hex(32)});
const external='https://grs-canonical-edge-preview.synthetic-account.workers.dev',backend='https://grs-canonical-edge-preview-fixture.onrender.com';
async function configuration(){
 const pair=await crypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']),spki=new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)),der=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),aud=hex(32),uuid=randomUUID();
 const env={GRS_WORKER_MODE:'private-synthetic-edge-v1',GRS_EDGE_EXTERNAL_ORIGIN:external,GRS_EDGE_BACKEND_ORIGIN:backend,GRS_EDGE_PUBLIC_SPKI:Buffer.from(spki).toString('base64url'),GRS_EDGE_KEY_ID:await edgePublicKeyId(spki,crypto),GRS_EDGE_AUDIENCE_DIGEST:Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(aud))).toString('hex'),GRS_EDGE_SUBJECT_ALIAS:hex(32),GRS_WORKER_ACCESS_AUDIENCE:aud,GRS_WORKER_APPROVED_EMAIL:'reviewer@example.invalid',GRS_WORKER_APPROVED_USER_UUID:uuid,GRS_WORKER_SIGNING_PKCS8:Buffer.from(der).toString('base64url')};der.fill(0);
 const context={access:{aud,getIdentity:async()=>({email:env.GRS_WORKER_APPROVED_EMAIL,user_uuid:uuid,service_token_status:false})}};
 return {env,context,spki,policy:{keyIdHex:env.GRS_EDGE_KEY_ID,externalOrigin:external,backendOrigin:backend,opaqueSubjectAliasHex:env.GRS_EDGE_SUBJECT_ALIAS,accessAudienceDigestHex:env.GRS_EDGE_AUDIENCE_DIGEST}};
}
const request=(path='/api/pilot/session',headers={'x-grs-pilot':'1'})=>new Request(external+path,{headers});
function handler(calls,assetManifest=manifest){return createWorkerEntrypoint({manifest:assetManifest,cryptoImpl:crypto,fetchOrigin:async(url,init)=>{calls.push({url,init});return new Response('{}',{headers:{'content-type':'application/json'}});}});}
test('exact fixed binding with ephemeral key signs B1 request, no Access/private key leakage; isolate drift refuses',async()=>{
 const {env,context,policy,spki}=await configuration(),calls=[],entry=handler(calls);
 assert.deepEqual(Object.keys(env).sort(),[...WORKER_BINDINGS].sort());
 const res=await entry.fetch(request('/api/pilot/session',{'x-grs-pilot':'1','authorization':'Bearer '+hex(32),'cf-access-authenticated-user-email':env.GRS_WORKER_APPROVED_EMAIL}),env,context);
 assert.equal(res.status,200);assert.equal(calls.length,1);
 const {url,init}=calls[0];assert.equal(url,backend+'/api/pilot/session');
 for(const h of ['authorization','cf-access-authenticated-user-email','grs-worker-signing-pkcs8'])assert.equal(init.headers.has(h),false);
 const headers=[...init.headers],wire=await fieldsFromWireHeaders({policy,method:'GET',target:'/api/pilot/session',headers,cryptoImpl:crypto});
 assert.equal(await verifyEdgeRequest({...wire,publicKeySpki:spki,policy,request:{method:'GET',target:'/api/pilot/session',headers,body:new Uint8Array()},cryptoImpl:crypto}),true);
 const changed=await configuration();
 for(const drift of [{...env,GRS_WORKER_APPROVED_EMAIL:'different@example.invalid'},{...env,GRS_WORKER_APPROVED_USER_UUID:randomUUID()},{...env,GRS_WORKER_SIGNING_PKCS8:changed.env.GRS_WORKER_SIGNING_PKCS8},{...env,GRS_EDGE_AUDIENCE_DIGEST:hex(32)}]){
  const response=await entry.fetch(request(),drift,context);assert.equal(response.status,503);assert.deepEqual(await response.json(),{error:'UNAVAILABLE'});
 }
 assert.equal(calls.length,1);assert.equal((await entry.fetch(request(),env,context)).status,200);
});
test('wrong/missing/mixed config, wrong key, noncanonical encoding and inert manifest never fetch origin',async()=>{
 const {env,context}=await configuration(),other=await configuration(),calls=[];
 const missing={...env};delete missing.GRS_WORKER_APPROVED_USER_UUID;
 for(const invalid of [missing,{...env,GRS_EDGE_APP_URI:'synthetic-only'},{...env,OTHER:'unexpected'},{...env,GRS_WORKER_MODE:'real'},{...env,GRS_EDGE_EXTERNAL_ORIGIN:'https://wrong.synthetic-account.workers.dev'},{...env,GRS_EDGE_BACKEND_ORIGIN:'https://grs-canonical-preview-fixture.onrender.com'},{...env,GRS_EDGE_PUBLIC_SPKI:env.GRS_EDGE_PUBLIC_SPKI+'='},{...env,GRS_EDGE_KEY_ID:hex(32)},{...env,GRS_WORKER_SIGNING_PKCS8:other.env.GRS_WORKER_SIGNING_PKCS8},{...env,GRS_WORKER_SIGNING_PKCS8:env.GRS_WORKER_SIGNING_PKCS8+'='},{...env,GRS_WORKER_ACCESS_AUDIENCE:hex(32)},{...env,GRS_WORKER_APPROVED_USER_UUID:''},{...env,GRS_WORKER_APPROVED_EMAIL:'Other@example.invalid'}]){
  assert.equal((await handler(calls).fetch(request(),invalid,context)).status,503);
 }
 for(const invalidManifest of [{assetPaths:[],digest:null},{...manifest,assetPaths:['/preview-assets/assets/index-Fixture.js','/other.css']},{...manifest,digest:'invalid'}])assert.equal((await handler(calls,invalidManifest).fetch(request(),env,context)).status,503);
 assert.equal((await worker.fetch(request(),env,context)).status,503);assert.equal(calls.length,0);
});
test('actual context required, exact audience/user identity, explicit service-token refusal, no alias',async()=>{
 const {env,context}=await configuration(),calls=[],entry=handler(calls);
 const identity={email:env.GRS_WORKER_APPROVED_EMAIL,user_uuid:env.GRS_WORKER_APPROVED_USER_UUID};
 for(const ctx of [undefined,{}, {access:{aud:hex(32),getIdentity:context.access.getIdentity}}, {access:{aud:env.GRS_WORKER_ACCESS_AUDIENCE}}, {access:{aud:env.GRS_WORKER_ACCESS_AUDIENCE,getIdentity:async()=>({...identity,service_token_status:true})}}, {access:{aud:env.GRS_WORKER_ACCESS_AUDIENCE,getIdentity:async()=>({...identity,service_token_id:'synthetic-service-id'})}}, {access:{aud:env.GRS_WORKER_ACCESS_AUDIENCE,getIdentity:async()=>({email:identity.email})}}, {access:{aud:env.GRS_WORKER_ACCESS_AUDIENCE,getIdentity:async()=>({...identity,user_uuid:randomUUID()})}}]){
  assert.equal((await entry.fetch(request(),env,ctx)).status,403);
 }
 assert.equal((await entry.fetch(new Request('https://alias.synthetic-account.workers.dev/api/pilot/session',{headers:{'x-grs-pilot':'1'}}),env,context)).status,403);
 assert.equal((await entry.fetch(request('/preview-assets/assets/not-manifest.js',{}),env,context)).status,403);
 assert.equal(calls.length,0);
});
