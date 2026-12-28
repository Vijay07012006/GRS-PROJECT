import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {randomBytes,webcrypto as crypto} from 'node:crypto';
import {createReviewRequestBridge,createEdgeRequestBridge,readEdgeRequest} from './edge-request-bridge.mjs';
import {createEdgeSigner,edgePublicKeyId,fieldsFromRequest,edgeEnvelopeHeaders,freshNonce} from './edge-request-protocol.mjs';
const hex=n=>randomBytes(n).toString('hex');
const token=()=>randomBytes(32).toString('base64url');
const externalOrigin='https://fixture.synthetic-account.workers.dev',backendOrigin='https://grs-canonical-edge-preview-fixture.onrender.com';
const key=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']),publicKeySpki=new Uint8Array(await crypto.subtle.exportKey('spki',key.publicKey));
const policy={externalOrigin,backendOrigin,keyIdHex:await edgePublicKeyId(publicKeySpki,crypto),opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:hex(32)};
const signer=await createEdgeSigner({privateKey:key.privateKey,publicKeySpki,policy,cryptoImpl:crypto});
const rawHost=['host',new URL(backendOrigin).host];
async function signed(method,target,body,headers){
 const bytes=Buffer.from(body??''),entries=[...headers,...(method==='POST'?[['content-length',String(bytes.length)]]:[])];
 const fields=await fieldsFromRequest({policy,method,target,headers:entries,body:bytes,timestampMs:Date.now(),nonceHex:freshNonce()});
 return {target,method,body:bytes,headers:[rawHost,...entries,...edgeEnvelopeHeaders(fields,await signer.sign(fields),policy)]};
}
async function fixture(downstream,beforeDispatch=()=>{}){
 let quota=0;const nonces=new Set();
 const runtime=createReviewRequestBridge({policy,publicKeySpki,reserveQuota:async()=>{quota++;return true;},reserveNonce:async record=>{const k=record.keyId+record.nonceDigest;if(nonces.has(k))return false;nonces.add(k);return true;}});
 let dispatches=0,original,originalResponse,serverError;
 const server=http.createServer((req,res)=>{original=req;originalResponse=res;beforeDispatch(req);void runtime.dispatch(req,res,async(r,s)=>{dispatches++;try{await downstream(r,s,runtime);}catch(e){serverError=e;throw e;}});});
 await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r);});
 const send=({target,method,headers,body})=>new Promise((resolve,reject)=>{const request=http.request({host:'127.0.0.1',port:server.address().port,path:target,method,headers:headers.flat(),agent:false},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));});request.once('error',e=>e.code==='ECONNRESET'?resolve(403):reject(e));request.end(body);});
 return {runtime,send,stats:()=>({quota,rows:nonces.size,dispatches}),request:()=>original,response:()=>originalResponse,error:()=>serverError,close:async()=>{runtime.dispose();await new Promise(r=>server.close(r));}};
}
const jsonHeaders=[['origin',externalOrigin],['sec-fetch-site','same-origin'],['content-type','application/json'],['x-grs-pilot','1']];
test('original request only, selected immutable view, one-time parsed authenticated JSON, no production capability from review',async()=>{
 let saved;
 const h=await fixture(async(req,res,bridge)=>{
  assert.equal(req.readableEnded,true);assert.equal(req.listenerCount('data'),0);
  const view=bridge.read(req);saved=view;assert.strictEqual(bridge.read(req),view);assert.equal(view.method,'POST');assert.equal(view.target,'/api/pilot/login');
  assert.equal(view.header('X-GRS-Pilot'),'1');assert.equal(view.header('origin'),externalOrigin);
  for(const name of ['host','authorization','x-forwarded-for','x-grs-edge-signature','cf-access-jwt-assertion'])assert.equal(view.header(name),undefined);
  assert.equal(view.header('cookie').startsWith('__Host-grs_edge_csrf='),true);
  assert.deepEqual(view.body,{email:'synthetic@example.invalid',nested:{list:[1,2]}});
  assert.throws(()=>{view.body.nested.list.push(3);},TypeError);assert.throws(()=>{view.headers.origin='forged';},TypeError);
  assert.throws(()=>bridge.read({...req}),/REFUSED/);
  assert.throws(()=>readEdgeRequest(req,{},{}),/REFUSED/);
  req.method='GET';assert.throws(()=>bridge.read(req),/REFUSED/);req.method='POST';
  req.url='/other';assert.throws(()=>bridge.read(req),/REFUSED/);req.url=view.target;
  req.originalUrl=view.target;req.url='/nested';assert.strictEqual(bridge.read(req),view);req.url=view.target;
  res.end('OK');
 });
 try{
  const wire=await signed('POST','/api/pilot/login',JSON.stringify({email:'synthetic@example.invalid',nested:{list:[1,2]}}),[...jsonHeaders,['cookie','__Host-grs_edge_csrf='+token()]]);
  wire.headers.push(['x-forwarded-for','192.0.2.1'],['cf-access-jwt-assertion',token()]);
  assert.equal(await h.send(wire),200);assert.equal(h.error(),undefined);assert.deepEqual(h.stats(),{quota:1,rows:1,dispatches:1});
  assert.throws(()=>h.runtime.read(h.request()),/REFUSED/);
  assert.equal(await h.runtime.dispatch(h.request(),h.response(),()=>assert.fail('rebound')),false);
  assert.equal(await h.send(wire),403);assert.deepEqual(h.stats(),{quota:2,rows:1,dispatches:1});
  assert.equal(saved.body.email,'synthetic@example.invalid');
 }finally{await h.close();}
});
test('unsigned, malformed, duplicate JSON, body tamper and preexisting fake originalUrl never bind',async()=>{
 const h=await fixture(async(_req,res)=>res.end('OK'));
 try{
  assert.equal(await h.send({method:'GET',target:'/preview',headers:[rawHost]}),403);
  const duplicate=await signed('POST','/api/pilot/login','{"email":"a","e\\u006dail":"b"}',jsonHeaders);
  assert.equal(await h.send(duplicate),403);
  const valid=await signed('POST','/api/pilot/login','{"a":1}',jsonHeaders);valid.body[5]=0x32;
  assert.equal(await h.send(valid),403);
  const extra=await signed('POST','/api/pilot/login','{}',jsonHeaders);extra.headers.push(['x-grs-fiction','1']);
  assert.equal(await h.send(extra),403);
  assert.deepEqual(h.stats(),{quota:0,rows:0,dispatches:0});
  assert.throws(()=>h.runtime.read(h.request()),/REFUSED/);
 }finally{await h.close();}
 const fake=await fixture(async()=>assert.fail('fake originalUrl dispatched'),req=>{req.originalUrl='/preview';});
 try{assert.equal(await fake.send(await signed('GET','/preview','',[])),403);assert.deepEqual(fake.stats(),{quota:0,rows:0,dispatches:0});}finally{await fake.close();}
});
test('native gate form and GET query parse from signed view only; invalid rebind refused',async()=>{
 let first;
 const h=await fixture(async(req,res,bridge)=>{
  const view=bridge.read(req);
  if(view.target==='/access'){assert.equal(Object.getPrototypeOf(view.body),null);assert.deepEqual(Object.keys(view.body),['key']);assert.match(view.body.key,/^[a-f0-9]{64}$/);first=req;}
  else{assert.equal(view.body,undefined);assert.equal(view.query.limit,'25');assert.match(view.query.before,/^[a-f0-9]{24}$/);assert.throws(()=>bridge.read(first),/REFUSED/);}
  res.end('OK');
 });
 try{
  assert.equal(await h.send(await signed('POST','/access','key='+hex(32),[['origin',externalOrigin],['content-type','application/x-www-form-urlencoded']])),200);
  const target='/api/pilot/grievances/'+hex(12)+'/student/cases?limit=25&before='+hex(12);
  assert.equal(await h.send(await signed('GET',target,'',[['x-grs-pilot','1'],['x-grs-csrf',token()]])),200);
  assert.equal(h.error(),undefined);assert.deepEqual(h.stats(),{quota:2,rows:2,dispatches:2});
 }finally{await h.close();}
});
test('production constructor rejects arbitrary verifier/store overrides and review bindings do not transfer',async()=>{
 await assert.rejects(createEdgeRequestBridge({edgeContext:{},connection:{},assetPaths:[],reserveNonce:async()=>true}),/REFUSED/);
 await assert.rejects(createEdgeRequestBridge({edgeContext:{},connection:{},assetPaths:[]}),/REFUSED/);
 assert.throws(()=>readEdgeRequest({}, {}, {}),/REFUSED/);
});
