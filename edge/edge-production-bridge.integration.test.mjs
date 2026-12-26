// CI-only owned D1 context. Independent of Chromium; inert signed transport.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {createRequire} from 'node:module';
import {webcrypto as crypto} from 'node:crypto';
import {createEdgeRequestBridge,readEdgeRequest} from './edge-request-bridge.mjs';
import {createEdgeWorkerHandler} from './edge-worker-handler.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
test('actual D1 branded context and durable stores admit B1 request through production bridge',async()=>{
 const {openDisposableEdgePreviewContext,edgePreviewPolicy}=require('./identity/edge-preview-context');
 const {NONCE}=require('./identity/edge-preview-catalog');
 const f=await openDisposableEdgePreviewContext();let bridge,server,other,captured,dispatches=0;
 try{
  const {policy,publicKeySpki}=edgePreviewPolicy(f.context,f.connection);
  const raw=f.fixtureSigningPrivateKey.export({type:'pkcs8',format:'der'});let privateKey;
  try{privateKey=await crypto.subtle.importKey('pkcs8',raw,{name:'Ed25519'},false,['sign']);}finally{raw.fill(0);}
  let ctx=f.context,connection=f.connection;
  bridge=await createEdgeRequestBridge({edgeContext:ctx,connection,assetPaths:[]});
  server=http.createServer((req,res)=>{void bridge.dispatch(req,res,(r,s)=>{const view=readEdgeRequest(r,ctx,connection);assert.equal(view.target,'/api/pilot/login');assert.equal(view.body.email,'fixture@example.invalid');assert.throws(()=>readEdgeRequest(r,{},connection),/REFUSED/);dispatches++;s.setHeader('Content-Type','application/json');s.end('{"syntheticTransport":true}');});});
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const send=(url,init)=>new Promise((resolve,reject)=>{
   const u=new URL(url);assert.equal(u.origin,policy.backendOrigin);assert.equal(server.address().address,'127.0.0.1');
   const request=http.request({host:'127.0.0.1',port:server.address().port,path:u.pathname+u.search,method:init.method,headers:['host',u.host,...[...init.headers].flat()],agent:false},res=>{const chunks=[];res.on('data',v=>chunks.push(v));res.on('end',()=>{const h=new Headers();for(let i=0;i<res.rawHeaders.length;i+=2)h.append(res.rawHeaders[i],res.rawHeaders[i+1]);resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:h}));});res.on('error',reject);});request.on('error',reject);request.end(init.body?Buffer.from(init.body):undefined);
  });
  const handler=await createEdgeWorkerHandler({policy,publicKeySpki,privateKey,accessAudience:f.fixtureAccessAudience,approvedEmail:'fixture@example.invalid',cryptoImpl:crypto,fetchOrigin:(url,init)=>{captured={url,init:{...init,headers:new Headers(init.headers),body:new Uint8Array(init.body)}};return send(url,init);}});
  assert.equal((await send(policy.backendOrigin+'/api/pilot/login',{method:'POST',headers:new Headers({'content-type':'application/json'}),body:Buffer.from('{}')})).status,403);
  assert.equal(await connection.db.collection(NONCE).countDocuments({}),0);
  const request=new Request(policy.externalOrigin+'/api/pilot/login',{method:'POST',headers:{origin:policy.externalOrigin,'content-type':'application/json','x-grs-pilot':'1','sec-fetch-site':'same-origin'},body:'{"email":"fixture@example.invalid"}'});
  const r=await handler(request,{access:{aud:f.fixtureAccessAudience,getIdentity:async()=>({email:'fixture@example.invalid'})}});
  assert.equal(r.status,200);assert.deepEqual(await r.json(),{syntheticTransport:true});assert.equal(dispatches,1);assert.equal(await connection.db.collection(NONCE).countDocuments({}),1);
  assert.equal((await send(captured.url,captured.init)).status,403);
  bridge.dispose();other=await f.reopen();ctx=other.context;connection=other.connection;
  bridge=await createEdgeRequestBridge({edgeContext:ctx,connection,assetPaths:[]});
  assert.equal((await send(captured.url,captured.init)).status,403);assert.equal(dispatches,1);assert.equal(await connection.db.collection(NONCE).countDocuments({}),1);
 }finally{bridge?.dispose();if(server)await new Promise(resolve=>server.close(resolve));await other?.close();await f.close({drop:true});}
});
