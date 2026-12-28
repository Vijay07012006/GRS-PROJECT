'use strict';
// Actual D1 disposable replica + real B1 synthetic Worker context + D3 raw
// admission + F2 composition. Never accesses a real host or provider.
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),{randomBytes,webcrypto}=require('node:crypto');
const {openDisposableEdgePreviewContext,edgePreviewPolicy,edgePreviewContextMaterial}=require('../identity/edge-preview-context');
const {createEdgePreviewRuntime}=require('../identity/edge-preview-runtime');
const {EDGE_COOKIE}=require('../identity/edge-cookie-contract');
const token=()=>randomBytes(32).toString('hex');
test('actual signed runtime isolates gate/operator/assets/logout and refuses direct unsigned requests',async()=>{
 let opened,runtime,server;
 try{
  opened=await openDisposableEdgePreviewContext();const {context,connection}=opened,{policy,publicKeySpki}=edgePreviewPolicy(context,connection),origin=policy.externalOrigin,backend=policy.backendOrigin;
  runtime=await createEdgePreviewRuntime({edgeContext:context,connection});assert.deepEqual(Object.keys(runtime).sort(),['assetDigest','assetPaths','dispatch','dispose','origin'].sort());assert.equal(runtime.origin,origin);assert(runtime.assetPaths.length>0&&Object.isFrozen(runtime.assetPaths));
  server=http.createServer({maxHeaderSize:32768},(req,res)=>void runtime.dispatch(req,res));await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const send=(target,method,headers,body,signal)=>new Promise((resolve,reject)=>{const req=http.request({host:'127.0.0.1',port:server.address().port,path:target,method,headers:['Host',new URL(backend).host,...headers.flat()],agent:false,signal},res=>{const chunks=[];res.on('data',v=>chunks.push(v));res.on('end',()=>{const h=new Headers();for(let i=0;i<res.rawHeaders.length;i+=2)h.append(res.rawHeaders[i],res.rawHeaders[i+1]);const bytes=Buffer.concat(chunks);resolve(new Response(bytes,{status:res.statusCode,headers:h}));});res.once('error',reject);});req.once('error',reject);req.end(body);});
  const direct=await send('/preview','GET',[],undefined);assert.equal(direct.status,403);assert.equal(await connection.db.collection('pilot_edge_nonces').countDocuments(),0);
  const {createEdgeWorkerHandler}=await import('../../edge/edge-worker-handler.mjs'),email='synthetic-reviewer@example.invalid',stable='synthetic-edge-runtime-reviewer',access={aud:opened.fixtureAccessAudience,getIdentity:async()=>({email,user_uuid:stable})};
  const encoded=opened.fixtureSigningPrivateKey.export({type:'pkcs8',format:'der'});let privateKey;try{privateKey=await webcrypto.subtle.importKey('pkcs8',encoded,{name:'Ed25519'},false,['sign']);}finally{encoded.fill(0);}
  const handler=await createEdgeWorkerHandler({policy,publicKeySpki,privateKey,accessAudience:opened.fixtureAccessAudience,approvedEmail:email,approvedStableId:stable,assetPaths:runtime.assetPaths,cryptoImpl:webcrypto,fetchOrigin:async(url,init)=>{const u=new URL(url);assert.equal(u.origin,backend);return send(u.pathname+u.search,init.method,[...init.headers],init.body?Buffer.from(init.body):undefined,init.signal);}});
  const jar=new Map(),request=async(path,method='GET',extra={},body,identity={access})=>{const headers={...extra,...(jar.size?{cookie:[...jar].map(([k,v])=>k+'='+v).join('; ')}:{})};const r=await handler(new Request(origin+path,{method,headers,...(body===undefined?{}:{body})}),identity);for(const line of r.headers.getSetCookie()){const item=line.split('; ')[0],at=item.indexOf('='),key=item.slice(0,at),val=item.slice(at+1);if(val)jar.set(key,val);else jar.delete(key);}return r;};
  assert.equal((await request('/access','GET',{},undefined,{})).status,403);
  assert.equal((await request('/preview')).headers.get('location'),'/access');const gate=await request('/access');assert.equal(gate.status,200);assert.equal(gate.headers.get('referrer-policy'),'same-origin');assert.match(await gate.text(),/Preview access key/);
  const form={'origin':origin,'content-type':'application/x-www-form-urlencoded','sec-fetch-site':'same-origin'};
  assert.equal((await request('/access','POST',form,'key='+token())).status,403);assert.equal(jar.size,0);
  const unlocked=await request('/access','POST',form,'key='+edgePreviewContextMaterial(context,connection,'access'));assert.equal(unlocked.status,303);assert.equal(unlocked.headers.get('location'),'/preview');assert.equal(jar.size,1);assert(jar.has(EDGE_COOKIE.access));assert.match(unlocked.headers.getSetCookie()[0],/HttpOnly; Secure; SameSite=Strict/);
  const preview=await request('/preview');assert.equal(preview.status,200);assert.match(await preview.text(),/\/preview-assets\/assets\//);assert.equal(preview.headers.get('referrer-policy'),'no-referrer');assert.equal((await request(runtime.assetPaths[0])).status,200);
  const marker={'x-grs-preview-operator':'1','sec-fetch-site':'same-origin'};assert.equal((await request('/api/preview/operator/context','GET',marker)).status,403);const operatorForm=await request('/operator');assert.equal(operatorForm.status,200);assert.match(await operatorForm.text(),/Separate operator key/);
  assert.equal((await request('/operator','POST',form,'key='+edgePreviewContextMaterial(context,connection,'access'))).status,403);assert.equal(jar.size,1);
  const operatorUnlock=await request('/operator','POST',form,'key='+edgePreviewContextMaterial(context,connection,'operator'));assert.equal(operatorUnlock.status,303);assert(jar.has(EDGE_COOKIE.access)&&jar.has(EDGE_COOKIE.operator));assert.equal(jar.size,2);
  const ctx=await request('/api/preview/operator/context','GET',marker);assert.equal(ctx.status,200);const dto=await ctx.json();assert(dto.syntheticOnly&&dto.emails.every(email=>email.endsWith('.invalid')));assert(!Object.hasOwn(dto,'keys')&&!Object.hasOwn(dto,'connection'));
  assert.equal((await request('/api/pilot/session','GET',{'x-grs-pilot':'1','sec-fetch-site':'same-origin'})).status,403);
  const logout=await request('/access/logout','POST',{origin,'sec-fetch-site':'same-origin'});assert.equal(logout.status,303);assert.equal(logout.headers.get('location'),'/access');assert.equal(logout.headers.getSetCookie().length,8);assert.equal(jar.size,0);assert.equal((await request('/preview')).headers.get('location'),'/access');
 }finally{if(runtime)await runtime.dispose();if(server)await new Promise(r=>server.close(r));await opened?.close({drop:true});}
});
