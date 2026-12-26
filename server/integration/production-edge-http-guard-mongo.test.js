'use strict';
// Actual disposable branded context, but deliberately no signed admission:
// even correct edge cookies cannot open a direct canonical HTTP listener.
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),{randomBytes,generateKeyPairSync}=require('node:crypto');
const {openDisposableEdgePreviewContext,assertEdgePreviewContext,edgePreviewContextMaterial}=require('../identity/edge-preview-context');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp}=require('../identity/production-auth-http');
const {createEdgeGate}=require('../identity/edge-cookie-contract');
const denied=e=>e?.code==='REQUEST_REFUSED';
test('actual branded edge HTTP still refuses unadmitted direct requests, mismatched core, and fallback',async()=>{
 let opened,core,server,gate;
 try{opened=await openDisposableEdgePreviewContext();const {connection,context}=opened,origin=await assertEdgePreviewContext(context,connection),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');
 core=await createCanonicalPilotAuth({connection,edgeContext:context,passkeyOrigin:origin,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:school.publicKey,mailboxPublicKey:mail.publicKey});
 assert.throws(()=>createCanonicalPilotHttp({core:{...core},origin,edgeContext:context,connection}),denied);assert.throws(()=>createCanonicalPilotHttp({core,origin:'http://localhost:4080'}),denied);assert.throws(()=>createCanonicalPilotHttp({core,origin:opened.config.backendOrigin,edgeContext:context,connection}),denied);
 const app=createCanonicalPilotHttp({core,origin,edgeContext:context,connection});server=http.createServer(app);await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r);});
 const accessKey=edgePreviewContextMaterial(context,connection,'access'),operatorKey=edgePreviewContextMaterial(context,connection,'operator');gate=createEdgeGate({origin,accessKey,operatorKey});const cookie=gate.issueAccess(accessKey).split('; ')[0];
 async function call(path,method='GET'){return new Promise((resolve,reject)=>{const body=method==='POST'?'{}':undefined,req=http.request('http://127.0.0.1:'+server.address().port+path,{method,headers:{Host:new URL(opened.config.backendOrigin).host,Origin:origin,'X-GRS-Pilot':'1',Cookie:cookie,...(body?{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)}:{})}},res=>{let data='';res.on('data',c=>data+=c);res.on('end',()=>{assert.equal(res.headers['cache-control'],'no-store');assert(!res.headers['set-cookie']);resolve({status:res.statusCode,body:JSON.parse(data)});});});req.once('error',reject);req.end(body);});}
 for(const [path,method] of [['/api/pilot/session','GET'],['/api/pilot/login','POST'],['/api/pilot/passkeys/login/options','POST']])assert.deepEqual(await call(path,method),{status:403,body:{error:'REQUEST_REFUSED'}});
 core.dispose();assert.throws(()=>createCanonicalPilotHttp({core,origin,edgeContext:context,connection}),denied);assert.throws(()=>createCanonicalPilotHttp({core,origin:'http://localhost:4080'}),denied);
 }finally{gate?.close();core?.dispose();if(server)await new Promise(r=>server.close(r));await opened?.close({drop:true});}
});
