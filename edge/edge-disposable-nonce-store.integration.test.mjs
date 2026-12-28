// CI only: existing pinned disposable loopback replica on port 27029.
// No Atlas, user credentials, user laptop or current GRS catalog.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,webcrypto} from 'node:crypto';
import http from 'node:http';
import {nonceReservationRecord,NONCE_TTL_MS,createOriginAdmission,rejectOriginHttp} from './origin-admission.mjs';
import {createEdgeSigner,edgePublicKeyId,fieldsFromRequest,edgeEnvelopeHeaders,freshNonce,trustedEdgePolicy} from './edge-request-protocol.mjs';
import {edgeRouteRule,assertEdgeRouteHeaders} from './edge-worker-handler.mjs';
import {openDisposableEdgeNonceStore,createDisposableNonceRepository,reopenDisposableNonceRepository,inspectDisposableEdgeNonceStore,closeDisposableEdgeNonceStore} from './edge-disposable-nonce-store.mjs';
const hex=n=>randomBytes(n).toString('hex');
const record=(keyIdHex=hex(32),nonceHex=hex(16))=>{const now=Date.now();return nonceReservationRecord({keyIdHex,nonceHex,timestampDecimal:String(now)},now);};
test('actual owned disposable Mongo nonce majority insert is unique across independent clients and recreated repository',async()=>{
 assert.throws(()=>createDisposableNonceRepository(Object.freeze({scope:'edge-nonce-disposable-v1'})),/REFUSED/);
 const store=await openDisposableEdgeNonceStore();let secondary,third,server,adapters=[];
 try{assert.deepEqual(await inspectDisposableEdgeNonceStore(store),{scope:'edge-nonce-disposable-v1',rows:0,catalogVerified:true});const primary=createDisposableNonceRepository(store);secondary=await reopenDisposableNonceRepository(store);const original=record();const results=await Promise.all([primary.reserve(original),secondary.reserve(original),primary.reserve(original),secondary.reserve(original)]);assert.equal(results.filter(Boolean).length,1);assert.equal((await inspectDisposableEdgeNonceStore(store)).rows,1);
  await secondary.close();secondary=null;third=await reopenDisposableNonceRepository(store);assert.equal(await third.reserve(original),false);assert.equal((await inspectDisposableEdgeNonceStore(store)).rows,1);
  const another=record();assert.equal(await primary.reserve({...another,expiresAt:new Date(another.receivedAt.valueOf()+NONCE_TTL_MS-1)}),false);assert.equal(await primary.reserve({...another,unexpected:'fixture'}),false);assert.equal(await primary.reserve(another),true);assert.equal((await inspectDisposableEdgeNonceStore(store)).rows,2);
  // Actual raw HTTP and exact B1/A/B2 admission with real Mongo replay store,
  // not a school/auth route. Quota is explicitly synthetic in this CI harness.
  const externalOrigin='https://fixture.synthetic-account.workers.dev',backendOrigin='https://grs-canonical-edge-preview-fixture.onrender.com',pair=await webcrypto.subtle.generateKey({name:'Ed25519'},true,['sign','verify']),publicKeySpki=new Uint8Array(await webcrypto.subtle.exportKey('spki',pair.publicKey)),pkcs8=new Uint8Array(await webcrypto.subtle.exportKey('pkcs8',pair.privateKey)),privateKey=await webcrypto.subtle.importKey('pkcs8',pkcs8,{name:'Ed25519'},false,['sign']);pkcs8.fill(0);
  const policy=trustedEdgePolicy({keyIdHex:await edgePublicKeyId(publicKeySpki),externalOrigin,backendOrigin,opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:hex(32)}),signer=await createEdgeSigner({privateKey,publicKeySpki,policy}),body=Buffer.from(JSON.stringify({email:'fixture@example.invalid'})),appHeaders=[['origin',externalOrigin],['sec-fetch-site','same-origin'],['x-grs-pilot','1'],['content-type','application/json'],['content-length',String(body.length)]],fields=await fieldsFromRequest({policy,method:'POST',target:'/api/pilot/login',headers:appHeaders,body,timestampMs:Date.now(),nonceHex:freshNonce()}),signature=await signer.sign(fields),headers=[['host',new URL(backendOrigin).host],...appHeaders,...edgeEnvelopeHeaders(fields,signature,policy)];
  const base={policy,publicKeySpki,assetPaths:[],edgeRouteRule,assertEdgeRouteHeaders,reserveQuota:async()=>true};adapters=[createOriginAdmission({...base,reserveNonce:primary.reserve}),createOriginAdmission({...base,reserveNonce:third.reserve})];let n=0,dispatch=0;
  server=http.createServer(async(req,res)=>{const a=adapters[n++%2],r=await a.admit(req);if(r.status!=='admitted')return rejectOriginHttp(req,res,r);a.take(r.token);dispatch++;res.end('OK');});await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r)});
  const send=()=>new Promise((resolve,reject)=>{const r=http.request({host:'127.0.0.1',port:server.address().port,path:'/api/pilot/login',method:'POST',headers:headers.flat()},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));});r.on('error',e=>e.code==='ECONNRESET'?resolve(403):reject(e));r.end(body);});
  assert.deepEqual((await Promise.all([send(),send()])).sort(),[200,403]);assert.equal(dispatch,1);assert.equal((await inspectDisposableEdgeNonceStore(store)).rows,3);
 }finally{if(server)await new Promise(r=>server.close(r));adapters.forEach(a=>a.dispose());await secondary?.close();await third?.close();await closeDisposableEdgeNonceStore(store,{drop:true});}
 assert.throws(()=>createDisposableNonceRepository(store),/REFUSED/);
});
