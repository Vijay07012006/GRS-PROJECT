// Exact CI-only D1 context/namespace; must use pinned Mongo job. No local DB
// or actual Atlas/Render/Cloudflare provider connection.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {webcrypto as crypto} from 'node:crypto';
import {exerciseHttpsBrowser} from './edge-https-browser-harness.mjs';
import {createEdgeRequestBridge,readEdgeRequest} from './edge-request-bridge.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
test('actual guarded CI Mongo D1 production bridge through owned HTTPS Chromium transport',async()=>{
 const {openDisposableEdgePreviewContext,edgePreviewPolicy}=require('./identity/edge-preview-context');
 const {NONCE}=require('./identity/edge-preview-catalog');
 const f=await openDisposableEdgePreviewContext();let bridge;
 try{
  const {policy,publicKeySpki}=edgePreviewPolicy(f.context,f.connection);
  const encoded=f.fixtureSigningPrivateKey.export({type:'pkcs8',format:'der'});let privateKey;
  try{privateKey=await crypto.subtle.importKey('pkcs8',encoded,{name:'Ed25519'},false,['sign']);}finally{encoded.fill(0);}
  bridge=await createEdgeRequestBridge({edgeContext:f.context,connection:f.connection,assetPaths:[]});
  const result=await exerciseHttpsBrowser({chromium:require('playwright').chromium,fixture:{policy,publicKeySpki,privateKey,audience:f.fixtureAccessAudience,bridge,read:req=>readEdgeRequest(req,f.context,f.connection),inspect:()=>f.connection.db.collection(NONCE).countDocuments({}),close:async()=>bridge.dispose()}});
  assert.deepEqual(result,{signedBrowserRequests:4,secureContext:true,virtualRp:true,distinctCookies:3});
 }finally{bridge?.dispose();await f.close({drop:true});}
});
