// Separate OAuth Worker entrypoint. Existing Cloudflare Access entrypoint
// remains unchanged, never selected via fallback. Inert manifest by default.
import {trustedEdgePolicy,edgePublicKeyId} from './edge-request-protocol.mjs';
import {createGithubOAuthSignedHandler} from './edge-worker-handler.mjs';
import {createGithubOAuthGate,githubOAuthPolicyDigest} from './github-oauth-gate.mjs';
import {durableOAuthStateClient,GithubOAuthState} from './github-oauth-state.mjs';
import {workerAssets} from './worker-assets.generated.mjs';
export {GithubOAuthState};
const deny=()=>{throw Error('GITHUB_OAUTH_WORKER_REFUSED');};
const HEX=/^[a-f0-9]{64}$/,PKCS8_PREFIX=[0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
const bindings=Object.freeze(['GRS_WORKER_MODE','GRS_EDGE_EXTERNAL_ORIGIN','GRS_EDGE_BACKEND_ORIGIN','GRS_EDGE_PUBLIC_SPKI','GRS_EDGE_KEY_ID','GRS_EDGE_AUDIENCE_DIGEST','GRS_EDGE_SUBJECT_ALIAS','GRS_GITHUB_OAUTH_CLIENT_ID','GRS_GITHUB_OAUTH_CLIENT_SECRET','GRS_GITHUB_APPROVED_USER_ID','GRS_WORKER_SIGNING_PKCS8']);
const unavailable=()=>new Response('{"error":"UNAVAILABLE"}',{status:503,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store, private','referrer-policy':'no-referrer','x-robots-tag':'noindex, nofollow, noarchive','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"}});
function exactBindings(env){
 if(!env||typeof env!=='object'||Array.isArray(env))deny();const ds=Object.getOwnPropertyDescriptors(env);
 if(Reflect.ownKeys(ds).length!==bindings.length+1||!Object.hasOwn(ds,'GRS_OAUTH_STATE')||!Object.hasOwn(ds.GRS_OAUTH_STATE,'value')||!ds.GRS_OAUTH_STATE.enumerable||bindings.some(k=>!Object.hasOwn(ds,k)||!Object.hasOwn(ds[k],'value')||!ds[k].enumerable||typeof ds[k].value!=='string'))deny();
 return {values:bindings.map(k=>ds[k].value),binding:ds.GRS_OAUTH_STATE.value};
}
const b64url=b=>btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
function decode(v,n){if(typeof v!=='string'||v.length!==Math.ceil(n*8/6)||! /^[A-Za-z0-9_-]+$/.test(v))deny();let b;try{b=Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-v.length%4)%4)),c=>c.charCodeAt(0));}catch{deny();}if(b.length!==n||b64url(b)!==v)deny();return b;}
function manifest(value){if(!value||typeof value!=='object'||Reflect.ownKeys(value).length!==2||!Array.isArray(value.assetPaths)||value.assetPaths.length!==2||!HEX.test(value.digest))deny();const [js,css]=value.assetPaths;if(typeof js!=='string'||typeof css!=='string'||js.length>200||css.length>200||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.js$/.test(js)||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.css$/.test(css))deny();return {paths:Object.freeze([js,css]),digest:value.digest};}
async function fingerprint(values,crypto){const bytes=new TextEncoder().encode(JSON.stringify(values));try{return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('');}finally{bytes.fill(0);}}
async function initialize(values,binding,approved,crypto,clock,fetchProvider,fetchOrigin){
 const e=Object.fromEntries(bindings.map((k,i)=>[k,values[i]]));
 if(e.GRS_WORKER_MODE!=='private-synthetic-github-oauth-v1')deny();
 const policy=trustedEdgePolicy({keyIdHex:e.GRS_EDGE_KEY_ID,externalOrigin:e.GRS_EDGE_EXTERNAL_ORIGIN,backendOrigin:e.GRS_EDGE_BACKEND_ORIGIN,opaqueSubjectAliasHex:e.GRS_EDGE_SUBJECT_ALIAS,accessAudienceDigestHex:e.GRS_EDGE_AUDIENCE_DIGEST});
 if(await githubOAuthPolicyDigest({clientId:e.GRS_GITHUB_OAUTH_CLIENT_ID,approvedUserId:e.GRS_GITHUB_APPROVED_USER_ID,externalOrigin:policy.externalOrigin},crypto)!==policy.accessAudienceDigestHex||new Set([policy.keyIdHex,policy.opaqueSubjectAliasHex,policy.accessAudienceDigestHex]).size!==3)deny();
 const pub=decode(e.GRS_EDGE_PUBLIC_SPKI,44);if(await edgePublicKeyId(pub,crypto)!==policy.keyIdHex)deny();
 const der=decode(e.GRS_WORKER_SIGNING_PKCS8,48);let privateKey;
 try{if(PKCS8_PREFIX.some((v,i)=>der[i]!==v))deny();privateKey=await crypto.subtle.importKey('pkcs8',der,{name:'Ed25519'},false,['sign']);}finally{der.fill(0);}
 const store=durableOAuthStateClient(binding,policy.accessAudienceDigestHex);
 const gate=await createGithubOAuthGate({policy,clientId:e.GRS_GITHUB_OAUTH_CLIENT_ID,clientSecret:e.GRS_GITHUB_OAUTH_CLIENT_SECRET,approvedUserId:e.GRS_GITHUB_APPROVED_USER_ID,store,cryptoImpl:crypto,clock,fetchProvider});
 const forward=await createGithubOAuthSignedHandler({gate,policy,privateKey,publicKeySpki:pub,assetPaths:approved.paths,cryptoImpl:crypto,clock,fetchOrigin});
 return async request=>{const a=await gate.admit(request);if(a.response)return a.response;return forward(a.request,a.grant);};
}
// Review factory uses explicit mocked fetches/manifest only in offline tests;
// deployed default has native fetch, concrete DO binding and fixed manifest.
export function createGithubOAuthWorkerEntrypoint({assetManifest,cryptoImpl=globalThis.crypto,clock=Date.now,fetchProvider=globalThis.fetch,fetchOrigin=globalThis.fetch}={}){
 let bound;
 return Object.freeze({async fetch(request,env,_ctx){
  try{const approved=manifest(assetManifest),{values,binding}=exactBindings(env);
   if(!binding||typeof binding.idFromName!=='function'||typeof binding.get!=='function')deny();
   const key=await fingerprint(values,cryptoImpl),policyDigest=values[5],id=binding.idFromName('grs-github-oauth-v1:'+policyDigest).toString();if(typeof id!=='string'||!HEX.test(id))deny();
   if(bound){if(bound.key!==key||bound.id!==id)deny();}else bound=Object.freeze({key,id});
   // Durable Object stubs are request-scoped I/O in workerd. Retain only
   // the exact binding fingerprint and namespace ID across requests;
   // initialize the gate and its stub inside each current request.
   return await (await initialize(values,binding,approved,cryptoImpl,clock,fetchProvider,fetchOrigin))(request);
  }catch{return unavailable();}
 }});
}
export default createGithubOAuthWorkerEntrypoint({assetManifest:workerAssets});
