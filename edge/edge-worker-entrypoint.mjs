// Pure Cloudflare fetch entrypoint. No deployment, no static assets binding,
// no runtime fallback, no identity from headers, no Node compatibility needed.
import {trustedEdgePolicy,edgePublicKeyId} from './edge-request-protocol.mjs';
import {createEdgeWorkerHandler} from './edge-worker-handler.mjs';
import {workerAssets} from './worker-assets.generated.mjs';
const DENIED='EDGE_WORKER_CONFIGURATION_REFUSED';
const refuse=()=>{throw Error(DENIED);};
const HEX=/^[a-f0-9]{64}$/,UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const EMAIL=/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,63}$/;
const PKCS8_PREFIX=[0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
export const WORKER_BINDINGS=Object.freeze([
 'GRS_WORKER_MODE','GRS_EDGE_EXTERNAL_ORIGIN','GRS_EDGE_BACKEND_ORIGIN','GRS_EDGE_PUBLIC_SPKI','GRS_EDGE_KEY_ID',
 'GRS_EDGE_AUDIENCE_DIGEST','GRS_EDGE_SUBJECT_ALIAS','GRS_WORKER_ACCESS_AUDIENCE','GRS_WORKER_APPROVED_EMAIL',
 'GRS_WORKER_APPROVED_USER_UUID','GRS_WORKER_SIGNING_PKCS8'
]);
function exactStrings(env){
 if(!env||typeof env!=='object'||Array.isArray(env))refuse();
 const d=Object.getOwnPropertyDescriptors(env),keys=Reflect.ownKeys(d);
 if(keys.length!==WORKER_BINDINGS.length||WORKER_BINDINGS.some(k=>!Object.hasOwn(d,k)||!Object.hasOwn(d[k],'value')||!d[k].enumerable||typeof d[k].value!=='string'))refuse();
 return Object.freeze(WORKER_BINDINGS.map(k=>d[k].value));
}
function canonicalManifest(value){
 if(!value||typeof value!=='object'||Reflect.ownKeys(value).length!==2||!Object.hasOwn(value,'assetPaths')||!Object.hasOwn(value,'digest')||!Array.isArray(value.assetPaths)||value.assetPaths.length!==2||!HEX.test(value.digest))refuse();
 const [js,css]=value.assetPaths;
 if(typeof js!=='string'||typeof css!=='string'||js.length>200||css.length>200||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.js$/.test(js)||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.css$/.test(css))refuse();
 return Object.freeze({assetPaths:Object.freeze([js,css]),digest:value.digest});
}
function base64url(bytes){let str='';for(const x of bytes)str+=String.fromCharCode(x);return btoa(str).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');}
function decodeExact(value,len){
 if(typeof value!=='string'||value.length!==Math.ceil(len*8/6)||! /^[A-Za-z0-9_-]+$/.test(value))refuse();
 let result;try{result=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));}catch{refuse();}
 if(result.length!==len||base64url(result)!==value)refuse();return result;
}
async function initialize(values,manifest,cryptoImpl,fetchOrigin){
 const env=Object.fromEntries(WORKER_BINDINGS.map((k,i)=>[k,values[i]]));
 if(env.GRS_WORKER_MODE!=='private-synthetic-edge-v1'||!HEX.test(env.GRS_WORKER_ACCESS_AUDIENCE)||!UUID.test(env.GRS_WORKER_APPROVED_USER_UUID)||env.GRS_WORKER_APPROVED_EMAIL.length>254||!EMAIL.test(env.GRS_WORKER_APPROVED_EMAIL)||env.GRS_WORKER_APPROVED_EMAIL.includes('..'))refuse();
 const policy=trustedEdgePolicy({keyIdHex:env.GRS_EDGE_KEY_ID,externalOrigin:env.GRS_EDGE_EXTERNAL_ORIGIN,backendOrigin:env.GRS_EDGE_BACKEND_ORIGIN,opaqueSubjectAliasHex:env.GRS_EDGE_SUBJECT_ALIAS,accessAudienceDigestHex:env.GRS_EDGE_AUDIENCE_DIGEST});
 if(new URL(policy.externalOrigin).hostname.split('.')[0]!=='grs-canonical-edge-preview'||new Set([policy.keyIdHex,policy.opaqueSubjectAliasHex,policy.accessAudienceDigestHex,env.GRS_WORKER_ACCESS_AUDIENCE]).size!==4)refuse();
 const publicKeySpki=decodeExact(env.GRS_EDGE_PUBLIC_SPKI,44);
 if(await edgePublicKeyId(publicKeySpki,cryptoImpl)!==policy.keyIdHex)refuse();
 const der=decodeExact(env.GRS_WORKER_SIGNING_PKCS8,48);let privateKey;
 try{if(PKCS8_PREFIX.some((x,i)=>x!==der[i]))refuse();privateKey=await cryptoImpl.subtle.importKey('pkcs8',der,{name:'Ed25519'},false,['sign']);}finally{der.fill(0);}
 // B1 checks actual key-pair possession and exact audience hash. Only the
 // private signer is retained in its closed handler; no private key forwarded.
 return createEdgeWorkerHandler({policy,publicKeySpki,privateKey,accessAudience:env.GRS_WORKER_ACCESS_AUDIENCE,approvedEmail:env.GRS_WORKER_APPROVED_EMAIL,approvedStableId:env.GRS_WORKER_APPROVED_USER_UUID,assetPaths:manifest.assetPaths,cryptoImpl,fetchOrigin});
}
const unavailable=()=>new Response('{"error":"UNAVAILABLE"}',{status:503,headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store, private','referrer-policy':'no-referrer','x-robots-tag':'noindex, nofollow, noarchive','content-security-policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"}});
async function bindingFingerprint(values,cryptoImpl){
 // Domain-separate exact ordered binding strings. Digest only is retained
 // after initialization. Temporary encoded bytes are wiped after WebCrypto.
 const bytes=new TextEncoder().encode(JSON.stringify(['grs:edge-worker-bindings:v1',...values]));
 try{return Array.from(new Uint8Array(await cryptoImpl.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');}finally{bytes.fill(0);}
}
function guardedAccess(ctx){
 const access=ctx?.access;if(!access||typeof access.getIdentity!=='function')return undefined;
 // Use actual ctx.access receiver; do not accept JWT, email or identity
 // from request headers. Non-browser incomplete contexts fail in B1.
 return {access:{aud:access.aud,async getIdentity(){
  const identity=await access.getIdentity();
  if(!identity||identity.service_token_status!==undefined&&identity.service_token_status!==false||identity.service_token_id!==undefined&&identity.service_token_id!==null&&identity.service_token_id!=='')refuse();
  return identity;
 }}};
}
// Review fixture factory supplies explicit synthetic manifest/transport only.
// Production default below uses the fixed generated manifest and native fetch.
export function createWorkerEntrypoint({manifest,cryptoImpl=globalThis.crypto,fetchOrigin=globalThis.fetch}={}){
 let bound;
 return Object.freeze({async fetch(request,env,ctx){
  try{
   const approved=canonicalManifest(manifest),values=exactStrings(env),fingerprint=await bindingFingerprint(values,cryptoImpl);
   // Cache only the digest of the exact ordered binding values and initialized
   // handler. No raw binding snapshot or PKCS8 string retained by this cache.
   // Changed binding refuses instead of using stale authority or falling back.
   if(bound){if(fingerprint!==bound.fingerprint)refuse();}
   else{const promise=initialize(values,approved,cryptoImpl,fetchOrigin);bound=Object.freeze({fingerprint,promise});}
   const handler=await bound.promise;
   return await handler(request,guardedAccess(ctx));
  }catch{return unavailable();}
 }});
}
export default createWorkerEntrypoint({manifest:workerAssets});
