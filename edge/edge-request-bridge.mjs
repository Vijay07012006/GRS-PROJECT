// D3 unmounted bridge. Real B2 validates the original IncomingMessage before
// this module parses the authenticated bytes. No stream replay or body-parser.
import {IncomingMessage,ServerResponse} from 'node:http';
import {createRequire} from 'node:module';
import {createOriginAdmission,rejectOriginHttp} from './origin-admission.mjs';
import {edgeRouteRule,assertEdgeRouteHeaders} from './edge-worker-handler.mjs';
import {APP_HEADER_FIELDS,canonicalAppHeaderValues,canonicalRequestTarget} from './edge-request-protocol.mjs';
const require=createRequire(import.meta.url);
const refuse=()=>{throw Error('EDGE_REQUEST_BRIDGE_REFUSED');};
const refused=Object.freeze({status:'refused',httpStatus:403,closeConnection:true});
const allowed=new Set(['content-type','content-length','origin','sec-fetch-site','cookie',...Object.keys(APP_HEADER_FIELDS)]);
const PRODUCTION_REQUESTS=new WeakMap();
const frozenTree=value=>{
 if(value&&typeof value==='object'){for(const child of Object.values(value))frozenTree(child);Object.freeze(value);}
 return value;
};
function bodyView(method,target,selected,bytes){
 if(!(bytes instanceof Uint8Array))refuse();
 if(method==='GET'){if(bytes.length)refuse();return undefined;}
 if(!bytes.length){if(target!=='/access/logout'||selected.contentTypeOrEmpty!=='')refuse();return undefined;}
 const media=selected.contentTypeOrEmpty;
 if(media.startsWith('application/json')){
  // B2 already checked strict UTF-8/decoded duplicate keys + bounded depth.
  // This is the single actual conversion into an application DTO object.
  // No second body-parser is allowed in an eventual mounted edge route.
  let result;try{result=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));}catch{refuse();}
  if(!result||typeof result!=='object'||Array.isArray(result))refuse();
  return frozenTree(result);
 }
 if(media.startsWith('application/x-www-form-urlencoded')&&['/access','/operator'].includes(target)){
  const value=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  if(!/^key=[a-f0-9]{64}$/.test(value))refuse();
  return Object.freeze(Object.assign(Object.create(null),{key:value.slice(4)}));
 }
 refuse();
}
function verifiedView(accepted){
 const target=canonicalRequestTarget(accepted.target),method=accepted.method;
 const selected=canonicalAppHeaderValues(accepted.headers,{mode:'origin'});
 const headers=Object.create(null);
 for(const [name,value] of accepted.headers){if(!allowed.has(name)||Object.hasOwn(headers,name))refuse();headers[name]=value;}
 // Node may dechunk a POST; expose the verified byte count rather than trusting
 // the original transfer encoding. No other raw ingress headers survive.
 if(method==='POST')headers['content-length']=String(accepted.body.byteLength);
 Object.freeze(headers);
 const [path,rawQuery]=target.split('?'),query=Object.create(null);
 if(rawQuery)for(const [key,value] of new URLSearchParams(rawQuery))query[key]=value;
 const body=bodyView(method,target,selected,accepted.body);
 return Object.freeze({method,target,path,query:Object.freeze(query),headers,body,
  header(name){if(typeof name!=='string'||!allowed.has(name.toLowerCase()))return undefined;return headers[name.toLowerCase()];}});
}
function requestMatches(req,view){
 // Express preserves originalUrl when it rewrites req.url in nested routers.
 // The first read before Express requires the unmodified raw target.
 return req instanceof IncomingMessage&&req.method===view.method&&(req.originalUrl===undefined?req.url:req.originalUrl)===view.target;
}
function closeDenied(req,res){
 try{if(res.headersSent){req.destroy();return;}rejectOriginHttp(req,res,refused);}catch{try{req.destroy();}catch{}}
}
function bridge({admission,bindings,identity,assertCurrent}){
 const seen=new WeakSet();let disposed=false;
 async function dispatch(req,res,downstream){
  if(!(req instanceof IncomingMessage)||!(res instanceof ServerResponse)||res.req!==req||typeof downstream!=='function'||disposed||seen.has(req)||bindings.has(req)||req.originalUrl!==undefined){
   if(req instanceof IncomingMessage&&res instanceof ServerResponse&&res.req===req)closeDenied(req,res);return false;
  }
  seen.add(req);
  try{
   // Original req goes to actual B2 exactly once. Failed or ambiguous B2 never
   // gets a grant. No application body parsing, access gate or middleware yet.
   const result=await admission.admit(req);
   if(result.status!=='admitted'){rejectOriginHttp(req,res,result);return false;}
   if(disposed||bindings.has(req)||res.destroyed||res.writableEnded||req.aborted||req.originalUrl!==undefined)refuse();
   await assertCurrent();
   // Take rechecks timestamp after context revalidation, before parsing.
   const accepted=admission.take(result.token);
   let view;try{view=verifiedView(accepted);}finally{accepted.body.fill(0);}
   if(disposed||!requestMatches(req,view)||res.destroyed||res.writableEnded)refuse();
   bindings.set(req,{identity,view,active:()=>!disposed});
   const cleanup=()=>{bindings.delete(req);res.removeListener('finish',cleanup);res.removeListener('close',cleanup);};
   res.once('finish',cleanup);res.once('close',cleanup);
   // Never emit or replay stream data. Downstream reads the immutable
   // verified view from the original request capability, not raw req.headers.
   await downstream(req,res);
   return true;
  }catch{bindings.delete(req);closeDenied(req,res);return false;}
 }
 return Object.freeze({dispatch,dispose(){if(disposed)return;disposed=true;admission.dispose();}});
}
function readBinding(bindings,req,identity){
 const row=bindings.get(req);if(!row||row.identity!==identity||!row.active()||!requestMatches(req,row.view))refuse();return row.view;
}
function fixedContextModule(){try{return require('../server/identity/edge-preview-context.js');}catch{refuse();}}
// Production constructor never accepts arbitrary verifier/store/config/clock
// callbacks. The fixed branded context module owns all authority.
export async function createEdgeRequestBridge(input){
 if(!input||typeof input!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(input)))refuse();
 const descriptors=Object.getOwnPropertyDescriptors(input);
 if(Reflect.ownKeys(descriptors).length!==3||!['edgeContext','connection','assetPaths'].every(k=>Object.hasOwn(descriptors,k)&&Object.hasOwn(descriptors[k],'value')&&descriptors[k].enumerable))refuse();
 const {edgeContext,connection,assetPaths}=input,guard=fixedContextModule();
 if(!guard.isEdgePreviewContext(edgeContext,connection))refuse();
 await guard.assertEdgePreviewContext(edgeContext,connection);
 const {policy,publicKeySpki}=guard.edgePreviewPolicy(edgeContext,connection),stores=guard.edgePreviewAdmissionStores(edgeContext,connection);
 const admission=createOriginAdmission({policy,publicKeySpki,assetPaths,edgeRouteRule,assertEdgeRouteHeaders,reserveQuota:stores.reserveQuota,reserveNonce:stores.reserveNonce});
 // Identity is exact context + connection; production map is not exposed.
 const identity=Object.freeze({edgeContext,connection});
 return bridge({admission,bindings:PRODUCTION_REQUESTS,identity,assertCurrent:()=>guard.assertEdgePreviewContext(edgeContext,connection)});
}
export function readEdgeRequest(req,edgeContext,connection){
 const row=PRODUCTION_REQUESTS.get(req);if(!row||row.identity.edgeContext!==edgeContext||row.identity.connection!==connection)refuse();
 const guard=fixedContextModule();if(!guard.isEdgePreviewContext(edgeContext,connection))refuse();
 return readBinding(PRODUCTION_REQUESTS,req,row.identity);
}
// Isolated test/pure review factory. Uses real B2 crypto/admission, never
// registers a production binding; canonical HTTP must never import this API.
export function createReviewRequestBridge({policy,publicKeySpki,assetPaths=[],reserveQuota,reserveNonce,clock=Date.now}={}){
 const admission=createOriginAdmission({policy,publicKeySpki,assetPaths,edgeRouteRule,assertEdgeRouteHeaders,reserveQuota,reserveNonce,clock});
 const bindings=new WeakMap(),identity=Object.freeze({scope:'synthetic-review-only'});
 const runtime=bridge({admission,bindings,identity,assertCurrent:async()=>{}});
 return Object.freeze({...runtime,read:req=>readBinding(bindings,req,identity)});
}
