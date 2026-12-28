// Stage B2 isolated review only: raw HTTP verification and replay admission.
// No listener, live database connector, route mount or identity authorization.
import {createHash} from 'node:crypto';
import {APP_HEADER_FIELDS,EDGE_ENVELOPE_HEADERS,canonicalAppHeaderValues,canonicalRequestTarget,fieldsFromWireHeaders,splitEdgeRequestHeaders,trustedEdgePolicy,verifyEdgeRequest,verifyEdgeSignature,MAX_REQUEST_AGE_MS,MAX_FUTURE_SKEW_MS} from './edge-request-protocol.mjs';
export const NONCE_TTL_MS=10*60*1000;
const HEADER_LIMIT=12288,BODY_TIMEOUT_MS=5000,STORE_TIMEOUT_MS=5000,HEX64=/^[a-f0-9]{64}$/,HEX32=/^[a-f0-9]{32}$/;
const SELECTED=new Set(['content-type','content-length','origin','sec-fetch-site','cookie',...Object.keys(APP_HEADER_FIELDS),...EDGE_ENVELOPE_HEADERS]);
const FORBIDDEN=new Set(['content-encoding','expect','upgrade','trailer','te','authorization','proxy-authorization','x-http-method-override','x-method-override','x-http-method','x-original-method','x-original-url','x-rewrite-url']);
const fail=()=>{throw Error('EDGE_ORIGIN_REFUSED');};
const nowOf=clock=>{const now=clock();if(!Number.isSafeInteger(now)||now<1)fail();return now;};
function bounded(fn,value){let timer;return Promise.race([Promise.resolve().then(()=>fn(value)),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('EDGE_ORIGIN_REFUSED')),STORE_TIMEOUT_MS)})]).finally(()=>clearTimeout(timer));}
const fresh=(fields,now)=>{const t=Number(fields.timestampDecimal);if(!Number.isSafeInteger(t)||now-t>MAX_REQUEST_AGE_MS||t-now>MAX_FUTURE_SKEW_MS)fail();};
// All raw header pairs are scanned; only the pinned protocol names are passed
// to Stage A. Forwarded/CF/other platform-added values are never authority or
// included in downstream headers. Duplicate singleton security fields deny.
export function scanOriginRawRequest(req,policy){
 const p=trustedEdgePolicy(policy),host=new URL(p.backendOrigin).host;
 if(!req||!['GET','POST'].includes(req.method)||typeof req.url!=='string'||req.httpVersion!=='1.1'||!Array.isArray(req.rawHeaders)||req.rawHeaders.length%2!==0||req.rawHeaders.length>128)fail();
 const target=canonicalRequestTarget(req.url),seen=new Set(),entries=[];let actualHost='',transfer='',total=0,selectedTotal=0;
 for(let i=0;i<req.rawHeaders.length;i+=2){const raw=req.rawHeaders[i],value=req.rawHeaders[i+1];if(typeof raw!=='string'||typeof value!=='string'||! /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}$/.test(raw)||! /^[\x20-\x7e\t]*$/.test(value)||value.length>8192)fail();total+=raw.length+value.length+4;if(total>32768)fail();const name=raw.toLowerCase();
  if(name.startsWith('x-grs-')&&!SELECTED.has(name)||FORBIDDEN.has(name))fail();
  if(name==='host'||name==='transfer-encoding'||SELECTED.has(name)){if(seen.has(name)||value.trim()!==value||!value)fail();seen.add(name);}
  if(name==='host')actualHost=value;
  else if(name==='transfer-encoding')transfer=value;
  else if(SELECTED.has(name)){selectedTotal+=raw.length+value.length+4;if(selectedTotal>HEADER_LIMIT)fail();entries.push(Object.freeze([name,value]));}
 }
 if(actualHost!==host||transfer!==''&&(transfer!=='chunked'||req.method!=='POST'||seen.has('content-length')))fail();
 const wire=splitEdgeRequestHeaders(entries),selected=canonicalAppHeaderValues(wire.headers,{mode:'origin'}),declared=Number(wire.envelope.bodyLengthDecimal);
 if(!Number.isSafeInteger(declared)||declared<0||declared>65536||req.method==='GET'&&declared!==0)fail();
 // Node's HTTP parser removes chunk framing, not the byte representation
 // signed by the sender. Allow only plain chunked POST without Content-Length,
 // and still require exact signed length/hash, bounded read and no trailers.
 return Object.freeze({method:req.method,target,entries:Object.freeze(entries),selected,declared});
}
// Bounded Node stream collector. Rejection pauses the stream; the caller must
// use rejectOriginHttp (or close the socket), never resume/dispatch denied data.
async function collect(req,expected,timeoutMs){
 if(req.destroyed||req.aborted||req.readableEnded&&expected!==0)fail();
 const chunks=[];let received=0,settled=false;
 return new Promise((resolve,reject)=>{
  const cleanup=()=>{clearTimeout(timer);req.removeListener('data',data);req.removeListener('end',end);req.removeListener('error',bad);req.removeListener('aborted',bad);req.removeListener('close',closed);};
  const deny=()=>{if(settled)return;settled=true;cleanup();req.pause();reject(Error('EDGE_ORIGIN_REFUSED'));};
  const data=chunk=>{if(!Buffer.isBuffer(chunk)){deny();return;}received+=chunk.length;if(received>expected||received>65536){deny();return;}chunks.push(Buffer.from(chunk));};
  const end=()=>{if(settled)return;if(received!==expected||!req.complete||!Array.isArray(req.rawTrailers)||req.rawTrailers.length!==0){deny();return;}settled=true;cleanup();resolve(Buffer.concat(chunks,received));};
  const bad=()=>deny(),closed=()=>{if(!req.readableEnded)deny();};
  const timer=setTimeout(deny,timeoutMs);
  req.on('data',data);req.once('end',end);req.once('error',bad);req.once('aborted',bad);req.once('close',closed);
  if(req.readableEnded)end();else req.resume();
 });
}
// Strict UTF-8 scanner validates JSON grammar and duplicate *decoded* keys
// (including escaped equivalents) without constructing the payload object.
// The exact authenticated bytes are still handed to a future parser once.
export function assertUniqueJsonBytes(bytes){
 let text;try{text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);}catch{fail();}
 let pos=0,nodes=0;const literal=/(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?)/y;const ws=()=>{while(pos<text.length&&/[\x20\t\r\n]/.test(text[pos]))pos++;};
 function str(){if(text[pos++]!=='"')fail();const start=pos-1;while(pos<text.length){const ch=text[pos++];if(ch==='"'){try{return JSON.parse(text.slice(start,pos));}catch{fail();}}if(ch.charCodeAt(0)<0x20)fail();if(ch==='\\'){if(pos>=text.length)fail();const esc=text[pos++];if(esc==='u'){if(!/^[0-9A-Fa-f]{4}$/.test(text.slice(pos,pos+4)))fail();pos+=4;}else if(!'"\\/bfnrt'.includes(esc))fail();}}fail();}
 function value(depth){if(depth>32||++nodes>8192)fail();ws();const ch=text[pos];if(ch==='{'){pos++;ws();const keys=new Set();if(text[pos]==='}'){pos++;return;}while(true){ws();const key=str();if(keys.has(key))fail();keys.add(key);ws();if(text[pos++]!==':')fail();value(depth+1);ws();const n=text[pos++];if(n==='}')return;if(n!==',')fail();}}
  else if(ch==='['){pos++;ws();if(text[pos]===']'){pos++;return;}while(true){value(depth+1);ws();const n=text[pos++];if(n===']')return;if(n!==',')fail();}}
  else if(ch==='"')str();else{literal.lastIndex=pos;const m=literal.exec(text);if(!m)fail();pos=literal.lastIndex;}}
 ws();if(text[pos]!=='{')fail();value(0);ws();if(pos!==text.length)fail();return true;
}
function assertBodySyntax(scan,body){
 if(scan.method==='GET'||body.length===0)return;
 const media=scan.selected.contentTypeOrEmpty;
 if(media.startsWith('application/json'))assertUniqueJsonBytes(body);
 else if(media.startsWith('application/x-www-form-urlencoded')){if(!/^key=[a-f0-9]{64}$/.test(body.toString('latin1')))fail();}
 else fail();
}
export function nonceReservationRecord(fields,now){
 if(!fields||!HEX64.test(fields.keyIdHex)||!HEX32.test(fields.nonceHex)||!Number.isSafeInteger(now)||now<1||now>Number.MAX_SAFE_INTEGER-NONCE_TTL_MS)fail();fresh(fields,now);
 const nonceDigest=createHash('sha256').update(JSON.stringify(['grs:synthetic-edge-preview:nonce:v1',fields.keyIdHex,fields.nonceHex])).digest('hex');
 return Object.freeze({keyId:fields.keyIdHex,nonceDigest,receivedAt:new Date(now),expiresAt:new Date(now+NONCE_TTL_MS)});
}
// Explicit dependency boundary: no permissive defaults. Actual future mount
// must supply independently reviewed shared manifest, branded target-bound
// quota and replay stores, and exact private runtime configuration. This
// isolated review adapter does not certify or assign user/tenant authority.
export function createOriginAdmission({policy,publicKeySpki,assetPaths,edgeRouteRule,assertEdgeRouteHeaders,reserveQuota,reserveNonce,clock=Date.now}={}){
 const p=trustedEdgePolicy(policy);if(!(publicKeySpki instanceof Uint8Array)||publicKeySpki.length!==44||!Array.isArray(assetPaths)||assetPaths.length>128||assetPaths.some(x=>typeof x!=='string'||x.length>200||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.(?:js|css|woff2|png|svg)$/.test(x))||new Set(assetPaths).size!==assetPaths.length||[edgeRouteRule,assertEdgeRouteHeaders,reserveQuota,reserveNonce,clock].some(x=>typeof x!=='function'))fail();
 const key=new Uint8Array(publicKeySpki),assets=Object.freeze([...assetPaths]),accepted=new WeakMap();let disposed=false;
 const refuseResult=()=>Object.freeze({status:'refused',httpStatus:403,closeConnection:true});
 async function admit(req){
  try{if(disposed||req.readableEnded||req.readableEncoding||req.readableFlowing===true||req.listenerCount('data')!==0)fail();req.pause();const start=nowOf(clock),scan=scanOriginRawRequest(req,p),rule=edgeRouteRule(scan.method,scan.target,assets);if(!rule||rule.method!==scan.method||!Number.isSafeInteger(rule.max)||rule.max<0||rule.max>65536||scan.declared>rule.max||assertEdgeRouteHeaders(rule,scan.selected)===false)fail();
   const wire=await fieldsFromWireHeaders({policy:p,method:scan.method,target:scan.target,headers:scan.entries});if(!await verifyEdgeSignature({...wire,publicKeySpki:key,policy:p,clock}))fail();
   const preBody=nowOf(clock);if(preBody<start)fail();fresh(wire.fields,preBody);
   const body=await collect(req,scan.declared,BODY_TIMEOUT_MS);if(!await verifyEdgeRequest({...wire,publicKeySpki:key,policy:p,request:{method:scan.method,target:scan.target,headers:scan.entries,body},clock}))fail();
   assertBodySyntax(scan,body);
   const beforeQuota=nowOf(clock);if(beforeQuota<preBody||disposed)fail();fresh(wire.fields,beforeQuota);
   // Quota implementations are pending separate catalog integration. A false,
   // exception or ambiguous result refuses before nonce claim/route dispatch.
   if(await bounded(reserveQuota,Object.freeze({subjectAlias:wire.fields.opaqueSubjectAliasHex,method:scan.method,asset:scan.target.startsWith('/preview-assets/'),now:beforeQuota}))!==true)fail();
   const beforeNonce=nowOf(clock);if(beforeNonce<beforeQuota||disposed)fail();const record=nonceReservationRecord(wire.fields,beforeNonce);
   if(await bounded(reserveNonce,record)!==true)fail();
   const after=nowOf(clock);if(after<beforeNonce||disposed)fail();fresh(wire.fields,after);
   const token=Object.freeze({scope:'edge-review-admitted'});const cleanHeaders=Object.freeze(splitEdgeRequestHeaders(scan.entries).headers.map(x=>Object.freeze([...x])));
   accepted.set(token,{method:scan.method,target:scan.target,headers:cleanHeaders,body:Buffer.from(body),timestampDecimal:wire.fields.timestampDecimal,admittedAt:after});return Object.freeze({status:'admitted',token});
  }catch{try{req.pause();}catch{}return refuseResult();}
 }
 function take(token){if(disposed||!accepted.has(token))fail();const value=accepted.get(token);accepted.delete(token);const now=nowOf(clock);if(now<value.admittedAt)fail();fresh(value,now);const {admittedAt,timestampDecimal,...request}=value;return Object.freeze({...request,body:Buffer.from(request.body)});}
 return Object.freeze({admit,take,dispose(){disposed=true;key.fill(0);}});
}
// Caller-side refusal only, never emits request details or headers. Close
// connection after generic error so an unread/ambiguous stream cannot be used
// for another request. It is intentionally not a server or route mount.
export function rejectOriginHttp(req,res,result){
 if(result?.status!=='refused')fail();req.pause();if(res.headersSent){req.destroy();return;}res.statusCode=403;res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');res.setHeader('Connection','close');res.end('{"error":"UNAVAILABLE"}',()=>{if(!req.complete)req.destroy();});
}
