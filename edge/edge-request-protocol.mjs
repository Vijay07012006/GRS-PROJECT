// Stage A only: pure signed-edge request primitives. No listener, Worker,
// Access trust, route authorization, nonce store, provider, or hosted mount.
import {grievanceRequestLimit} from '../server/workflow/grievance-transport-limits.mjs';
const DOMAIN='grs:synthetic-edge-preview:req:v1';
const ENCODER=new TextEncoder();
export const MAX_REQUEST_AGE_MS=30_000;
export const MAX_FUTURE_SKEW_MS=5_000;
export const EDGE_FIELDS=Object.freeze([
 'keyIdHex','externalOrigin','backendOrigin','opaqueSubjectAliasHex','accessAudienceDigestHex','ipAliasHexOrEmpty',
 'timestampDecimal','nonceHex','HTTPMethod','canonicalRequestTarget','bodySha256Hex','bodyLengthDecimal',
 'contentTypeOrEmpty','browserOriginOrEmpty','secFetchSiteOrEmpty','xGrsPilotOrEmpty',
 'xGrsCsrfOrEmpty','xGrsCeremonyCsrfOrEmpty','xGrsAccountCsrfOrEmpty','xGrsPreviewOperatorOrEmpty','knownCookieHeaderSha256Hex'
]);
const POLICY_FIELDS=['keyIdHex','externalOrigin','backendOrigin','opaqueSubjectAliasHex','accessAudienceDigestHex'];
export const APP_HEADER_FIELDS=Object.freeze({
 'x-grs-pilot':'xGrsPilotOrEmpty',
 'x-grs-csrf':'xGrsCsrfOrEmpty',
 'x-grs-ceremony-csrf':'xGrsCeremonyCsrfOrEmpty',
 'x-grs-account-csrf':'xGrsAccountCsrfOrEmpty',
 'x-grs-preview-operator':'xGrsPreviewOperatorOrEmpty'
});
export const EDGE_ENVELOPE_HEADERS=Object.freeze([
 'x-grs-edge-version','x-grs-edge-key-id','x-grs-edge-timestamp','x-grs-edge-nonce',
 'x-grs-edge-subject','x-grs-edge-audience','x-grs-edge-ip-alias','x-grs-edge-body-sha256',
 'x-grs-edge-body-length','x-grs-edge-external-origin','x-grs-edge-signature'
]);
export const EDGE_COOKIE_NAMES=Object.freeze([
 '__Host-grs_edge_access','__Host-grs_edge_operator','__Host-grs_edge_session','__Host-grs_edge_csrf',
 '__Host-grs_edge_ceremony','__Host-grs_edge_ceremony_csrf','__Host-grs_edge_account','__Host-grs_edge_account_csrf'
]);
const ENVELOPE_FIELDS=Object.freeze({
 'x-grs-edge-key-id':'keyIdHex','x-grs-edge-timestamp':'timestampDecimal','x-grs-edge-nonce':'nonceHex',
 'x-grs-edge-subject':'opaqueSubjectAliasHex','x-grs-edge-audience':'accessAudienceDigestHex',
 'x-grs-edge-ip-alias':'ipAliasHexOrEmpty','x-grs-edge-body-sha256':'bodySha256Hex',
 'x-grs-edge-body-length':'bodyLengthDecimal','x-grs-edge-external-origin':'externalOrigin'
});
const HEADER_NAMES=new Set(['content-type','content-length','origin','sec-fetch-site','cookie',...Object.keys(APP_HEADER_FIELDS)]);
const EDGE_HEADER_SET=new Set(EDGE_ENVELOPE_HEADERS);
const COOKIE_SET=new Set(EDGE_COOKIE_NAMES);
const DNS_LABEL='[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const EXTERNAL_HOST=new RegExp('^'+DNS_LABEL+'\\.'+DNS_LABEL+'\\.workers\\.dev$');
const BACKEND_HOST=new RegExp('^grs-canonical-edge-preview(?:-[a-z0-9]+)*\\.onrender\\.com$');
const HEX64=/^[a-f0-9]{64}$/,HEX32=/^[a-f0-9]{32}$/,ID24=/^[a-f0-9]{24}$/;
const DENIED='EDGE_REQUEST_REFUSED';
function refuse(){throw Error(DENIED);}
function exactRecord(value,keys){
 if(!value||typeof value!=='object'||Array.isArray(value)||![Object.prototype,null].includes(Object.getPrototypeOf(value)))refuse();
 const descriptors=Object.getOwnPropertyDescriptors(value),names=Reflect.ownKeys(descriptors);
 if(names.length!==keys.length||keys.some(k=>!Object.hasOwn(descriptors,k)||!Object.hasOwn(descriptors[k],'value')||!descriptors[k].enumerable))refuse();
 return Object.fromEntries(keys.map(k=>[k,descriptors[k].value]));
}
const hex64=v=>typeof v==='string'&&HEX64.test(v);
const hex32=v=>typeof v==='string'&&HEX32.test(v);
function decimal(v,{zero=true,max=Number.MAX_SAFE_INTEGER}={}){
 if(typeof v!=='string'||!(zero?/^(?:0|[1-9][0-9]{0,15})$/:/^[1-9][0-9]{0,15}$/).test(v))refuse();
 const n=Number(v);if(!Number.isSafeInteger(n)||n>max||String(n)!==v)refuse();return n;
}
function timestamp(v){if(typeof v!=='string'||! /^[1-9][0-9]{11,15}$/.test(v))refuse();return decimal(v,{zero:false});}
function origin(value,re){
 if(typeof value!=='string'||value.length>253||!value.startsWith('https://'))refuse();
 let u;try{u=new URL(value);}catch{refuse();}
 if(u.origin!==value||u.protocol!=='https:'||u.username||u.password||u.port||!re.test(u.hostname)||u.hostname.split('.')[0].length>63)refuse();return value;
}
export function trustedEdgePolicy(input){
 const p=exactRecord(input,POLICY_FIELDS);
 if(!hex64(p.keyIdHex)||!hex64(p.opaqueSubjectAliasHex)||!hex64(p.accessAudienceDigestHex))refuse();
 origin(p.externalOrigin,EXTERNAL_HOST);origin(p.backendOrigin,BACKEND_HOST);
 return Object.freeze(p);
}
function checkCrypto(c){
 if(!c?.subtle||['digest','importKey','sign','verify'].some(k=>typeof c.subtle[k]!=='function')||typeof c.getRandomValues!=='function')refuse();return c;
}
function bytesToHex(bytes){return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');}
function byteCopy(input,max){
 if(!(input instanceof Uint8Array)||input.byteLength>max)refuse();
 return new Uint8Array(input);
}
async function sha256(bytes,cryptoImpl){return bytesToHex(new Uint8Array(await cryptoImpl.subtle.digest('SHA-256',bytes)));}
function b64url(bytes){
 let ascii='';for(const b of bytes)ascii+=String.fromCharCode(b);
 return btoa(ascii).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
}
function fromB64url(value,bytes){
 const length=Math.ceil(bytes*8/6);
 if(typeof value!=='string'||value.length!==length||!/^[A-Za-z0-9_-]+$/.test(value))refuse();
 let ascii;try{ascii=atob(value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4));}catch{refuse();}
 const out=Uint8Array.from(ascii,ch=>ch.charCodeAt(0));
 if(out.length!==bytes||b64url(out)!==value)refuse();return out;
}
const token=v=>{try{fromB64url(v,32);return true;}catch{return false;}};
const mark=v=>v===''||v==='1';
const optionalToken=v=>v===''||token(v);
function gateToken(v){
 if(typeof v!=='string'||! /^[1-9][0-9]{11,14}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(v))return false;
 try{decimal(v.split('.')[0],{zero:false});return true;}catch{return false;}
}
function cookieValue(name,v){return name==='__Host-grs_edge_access'||name==='__Host-grs_edge_operator'?gateToken(v):token(v);}
export function canonicalEdgeCookieHeader(raw=''){
 if(typeof raw!=='string'||raw.length>4096||! /^[\x20-\x7e]*$/.test(raw))refuse();
 if(raw==='')return '';
 const found=new Map();
 for(const part of raw.split(';')){
  const chunk=part.trim(),at=chunk.indexOf('=');
  if(at<1)refuse();const name=chunk.slice(0,at),value=chunk.slice(at+1);
  // Unknown third-party cookies are discarded, never signed or forwarded.
  // Old GRS families and case/lookalikes are not silently mapped.
  if(!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)||! /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(value))refuse();
  if(!COOKIE_SET.has(name)){if(/^(?:__host-|__secure-)?grs(?:[_-]|$)/i.test(name))refuse();continue;}
  if(found.has(name)||!cookieValue(name,value))refuse();found.set(name,value);
 }
 return EDGE_COOKIE_NAMES.filter(k=>found.has(k)).map(k=>k+'='+found.get(k)).join('; ');
}
export function canonicalRequestTarget(target){
 if(typeof target!=='string'||target.length>1024||! /^[\x21-\x7e]+$/.test(target)||/[%\\#]/.test(target))refuse();
 const pieces=target.split('?');if(pieces.length>2)refuse();const [path,query]=pieces;
 if(!/^\/(?:[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*)?$/.test(path)||path.split('/').some(s=>s==='.'||s==='..'))refuse();
 if(query!==undefined){
  const parts=path.split('/');
  if(parts.length!==7||parts[1]!=='api'||parts[2]!=='pilot'||parts[3]!=='grievances'||!ID24.test(parts[4])||!['student','staff'].includes(parts[5])||parts[6]!=='cases'||
    !/^limit=(?:[1-9]|[1-4][0-9]|50)(?:&before=[a-f0-9]{24})?$/.test(query))refuse();
 }
 // Syntax only. This is not the future exact route/method authorization manifest.
 return target;
}
function mediaPolicy(method,target,media,length){
 if(!['GET','POST'].includes(method))refuse();const path=target.split('?')[0];
 if(method==='GET'){if(media!==''||length!==0)refuse();return;}
 if(path==='/access'||path==='/operator'){
  if(!['application/x-www-form-urlencoded','application/x-www-form-urlencoded; charset=utf-8'].includes(media)||length<1||length>1024)refuse();return;
 }
 const max=grievanceRequestLimit(method,target)??(path.startsWith('/api/pilot/passkeys/')?65536:path.startsWith('/api/preview/operator/')?4096:8192);
 if(path==='/access/logout'&&media===''&&length===0)return;
 if(!['application/json','application/json; charset=utf-8'].includes(media)||length<1||length>max)refuse();
}
function browserPolicy(method,external,requestOrigin,site){
 if(requestOrigin!==''&&requestOrigin!==external||method==='POST'&&requestOrigin!==external)refuse();
 if(site!==''&&site!=='same-origin'&&!(method==='GET'&&site==='none'))refuse();
}
function normalizedHeaders(entries,{allowEnvelope=false}={}){
 if(!Array.isArray(entries)||entries.length>32||typeof allowEnvelope!=='boolean')refuse();
 const values=new Map();let total=0;
 for(const pair of entries){
  if(!Array.isArray(pair)||pair.length!==2||typeof pair[0]!=='string'||typeof pair[1]!=='string')refuse();
  const [raw,value]=pair;
  if(!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}$/.test(raw)||! /^[\x20-\x7e]*$/.test(value)||value.length>4096)refuse();
  total+=raw.length+value.length;if(total>12288)refuse();const name=raw.toLowerCase();
  // Callers provide the selected raw header entries, not a Headers object
  // which may already have folded duplicates. Unknown x-grs-* must be
  // included by caller's scanner and denied here before any forwarding.
  if(!HEADER_NAMES.has(name)&&!(allowEnvelope&&EDGE_HEADER_SET.has(name)))refuse();
  if(values.has(name)||value!==value.trim()||value==='')refuse();values.set(name,value);
 }
 return values;
}
export function canonicalAppHeaderValues(entries,{mode='browser'}={}){
 if(!['browser','origin'].includes(mode))refuse();
 const values=normalizedHeaders(entries),out={contentTypeOrEmpty:values.get('content-type')??'',browserOriginOrEmpty:values.get('origin')??'',secFetchSiteOrEmpty:values.get('sec-fetch-site')??''};
 for(const [name,key] of Object.entries(APP_HEADER_FIELDS))out[key]=values.get(name)??'';
 if(!mark(out.xGrsPilotOrEmpty)||!mark(out.xGrsPreviewOperatorOrEmpty)||![out.xGrsCsrfOrEmpty,out.xGrsCeremonyCsrfOrEmpty,out.xGrsAccountCsrfOrEmpty].every(optionalToken))refuse();
 const rawCookie=values.get('cookie')??'',canonicalCookieHeader=canonicalEdgeCookieHeader(rawCookie);
 // Browser cookies may contain unrelated Access cookies to discard. The
 // transmitted origin Cookie must already be exact canonical GRS-only bytes.
 if(mode==='origin'&&rawCookie!==canonicalCookieHeader)refuse();
 return Object.freeze({...out,canonicalCookieHeader,contentLengthOrEmpty:values.get('content-length')??''});
}
export function edgeEnvelopeHeaders(fields,signature,policy){
 const f=canonicalEdgeFields(fields,policy);fromB64url(signature,64);
 const entries=[['x-grs-edge-version','1'],['x-grs-edge-signature',signature]];
 for(const [name,key] of Object.entries(ENVELOPE_FIELDS)){if(key!=='ipAliasHexOrEmpty'||f[key]!=='')entries.push([name,f[key]]);}
 return Object.freeze(entries.map(e=>Object.freeze(e)));
}
export function splitEdgeRequestHeaders(entries){
 const values=normalizedHeaders(entries,{allowEnvelope:true});
 if(values.get('x-grs-edge-version')!=='1')refuse();
 const signature=values.get('x-grs-edge-signature');fromB64url(signature,64);
 const envelope={};
 for(const [name,key] of Object.entries(ENVELOPE_FIELDS)){
  const value=values.get(name);
  if(value===undefined&&key!=='ipAliasHexOrEmpty')refuse();
  envelope[key]=value??'';
 }
 if(!hex64(envelope.keyIdHex)||!hex64(envelope.opaqueSubjectAliasHex)||!hex64(envelope.accessAudienceDigestHex)||!hex64(envelope.bodySha256Hex)||
   !hex32(envelope.nonceHex)||(envelope.ipAliasHexOrEmpty!==''&&!hex64(envelope.ipAliasHexOrEmpty)))refuse();
 timestamp(envelope.timestampDecimal);decimal(envelope.bodyLengthDecimal,{max:65536});origin(envelope.externalOrigin,EXTERNAL_HOST);
 return Object.freeze({envelope:Object.freeze(envelope),signature,headers:Object.freeze([...values].filter(([k])=>HEADER_NAMES.has(k)).map(e=>Object.freeze(e)))});
}
// Pre-body declaration reconstruction from exact origin-selected raw fields.
// This only prepares bytes for verifyEdgeSignature; it is not permission to
// enter a route or reserve a nonce until full body verification succeeds.
export async function fieldsFromWireHeaders({policy,method,target,headers,cryptoImpl=globalThis.crypto}={}){
 const p=trustedEdgePolicy(policy),c=checkCrypto(cryptoImpl),wire=splitEdgeRequestHeaders(headers),selected=canonicalAppHeaderValues(wire.headers,{mode:'origin'});
 const requestTarget=canonicalRequestTarget(target),len=decimal(wire.envelope.bodyLengthDecimal,{max:65536});
 if(selected.contentLengthOrEmpty!==''&&decimal(selected.contentLengthOrEmpty,{max:65536})!==len)refuse();
 const {canonicalCookieHeader,contentLengthOrEmpty:_,...signedHeaders}=selected;
 const cookieHash=await sha256(ENCODER.encode(canonicalCookieHeader),c);
 const fields=canonicalEdgeFields({...p,...wire.envelope,HTTPMethod:method,canonicalRequestTarget:requestTarget,...signedHeaders,knownCookieHeaderSha256Hex:cookieHash},p);
 return Object.freeze({fields,signature:wire.signature});
}
export function canonicalEdgeFields(input,policy){
 const p=trustedEdgePolicy(policy),f=exactRecord(input,EDGE_FIELDS);
 if(EDGE_FIELDS.some(k=>typeof f[k]!=='string')||POLICY_FIELDS.some(k=>f[k]!==p[k])||!(f.ipAliasHexOrEmpty===''||hex64(f.ipAliasHexOrEmpty))||
  !hex32(f.nonceHex)||!hex64(f.bodySha256Hex)||!hex64(f.knownCookieHeaderSha256Hex))refuse();
 timestamp(f.timestampDecimal);
 const len=decimal(f.bodyLengthDecimal,{max:65536});
 canonicalRequestTarget(f.canonicalRequestTarget);
 mediaPolicy(f.HTTPMethod,f.canonicalRequestTarget,f.contentTypeOrEmpty,len);
 browserPolicy(f.HTTPMethod,p.externalOrigin,f.browserOriginOrEmpty,f.secFetchSiteOrEmpty);
 if(!mark(f.xGrsPilotOrEmpty)||!mark(f.xGrsPreviewOperatorOrEmpty)||![f.xGrsCsrfOrEmpty,f.xGrsCeremonyCsrfOrEmpty,f.xGrsAccountCsrfOrEmpty].every(optionalToken))refuse();
 return Object.freeze(f);
}
export function canonicalRequestBytes(input,policy){
 const value=canonicalEdgeFields(input,policy);
 return ENCODER.encode(JSON.stringify([DOMAIN,...EDGE_FIELDS.map(k=>value[k])]));
}
function clockValue(clock){
 if(typeof clock!=='function')refuse();const now=clock();if(!Number.isSafeInteger(now)||now<=0)refuse();return now;
}
function freshAt(timestampDecimal,now){
 const t=timestamp(timestampDecimal);
 if(t-now>MAX_FUTURE_SKEW_MS||now-t>MAX_REQUEST_AGE_MS)refuse();return t;
}
export function freshNonce(cryptoImpl=globalThis.crypto){return bytesToHex(checkCrypto(cryptoImpl).getRandomValues(new Uint8Array(16)));}
export async function fieldsFromRequest({policy,method,target,headers,body,timestampMs,nonceHex,ipAliasHexOrEmpty='',mode='browser',cryptoImpl=globalThis.crypto}={}){
 const p=trustedEdgePolicy(policy),c=checkCrypto(cryptoImpl);
 if(!Number.isSafeInteger(timestampMs)||timestampMs<=0||!hex32(nonceHex))refuse();timestamp(String(timestampMs));
 const requestTarget=canonicalRequestTarget(target),selected=canonicalAppHeaderValues(headers,{mode});
 const raw=byteCopy(body,65536);
 mediaPolicy(method,requestTarget,selected.contentTypeOrEmpty,raw.byteLength);
 browserPolicy(method,p.externalOrigin,selected.browserOriginOrEmpty,selected.secFetchSiteOrEmpty);
 if(selected.contentLengthOrEmpty!==''&&decimal(selected.contentLengthOrEmpty,{max:65536})!==raw.byteLength)refuse();
 const {canonicalCookieHeader,contentLengthOrEmpty:_,...signedHeaders}=selected;
 const bodyHash=await sha256(raw,c),cookieHash=await sha256(ENCODER.encode(canonicalCookieHeader),c);
 return canonicalEdgeFields({...p,ipAliasHexOrEmpty,timestampDecimal:String(timestampMs),nonceHex,HTTPMethod:method,canonicalRequestTarget:requestTarget,
  bodySha256Hex:bodyHash,bodyLengthDecimal:String(raw.byteLength),...signedHeaders,knownCookieHeaderSha256Hex:cookieHash},p);
}
function validSpki(input){
 const key=byteCopy(input,44);
 // RFC 8410 Ed25519 SPKI: exact DER algorithm OID, no parameters,
 // one 32-byte public key, and zero unused bits. No alternate encodings.
 const prefix=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];
 if(key.length!==44||prefix.some((v,i)=>key[i]!==v))refuse();return key;
}
export async function edgePublicKeyId(publicKeySpki,cryptoImpl=globalThis.crypto){return sha256(validSpki(publicKeySpki),checkCrypto(cryptoImpl));}
async function pinnedVerifyKey(publicKeySpki,p,c){
 const spki=validSpki(publicKeySpki);
 if(await sha256(spki,c)!==p.keyIdHex)refuse();
 return c.subtle.importKey('spki',spki,{name:'Ed25519'},false,['verify']);
}
function privateKeyOK(key){
 return key?.type==='private'&&key.extractable===false&&key.algorithm?.name==='Ed25519'&&Array.isArray(key.usages)&&key.usages.length===1&&key.usages[0]==='sign';
}
export async function createEdgeSigner({privateKey,publicKeySpki,policy,clock=Date.now,cryptoImpl=globalThis.crypto}={}){
 const p=trustedEdgePolicy(policy),c=checkCrypto(cryptoImpl);
 if(!privateKeyOK(privateKey))refuse();const publicKey=await pinnedVerifyKey(publicKeySpki,p,c);
 // Self-check key-pair match once with independent ephemeral domain bytes.
 const proof=ENCODER.encode('grs:synthetic-edge-preview:key-check:v1:'+freshNonce(c));
 const sig=await c.subtle.sign({name:'Ed25519'},privateKey,proof);
 if(!await c.subtle.verify({name:'Ed25519'},publicKey,sig,proof))refuse();
 return Object.freeze({async sign(fields){
  const validated=canonicalEdgeFields(fields,p),now=clockValue(clock);freshAt(validated.timestampDecimal,now);
  const canonical=canonicalRequestBytes(validated,p),signature=new Uint8Array(await c.subtle.sign({name:'Ed25519'},privateKey,canonical));
  if(signature.length!==64)refuse();const after=clockValue(clock);if(after<now)refuse();freshAt(validated.timestampDecimal,after);
  return b64url(signature);
 }});
}
async function checkSigned({fields,signature,publicKeySpki,policy,clock,cryptoImpl}){
 const p=trustedEdgePolicy(policy),c=checkCrypto(cryptoImpl),f=canonicalEdgeFields(fields,p),now=clockValue(clock);
 freshAt(f.timestampDecimal,now);const sig=fromB64url(signature,64),key=await pinnedVerifyKey(publicKeySpki,p,c);
 if(!await c.subtle.verify({name:'Ed25519'},key,sig,canonicalRequestBytes(f,p)))refuse();
 const after=clockValue(clock);if(after<now)refuse();freshAt(f.timestampDecimal,after);return {p,c,f,after};
}
// Signature-only validation is useful in pre-body admission, but never grants
// a route, session or replay claim. Full verified request must use actual bytes.
export async function verifyEdgeSignature({fields,signature,publicKeySpki,policy,clock=Date.now,cryptoImpl=globalThis.crypto}={}){
 try{await checkSigned({fields,signature,publicKeySpki,policy,clock,cryptoImpl});return true;}catch{return false;}
}
export async function verifyEdgeRequest({fields,signature,publicKeySpki,policy,request,clock=Date.now,cryptoImpl=globalThis.crypto}={}){
 try{
  const {p,c,f,after}=await checkSigned({fields,signature,publicKeySpki,policy,clock,cryptoImpl});
  const actual=exactRecord(request,['method','target','headers','body']),wire=splitEdgeRequestHeaders(actual.headers);
  if(wire.signature!==signature||Object.keys(wire.envelope).some(k=>wire.envelope[k]!==f[k]))refuse();
  const rebuilt=await fieldsFromRequest({...actual,headers:wire.headers,policy:p,timestampMs:timestamp(f.timestampDecimal),nonceHex:f.nonceHex,ipAliasHexOrEmpty:f.ipAliasHexOrEmpty,mode:'origin',cryptoImpl:c});
  if(EDGE_FIELDS.some(k=>f[k]!==rebuilt[k]))refuse();
  const now=clockValue(clock);if(now<after)refuse();freshAt(f.timestampDecimal,now);return true;
 }catch{return false;}
}
