import test from 'node:test';
import assert from 'node:assert/strict';
import {webcrypto,createPublicKey,createPrivateKey,verify,sign,randomBytes} from 'node:crypto';
import {EDGE_FIELDS,APP_HEADER_FIELDS,EDGE_COOKIE_NAMES,MAX_REQUEST_AGE_MS,MAX_FUTURE_SKEW_MS,trustedEdgePolicy,
 canonicalRequestTarget,canonicalEdgeCookieHeader,canonicalAppHeaderValues,edgePublicKeyId,fieldsFromRequest,canonicalRequestBytes,
 canonicalEdgeFields,createEdgeSigner,verifyEdgeSignature,verifyEdgeRequest,edgeEnvelopeHeaders,splitEdgeRequestHeaders,fieldsFromWireHeaders,freshNonce} from './edge-request-protocol.mjs';
const c=webcrypto,now=1_800_000_000_000,clock=()=>now,enc=TextEncoder.prototype.encode.bind(new TextEncoder());
const hex=n=>randomBytes(n).toString('hex'),token=()=>randomBytes(32).toString('base64url');
const gate=()=>String(now+60000)+'.'+hex(16)+'.'+hex(32);
const externalOrigin='https://grs-edge-fixture.synthetic-account.workers.dev',backendOrigin='https://grs-canonical-edge-preview-fixture.onrender.com';
const refuse=/EDGE_REQUEST_REFUSED/;
const newBody=()=>enc(JSON.stringify({title:'Fictional concern',description:'No real data',category:'academic'}));
const sameBytes=(a,b)=>Buffer.from(a).equals(Buffer.from(b));
async function keypair(){const pair=await c.subtle.generateKey({name:'Ed25519'},true,['sign','verify']);
 const publicKeySpki=new Uint8Array(await c.subtle.exportKey('spki',pair.publicKey)),privatePkcs8=new Uint8Array(await c.subtle.exportKey('pkcs8',pair.privateKey));
 const privateKey=await c.subtle.importKey('pkcs8',privatePkcs8,{name:'Ed25519'},false,['sign']);
 const nodePrivate=createPrivateKey({key:Buffer.from(privatePkcs8),format:'der',type:'pkcs8'});privatePkcs8.fill(0);return {privateKey,publicKeySpki,nodePrivate};}
function replaceHeader(entries,name,value){return entries.map(([k,v])=>[k,k.toLowerCase()===name.toLowerCase()?value:v]);}
function omitHeader(entries,name){return entries.filter(([k])=>k.toLowerCase()!==name.toLowerCase());}
async function fixture({method='POST',target='/api/pilot/grievances/'+hex(12)+'/student/cases',body=newBody(),ip=true}={}){
 const keys=await keypair(),policy=trustedEdgePolicy({keyIdHex:await edgePublicKeyId(keys.publicKeySpki,c),externalOrigin,backendOrigin,opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:hex(32)});
 const rawCookie=EDGE_COOKIE_NAMES.map((name,i)=>name+'='+(i<2?gate():token())).reverse().join('; '),canonicalCookie=canonicalEdgeCookieHeader(rawCookie);
 // All five headers are included in this cryptographic vector solely to
 // prove independent binding. Real route authorization must forbid invalid
 // combinations and require the right cookie/gate independently.
 const app=[['Origin',externalOrigin],['Sec-Fetch-Site','same-origin'],['X-GRS-Pilot','1'],['X-GRS-CSRF',token()],['X-GRS-Ceremony-CSRF',token()],['X-GRS-Account-CSRF',token()],['X-GRS-Preview-Operator','1'],['Cookie',rawCookie]];
 if(method==='POST')app.push(['Content-Type','application/json'],['Content-Length',String(body.byteLength)]);
 const fields=await fieldsFromRequest({policy,method,target,headers:app,body,timestampMs:now,nonceHex:freshNonce(c),ipAliasHexOrEmpty:ip?hex(32):'',cryptoImpl:c});
 const signer=await createEdgeSigner({...keys,policy,clock,cryptoImpl:c}),signature=await signer.sign(fields);
 const headers=[...replaceHeader(app,'cookie',canonicalCookie),...edgeEnvelopeHeaders(fields,signature,policy)];
 const verifyArgs={fields,signature,publicKeySpki:keys.publicKeySpki,policy,clock,cryptoImpl:c};
 return {keys,policy,fields,signature,signer,verifyArgs,request:{method,target,headers,body},app};
}
test('canonical ordered UTF-8 array and cross-runtime standard Ed25519 agreement',async()=>{
 const f=await fixture();
 const expected=['grs:synthetic-edge-preview:req:v1',...EDGE_FIELDS.map(k=>f.fields[k])];
 assert.deepEqual(JSON.parse(new TextDecoder().decode(canonicalRequestBytes(f.fields,f.policy))),expected);
 const reversed=Object.fromEntries(Object.entries(f.fields).reverse());
 assert(sameBytes(canonicalRequestBytes(reversed,f.policy),canonicalRequestBytes(f.fields,f.policy)));
 const data=canonicalRequestBytes(f.fields,f.policy),nodePublic=createPublicKey({key:Buffer.from(f.keys.publicKeySpki),format:'der',type:'spki'});
 assert.equal(verify(null,data,nodePublic,Buffer.from(f.signature,'base64url')),true);
 const nodeSignature=sign(null,data,f.keys.nodePrivate).toString('base64url');
 assert.equal(await verifyEdgeSignature({...f.verifyArgs,signature:nodeSignature}),true);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:f.request}),true);
 const wire=await fieldsFromWireHeaders({policy:f.policy,method:f.request.method,target:f.request.target,headers:f.request.headers,cryptoImpl:c});
 assert(sameBytes(canonicalRequestBytes(wire.fields,f.policy),data));assert.equal(wire.signature===f.signature,true);
});
test('each of the five application auth-sensitive headers binds independently; missing is not a default',async()=>{
 const f=await fixture();
 assert.equal(Object.keys(APP_HEADER_FIELDS).length,5);
 for(const [header,field] of Object.entries(APP_HEADER_FIELDS)){
  const changed=field.endsWith('CsrfOrEmpty')?token():'';
  assert.equal(await verifyEdgeSignature({...f.verifyArgs,fields:{...f.fields,[field]:changed}}),false,'signed field tamper '+header);
  assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...f.request,headers:omitHeader(f.request.headers,header)}}),false,'wire omission '+header);
  const alternate=changed===''?'0':changed;
  assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...f.request,headers:replaceHeader(f.request.headers,header,alternate)}}),false,'wire tamper '+header);
 }
});
test('wire envelope exact, body and canonical cookie bytes independently bound',async()=>{
 const f=await fixture(),r=f.request;
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,body:enc('x'.repeat(r.body.length))}}),false);
 const mutated=new Uint8Array(r.body);mutated[mutated.length-1]^=1;
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,body:mutated}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,target:r.target.replace('student','staff')}}),false);
 for(const [name,replacement] of [['origin','https://other.invalid'],['sec-fetch-site','cross-site'],['content-type','application/json; charset=utf-8']])assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,name,replacement)}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:omitHeader(r.headers,'sec-fetch-site')}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,method:'GET'}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,'content-length',String(r.body.length+1))}}),false);
 const cookie=r.headers.find(([k])=>k.toLowerCase()==='cookie')[1];
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,'cookie',cookie+'; unrelated=value')}}),false);
 const chunks=cookie.split('; ');
 const first=chunks[0].split('=')[1],second=chunks[1].split('=')[1];
 const swapped=cookie.replace(first,'TEMP_MARKER').replace(second,first).replace('TEMP_MARKER',second);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,'cookie',swapped)}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,'cookie',chunks.reverse().join('; '))}}),false);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,'cookie',cookie.replace(chunks[0].split('=')[1],gate()))}}),false);
 const wire=splitEdgeRequestHeaders(r.headers);
 for(const [name,value] of edgeEnvelopeHeaders(f.fields,f.signature,f.policy)){
  const bad=name.endsWith('version')?'2':name.endsWith('signature')?Buffer.alloc(64).toString('base64url'):'invalid';
  assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:replaceHeader(r.headers,name,bad)}}),false,'envelope '+name);
  if(name!=='x-grs-edge-ip-alias')assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:omitHeader(r.headers,name)}}),false,'missing '+name);
 }
 assert.equal(Object.keys(wire.envelope).length,9);
 const without=f.app.filter(([k])=>k!=='Cookie');
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...r,headers:without}}),false);
 const noIp=await fixture({ip:false});
 assert.equal(await verifyEdgeRequest({...noIp.verifyArgs,request:noIp.request}),true);
 assert.equal(await verifyEdgeRequest({...noIp.verifyArgs,request:{...noIp.request,headers:[...noIp.request.headers,['x-grs-edge-ip-alias',hex(32)]]}}),false);
});
test('strict key pin, signatures, policy exactness, encodings and immutable data records',async()=>{
 const f=await fixture(),other=await keypair();
 assert.equal(await verifyEdgeSignature({...f.verifyArgs,publicKeySpki:other.publicKeySpki}),false);
 assert.equal(await verifyEdgeSignature({...f.verifyArgs,publicKeySpki:new Uint8Array(44)}),false);
 await assert.rejects(createEdgeSigner({privateKey:other.privateKey,publicKeySpki:f.keys.publicKeySpki,policy:f.policy,clock,cryptoImpl:c}),refuse);
 for(const sig of [f.signature+'=',f.signature.slice(0,-1),f.signature.slice(0,-1)+'B',f.signature.replace(/^./,'+'),null,42])assert.equal(await verifyEdgeSignature({...f.verifyArgs,signature:sig}),false);
 for(const delta of [{keyIdHex:hex(32)},{externalOrigin:'https://alias.synthetic-account.workers.dev'},{backendOrigin:'https://grs-canonical-edge-preview-other.onrender.com'},{opaqueSubjectAliasHex:hex(32)},{accessAudienceDigestHex:hex(32)},{ipAliasHexOrEmpty:hex(32)},{nonceHex:hex(16)},{timestampDecimal:String(now+1)},{bodySha256Hex:hex(32)},{knownCookieHeaderSha256Hex:hex(32)}])assert.equal(await verifyEdgeSignature({...f.verifyArgs,fields:{...f.fields,...delta}}),false);
 for(const delta of [{nonceHex:'F'.repeat(32)},{bodyLengthDecimal:'01'},{timestampDecimal:'01'},{timestampDecimal:'1'},{timestampDecimal:'9007199254740992'},{bodySha256Hex:'x'},{xGrsCsrfOrEmpty:token().slice(0,-1)+'B'},{HTTPMethod:'post'},{extra:'x'}])assert.throws(()=>canonicalEdgeFields({...f.fields,...delta},f.policy),refuse);
 for(const delta of [{externalOrigin:'https://example.invalid'},{externalOrigin:externalOrigin+'/'},{externalOrigin:externalOrigin.toUpperCase()},{backendOrigin:'http://grs-canonical-edge-preview-fixture.onrender.com'},{backendOrigin:backendOrigin+'/x'},{extra:'x'}])assert.throws(()=>trustedEdgePolicy({...f.policy,...delta}),refuse);
 const accessor={...f.fields};Object.defineProperty(accessor,'nonceHex',{enumerable:true,get(){throw Error('must never run');}});assert.throws(()=>canonicalEdgeFields(accessor,f.policy),refuse);
 const withSymbol={...f.fields,[Symbol('x')]:1};assert.throws(()=>canonicalEdgeFields(withSymbol,f.policy),refuse);
});
test('freshness, clock failure and regression fail closed, no replay admission claim',async()=>{
 const f=await fixture();
 for(const t of [now+MAX_REQUEST_AGE_MS,now-MAX_FUTURE_SKEW_MS])assert.equal(await verifyEdgeSignature({...f.verifyArgs,clock:()=>t}),true);
 for(const t of [now+MAX_REQUEST_AGE_MS+1,now-MAX_FUTURE_SKEW_MS-1,NaN,Infinity,0,-1])assert.equal(await verifyEdgeSignature({...f.verifyArgs,clock:()=>t}),false);
 let calls=0;assert.equal(await verifyEdgeSignature({...f.verifyArgs,clock:()=>calls++?now-1:now}),false);
 calls=0;assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:f.request,clock:()=>calls++<2?now:now+MAX_REQUEST_AGE_MS+1}),false);
 await assert.rejects(f.signer.sign({...f.fields,timestampDecimal:String(now-MAX_REQUEST_AGE_MS-1)}),refuse);
 // A repeated verification is intentionally possible: durable replay
 // reservation is a separate Stage B prerequisite, not this primitive.
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:f.request}),true);
 assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:f.request}),true);
});
test('reject ambiguous targets, queries, methods, unknown and duplicate headers and cookies',async()=>{
 const id=hex(12),list='/api/pilot/grievances/'+id+'/student/cases';
 assert.equal(canonicalRequestTarget(list+'?limit=25&before='+id),list+'?limit=25&before='+id);
 for(const target of ['', '//api/pilot/login','/api//pilot/login','/api/../pilot/login','/api/./login','/api/pilot/login/','/%61pi/pilot/login','/api%2fpilot/login','/api/pilot/login#x','/api\\pilot/login','https://other.invalid/api','/api/pilot/login?x=1',list+'?limit=0',list+'?limit=01',list+'?limit=25&limit=26',list+'?before='+id+'&limit=25',list+'?limit=25&before='+id+'&before='+id,list+'?limit=25&role=Student',list+'?',list+'??limit=25','/api/é'])assert.throws(()=>canonicalRequestTarget(target),refuse);
 const valid=[['x-grs-pilot','1'],['X-GRS-CSRF',token()]];
 for(const bad of [[...valid,['X-GRS-PILOT','1']],[...valid,['X-GRS-Unknown','1']],[...valid,['X-GRS-EDGE-VERSION','1']],[...valid,['X-HTTP-Method-Override','GET']],[...valid,['Content-Encoding','gzip']],[...valid,['Transfer-Encoding','chunked']],[...valid,['X-GRS-Preview-Operator','1, 1']],[...valid,['Origin','https://a.invalid\r\nX: y']],[...valid,['Sec-Fetch-Site','']],[...valid,['Cookie','x'.repeat(4097)]]])assert.throws(()=>canonicalAppHeaderValues(bad),refuse);
 const access=gate(),operator=gate(),cookie='__Host-grs_edge_operator='+operator+'; CF_Authorization='+token()+'; __Host-grs_edge_access='+access;
 assert.equal(canonicalEdgeCookieHeader(cookie),'__Host-grs_edge_access='+access+'; __Host-grs_edge_operator='+operator,true);
 for(const bad of ['__Host-grs_pilot_session='+token(),'__Host-grs_preview_access='+gate(),'__Host-grs_edge_access='+access+'; __Host-grs_edge_access='+access,'__host-grs_edge_operator='+operator,'__Host-grs_edge_csrf=bad','__Host-grs_edge_operator='+token(),'bad cookie=x','broken','cookie=x,foo'])assert.throws(()=>canonicalEdgeCookieHeader(bad),refuse);
 const f=await fixture();
 for(const bad of [[...f.request.headers,['x-grs-edge-signature',f.signature]],[...f.request.headers,['x-grs-edge-unknown','1']],[...f.request.headers,['x-grs-unknown','1']],[...f.request.headers,['x-grs-csrf',token()]]])assert.equal(await verifyEdgeRequest({...f.verifyArgs,request:{...f.request,headers:bad}}),false);
});
test('bounded actual bytes, strict media and browser origin context',async()=>{
 const f=await fixture(),base={policy:f.policy,method:'POST',target:'/api/pilot/login',headers:[['Origin',externalOrigin],['Content-Type','application/json']],body:new Uint8Array(8192),timestampMs:now,nonceHex:freshNonce(c),cryptoImpl:c};
 assert.equal((await fieldsFromRequest(base)).bodyLengthDecimal,'8192');
 await assert.rejects(fieldsFromRequest({...base,body:new Uint8Array(8193)}),refuse);
 await assert.rejects(fieldsFromRequest({...base,target:'/api/preview/operator/proof',body:new Uint8Array(4097)}),refuse);
 assert.equal((await fieldsFromRequest({...base,target:'/api/pilot/passkeys/register/verify',body:new Uint8Array(65536)})).bodyLengthDecimal,'65536');
 await assert.rejects(fieldsFromRequest({...base,target:'/api/pilot/passkeys/register/verify',body:new Uint8Array(65537)}),refuse);
 const form={...base,target:'/operator',headers:[['Origin',externalOrigin],['Content-Type','application/x-www-form-urlencoded']],body:new Uint8Array(1024)};
 assert.equal((await fieldsFromRequest(form)).bodyLengthDecimal,'1024');await assert.rejects(fieldsFromRequest({...form,body:new Uint8Array(1025)}),refuse);
 for(const bad of [{method:'HEAD'},{method:'GET'},{headers:omitHeader(base.headers,'origin')},{headers:replaceHeader(base.headers,'origin','null')},{headers:replaceHeader(base.headers,'origin','https://other.invalid')},{headers:[...base.headers,['Sec-Fetch-Site','cross-site']]},{headers:replaceHeader(base.headers,'content-type','text/plain')},{headers:[...base.headers,['Content-Length','0008192']]},{headers:[...base.headers,['Content-Length','8191']]},{body:'not bytes'}])await assert.rejects(fieldsFromRequest({...base,...bad}),refuse);
 const get=await fixture({method:'GET',target:'/api/pilot/session',body:new Uint8Array(0)});assert.equal(await verifyEdgeRequest({...get.verifyArgs,request:get.request}),true);
 const list=await fixture({method:'GET',target:'/api/pilot/grievances/'+hex(12)+'/student/cases?limit=25',body:new Uint8Array(0)});
 assert.equal(await verifyEdgeRequest({...list.verifyArgs,request:list.request}),true);
 assert.equal(await verifyEdgeRequest({...list.verifyArgs,request:{...list.request,target:list.request.target.replace('limit=25','limit=26')}}),false);
 for(const [name,value] of [['x-grs-csrf',token()],['x-grs-preview-operator','1']])assert.equal(await verifyEdgeSignature({...list.verifyArgs,fields:{...list.fields,[APP_HEADER_FIELDS[name]]:''}}),false);
});
