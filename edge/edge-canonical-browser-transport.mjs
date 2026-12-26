// F4 actual canonical browser CI transport; only existing guarded disposable
// D1 fixture and fixed F2 runtime. No real provider or user data.
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import {connect as tcpConnect} from 'node:net';
import {createHash,webcrypto as crypto,X509Certificate} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {createEdgeWorkerHandler,edgeRouteRule} from './edge-worker-handler.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
const listen=server=>new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
const stop=async server=>{if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}};
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const logoutNames=Object.freeze(['access','operator','session','csrf','ceremony','ceremony_csrf','account','account_csrf'].map(x=>'__Host-grs_edge_'+x));
const logoutDeleteLines=Object.freeze(logoutNames.map(name=>name+'=; Max-Age=0; Path=/'+(name.endsWith('_csrf')?'':'; HttpOnly')+'; Secure; SameSite=Strict'));
// Only fixed names, booleans and counts escape this review-only observer.
// Do not retain or expose raw response cookie, request cookie or CSRF values.
export function redactedLogoutObservation(status,location,requestHeaders,cookieLines,externalOrigin){
 const lines=Array.isArray(cookieLines)?cookieLines:[];
 const matched=logoutDeleteLines.filter(line=>lines.includes(line));
 const cookie=typeof requestHeaders.cookie==='string'?requestHeaders.cookie:'';
 return Object.freeze({status,locationMatches:location==='/access',originMatches:requestHeaders.origin===externalOrigin,
  pilotPresent:requestHeaders['x-grs-pilot']==='1',csrfPresent:typeof requestHeaders['x-grs-csrf']==='string'&&/^[A-Za-z0-9_-]{43}$/.test(requestHeaders['x-grs-csrf']),
  sessionPresent:cookie.split(';').some(v=>v.trim().startsWith('__Host-grs_edge_session=')),cookieCount:lines.length,
  exactDeletionLines:lines.length===logoutDeleteLines.length&&matched.length===logoutDeleteLines.length,
  names:Object.freeze(matched.map(line=>line.split('=')[0]).sort())});
}
const AUTH_HEADERS=Object.freeze({xGrsPilotOrEmpty:['x-grs-pilot',null],xGrsPreviewOperatorOrEmpty:['x-grs-preview-operator',null],xGrsCsrfOrEmpty:['x-grs-csrf','__Host-grs_edge_csrf'],xGrsCeremonyCsrfOrEmpty:['x-grs-ceremony-csrf','__Host-grs_edge_ceremony_csrf'],xGrsAccountCsrfOrEmpty:['x-grs-account-csrf','__Host-grs_edge_account_csrf']});
export function browserHeaderPlan(method,target){
 const route=edgeRouteRule(method,target,[]);
 return Object.freeze({required:Object.freeze(route.required.map(k=>Object.freeze([...AUTH_HEADERS[k]]))),optional:Object.freeze(route.optional.map(k=>Object.freeze([...AUTH_HEADERS[k]])))});
}
// Real clock pacing; never changes signed time, replay TTL, quota or core
// clock. Keep below C1 20 general/min and 60 assets/min, including page loads.
function pace(){
 let current=-1,general=0,assets=0,tail=Promise.resolve();
 const reset=()=>{const minute=Math.floor(Date.now()/60000);if(minute!==current){current=minute;general=0;assets=0;}};
 async function wait(lane){for(;;){reset();if((lane==='asset'?assets:general)<(lane==='asset'?45:14))return;await sleep((current+1)*60000-Date.now()+350);}}
 return {beforeApi:()=>wait('general'),take(lane){const result=tail.then(async()=>{await wait(lane);if(lane==='asset')assets++;else general++;});tail=result.catch(()=>{});return result;}};
}
async function certificate(host){
 const dir=await mkdtemp(join(tmpdir(),'grs-edge-f4-tls-'));
 try{execFileSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,'-keyout',join(dir,'key.pem'),'-out',join(dir,'cert.pem')],{stdio:'ignore',timeout:10000});
 const [key,cert]=await Promise.all([readFile(join(dir,'key.pem')),readFile(join(dir,'cert.pem'))]);
 const pin=createHash('sha256').update(new X509Certificate(cert).publicKey.export({type:'spki',format:'der'})).digest('base64');return {key,cert,pin,close:async()=>{key.fill(0);await rm(dir,{recursive:true,force:true});}}; }catch(e){await rm(dir,{recursive:true,force:true});throw e;}
}
function originSend(listener,policy,url,init){
 return new Promise((resolve,reject)=>{
  const u=new URL(url);assert.equal(u.origin,policy.backendOrigin);assert.equal(u.href,policy.backendOrigin+u.pathname+u.search);assert.equal(listener.address().address,'127.0.0.1');
  const req=http.request({host:'127.0.0.1',port:listener.address().port,path:u.pathname+u.search,method:init.method,headers:['host',u.host,...[...init.headers].flat()],agent:false,signal:init.signal},res=>{
   const chunks=[];res.on('data',x=>chunks.push(x));res.on('end',()=>{const h=new Headers();for(let i=0;i<res.rawHeaders.length;i+=2)h.append(res.rawHeaders[i],res.rawHeaders[i+1]);resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:h}));});res.on('error',reject);
  });req.on('error',reject);req.end(init.body?Buffer.from(init.body):undefined);
 });
}
async function readBody(req){const chunks=[];let total=0;for await(const chunk of req){total+=chunk.length;if(total>65536)throw Error('FIXTURE_REFUSED');chunks.push(chunk);}return Buffer.concat(chunks,total);}
export async function openCanonicalEdgeBrowser(){
 const {openDisposableEdgePreviewContext,edgePreviewPolicy,edgePreviewContextMaterial}=require('./identity/edge-preview-context');
 const {createEdgePreviewRuntime}=require('./identity/edge-preview-runtime');
 const {chromium}=require('playwright');
 const fixture=await openDisposableEdgePreviewContext();let runtime,origin,outer,proxy,browser,tls;const sockets=new Set(),contexts=[],budget=pace();
 let external=0,pageErrors=0,originCalls=0,closed=false,gateLogoutCount=0,logoutEvidence,logoutTaken=false;
 async function close(){
  if(closed)return;closed=true;let failures=0;
  const attempt=async fn=>{try{await fn();}catch{failures++;}};
  for(const c of contexts)await attempt(()=>c.close());
  await attempt(()=>browser?.close());for(const socket of sockets)await attempt(()=>socket.destroy());
  await attempt(()=>stop(proxy));await attempt(()=>stop(outer));await attempt(()=>stop(origin));
  await attempt(()=>runtime?.dispose());await attempt(()=>tls?.close());
  // Owned D1 cleanup always attempted, even when browser/socket/runtime close fails.
  await attempt(()=>fixture.close({drop:true}));if(failures)throw Error('F4_FIXTURE_CLEANUP_REFUSED');
 }
 try{
  const {policy,publicKeySpki}=edgePreviewPolicy(fixture.context,fixture.connection),host=new URL(policy.externalOrigin).hostname;
  assert.equal(policy.externalOrigin,'https://fixture.synthetic-account.workers.dev');assert.equal(policy.backendOrigin,'https://grs-canonical-edge-preview-fixture.onrender.com');
  const p=fixture.fixtureSigningPrivateKey.export({type:'pkcs8',format:'der'});let privateKey;try{privateKey=await crypto.subtle.importKey('pkcs8',p,{name:'Ed25519'},false,['sign']);}finally{p.fill(0);}
  runtime=await createEdgePreviewRuntime({edgeContext:fixture.context,connection:fixture.connection});assert.equal(runtime.origin,policy.externalOrigin);assert(runtime.assetPaths.length>0);
  origin=http.createServer({maxHeaderSize:32768},(req,res)=>{void runtime.dispatch(req,res);});origin.on('upgrade',(_req,socket)=>socket.destroy());origin.on('checkContinue',(req,res)=>{res.writeHead(403,{Connection:'close'});res.end();});await listen(origin);
  // Direct unsigned request never reaches canonical runtime or fixture data.
  assert.equal((await originSend(origin,policy,policy.backendOrigin+'/preview',{method:'GET',headers:new Headers()})).status,403);
  const handler=await createEdgeWorkerHandler({policy,publicKeySpki,privateKey,accessAudience:fixture.fixtureAccessAudience,approvedEmail:'browser-ci@example.invalid',approvedStableId:'synthetic-browser-ci',assetPaths:runtime.assetPaths,cryptoImpl:crypto,fetchOrigin:(url,init)=>{originCalls++;return originSend(origin,policy,url,init);}});
  tls=await certificate(host);
  outer=https.createServer({key:tls.key,cert:tls.cert,maxHeaderSize:32768},async(req,res)=>{
   try{if(req.headers.host!==host||!req.url.startsWith('/')||req.url.startsWith('//'))throw Error('FIXTURE_REFUSED');
    const h=new Headers();for(let i=0;i<req.rawHeaders.length;i+=2)h.append(req.rawHeaders[i],req.rawHeaders[i+1]);
    const bytes=await readBody(req);
    // Pace before B1 signs; don't delay already signed envelopes or adjust clocks.
    try{edgeRouteRule(req.method,req.url,runtime.assetPaths);await budget.take(req.url.startsWith('/preview-assets/')?'asset':'general');}catch{}
    const response=await handler(new Request(policy.externalOrigin+req.url,{method:req.method,headers:h,...(req.method==='POST'&&bytes.length?{body:bytes}:{})}),{access:{aud:fixture.fixtureAccessAudience,getIdentity:async()=>({email:'browser-ci@example.invalid',user_uuid:'synthetic-browser-ci'})}});
    res.statusCode=response.status;for(const [name,value] of response.headers)if(name!=='set-cookie')res.setHeader(name,value);
    const cookies=response.headers.getSetCookie();if(cookies.length)res.setHeader('Set-Cookie',cookies);
    // Chromium Fetch manual redirect intentionally exposes opaque response;
    // Playwright may not emit its redirect response event. Observe actual
    // B1 response applied to the owned TLS socket, never fabricate status.
    if(req.url==='/access/logout'&&req.method==='POST'){
     gateLogoutCount++;if(gateLogoutCount===1)logoutEvidence=redactedLogoutObservation(response.status,response.headers.get('location'),req.headers,res.getHeader('Set-Cookie'),policy.externalOrigin);
    }
    res.end(Buffer.from(await response.arrayBuffer()));
   }catch{res.statusCode=403;res.end('UNAVAILABLE');}
  });await listen(outer);
  proxy=http.createServer((_req,res)=>{res.statusCode=403;res.end();});
  proxy.on('connect',(req,client,head)=>{
   if(req.url!==host+':443'||req.headers.host!==host+':443'||head.length){client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return;}
   const upstream=tcpConnect({host:'127.0.0.1',port:outer.address().port});sockets.add(client);sockets.add(upstream);
   const done=()=>{client.destroy();upstream.destroy();sockets.delete(client);sockets.delete(upstream);};client.on('error',done);upstream.on('error',done);client.on('close',done);upstream.on('close',done);
   upstream.once('connect',()=>{client.write('HTTP/1.1 200 Connection Established\r\n\r\n');client.pipe(upstream);upstream.pipe(client);});
  });await listen(proxy);
  browser=await chromium.launch({headless:true,proxy:{server:'http://127.0.0.1:'+proxy.address().port},args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--ignore-certificate-errors-spki-list='+tls.pin,'--disable-background-networking','--disable-sync','--disable-component-update']});
  const accessKey=edgePreviewContextMaterial(fixture.context,fixture.connection,'access'),operatorKey=edgePreviewContextMaterial(fixture.context,fixture.connection,'operator');
  async function openPage(){
   const context=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block',viewport:{width:390,height:900}});contexts.push(context);
   await context.route('**/*',route=>{if(new URL(route.request().url()).origin!==policy.externalOrigin){external++;return route.abort('blockedbyclient');}return route.continue();});
   const page=await context.newPage();page.setDefaultTimeout(120000);page.setDefaultNavigationTimeout(120000);page.on('pageerror',()=>pageErrors++);
   await page.goto(policy.externalOrigin+'/access');assert(await page.evaluate(()=>isSecureContext&&typeof PublicKeyCredential==='function'));
   await page.getByLabel('Preview access key').fill(accessKey);
   const [post]=await Promise.all([page.waitForResponse(r=>r.url()===policy.externalOrigin+'/access'&&r.request().method()==='POST'),page.getByRole('button',{name:'Continue'}).click()]);assert.equal(post.status(),303);assert.equal((await post.request().allHeaders()).origin,policy.externalOrigin);
   await page.waitForURL(policy.externalOrigin+'/preview');await page.getByRole('heading',{name:'School Resolution Workspace'}).waitFor();
   return {context,page};
  }
  async function call(page,target,body,{omit=null}={}){
   const method=body===undefined?'GET':'POST',plan=browserHeaderPlan(method,target);await budget.beforeApi();
   return page.evaluate(async({target,method,body,plan,omit})=>{
    const h=new Headers();if(body!==undefined)h.set('Content-Type','application/json');
    const cookie=name=>{const parts=document.cookie.split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));if(parts.length>1)throw Error('FIXTURE_REFUSED');return parts[0]?.slice(name.length+1);};
    for(const [name,key] of [...plan.required,...plan.optional]){if(name===omit)continue;const value=key?cookie(key):'1';if(value)h.set(name,value);}
    const r=await fetch(target,{method,headers:h,credentials:'same-origin',cache:'no-store',redirect:'error',...(body===undefined?{}:{body:JSON.stringify(body)})});
    return {status:r.status,value:await r.json()};
   },{target,method,body,plan,omit});
  }
  async function operator(ui){
   assert.equal((await call(ui.page,'/api/preview/operator/context')).status,403);
   const page=await ui.context.newPage();page.setDefaultTimeout(120000);page.setDefaultNavigationTimeout(120000);page.on('pageerror',()=>pageErrors++);
   await page.goto(policy.externalOrigin+'/operator');await page.getByLabel('Separate operator key').fill(operatorKey);
   const [post]=await Promise.all([page.waitForResponse(r=>r.url()===policy.externalOrigin+'/operator'&&r.request().method()==='POST'),page.getByRole('button',{name:'Continue'}).click()]);assert.equal(post.status(),303);assert.equal((await post.request().allHeaders()).origin,policy.externalOrigin);
   await page.getByRole('heading',{name:'Synthetic operator'}).waitFor();return page;
  }
  function takeLogoutEvidence(){if(logoutTaken||gateLogoutCount!==1||!logoutEvidence)throw Error('FIXTURE_LOGOUT_EVIDENCE_REFUSED');logoutTaken=true;const result=logoutEvidence;logoutEvidence=undefined;return result;}
  async function sessionEvidence(identityId){
   if(typeof identityId!=='string'||! /^[a-f0-9]{24}$/.test(identityId))throw Error('FIXTURE_SESSION_EVIDENCE_REFUSED');
   // Read-only counts inside exact D1 disposable namespace; never read
   // token/CSRF digests, session identifiers, account records or real data.
   const id=new (require('mongoose').Types.ObjectId)(identityId),table=fixture.connection.db.collection('pilot_sessions');
   return {active:await table.countDocuments({identityId:id,revokedAt:null}),revoked:await table.countDocuments({identityId:id,revokedAt:{$type:'date'}})};
  }
  return {origin:policy.externalOrigin,openPage,operator,call,waitBudget:budget.beforeApi,takeLogoutEvidence,sessionEvidence,metrics:()=>({external,pageErrors,originCalls,gateLogoutCount}),close};
 }catch(e){await close();throw e;}
}
