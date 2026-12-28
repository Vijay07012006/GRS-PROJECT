// Review-only HTTPS browser transport. No provider calls, real data or app
// routes. All sockets fixed to owned 127.0.0.1 ephemeral listeners.
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import {connect as tcpConnect} from 'node:net';
import {connect as tlsConnect} from 'node:tls';
import {createHash,randomBytes,webcrypto as crypto,X509Certificate} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createEdgeWorkerHandler} from './edge-worker-handler.mjs';
import {edgePublicKeyId} from './edge-request-protocol.mjs';
import {createReviewRequestBridge} from './edge-request-bridge.mjs';
const hex=n=>randomBytes(n).toString('hex'),token=()=>randomBytes(32).toString('base64url');
const text=new TextEncoder(),externalOrigin='https://fixture.synthetic-account.workers.dev',backendOrigin='https://grs-canonical-edge-preview-fixture.onrender.com';
const fixtureEmail='browser@example.invalid';
const listen=server=>new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
const close=async server=>{if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}};
async function createTlsFixture(host){
 const dir=await mkdtemp(join(tmpdir(),'grs-edge-tls-'));
 try{
  execFileSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host,'-keyout',join(dir,'key.pem'),'-out',join(dir,'cert.pem')],{stdio:'ignore',timeout:10000});
  const [key,cert]=await Promise.all([readFile(join(dir,'key.pem')),readFile(join(dir,'cert.pem'))]);
  const spki=new X509Certificate(cert).publicKey.export({type:'spki',format:'der'}),pin=createHash('sha256').update(spki).digest('base64');
  return {key,cert,pin,close:async()=>{key.fill(0);await rm(dir,{recursive:true,force:true});}};
 }catch(e){await rm(dir,{recursive:true,force:true});throw e;}
}
async function openLocalMapping(host,port,sockets){
 const proxy=http.createServer((_req,res)=>{res.statusCode=403;res.end();});
  proxy.on('connect',(req,client,head)=>{
   if(req.url!==host+':443'||req.headers.host!==host+':443'||head.length){client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return;}
   const upstream=tcpConnect({host:'127.0.0.1',port:port});
   sockets.add(client);sockets.add(upstream);
   const stop=()=>{client.destroy();upstream.destroy();sockets.delete(client);sockets.delete(upstream);};
   client.on('error',stop);upstream.on('error',stop);client.on('close',stop);upstream.on('close',stop);
   upstream.once('connect',()=>{client.write('HTTP/1.1 200 Connection Established\r\n\r\n');client.pipe(upstream);upstream.pipe(client);});
  });
 await listen(proxy);return proxy;
}
async function requestBytes(req){
 const chunks=[];let size=0;
 for await(const chunk of req){size+=chunk.length;if(size>65536)throw Error('FIXTURE_REFUSED');chunks.push(chunk);}
 return Buffer.concat(chunks,size);
}
function localOriginSend(server,policy,url,init){
 return new Promise((resolve,reject)=>{
  const u=new URL(url);assert.equal(u.origin,policy.backendOrigin);assert.equal(u.href,policy.backendOrigin+u.pathname+u.search);assert.equal(server.address().address,'127.0.0.1');
  const headers=['host',u.host,...[...init.headers].flat()];
  const req=http.request({host:'127.0.0.1',port:server.address().port,path:u.pathname+u.search,method:init.method,headers,agent:false,signal:init.signal},res=>{
   const chunks=[];res.on('data',x=>chunks.push(x));res.on('end',()=>{const h=new Headers();for(let i=0;i<res.rawHeaders.length;i+=2)h.append(res.rawHeaders[i],res.rawHeaders[i+1]);resolve(new Response(Buffer.concat(chunks),{status:res.statusCode,headers:h}));});res.on('error',reject);
  });req.once('error',reject);req.end(init.body?Buffer.from(init.body):undefined);
 });
}
function replyJson(res,value){res.setHeader('Content-Type','application/json');res.end(JSON.stringify(value));}
function replyHtml(res,body){res.setHeader('Content-Type','text/html; charset=utf-8');res.end(body);}
// Independent local TLS proof when runner Chromium is unavailable. No HTTP
// app request and no DNS/proxy environment changes.
export async function proveLocalHttpsMapping(){
 const host=new URL(externalOrigin).hostname,tls=await createTlsFixture(host),sockets=new Set();
 let edge,proxy,secure;
 const connectTunnel=authority=>new Promise((resolve,reject)=>{
  const socket=tcpConnect({host:'127.0.0.1',port:proxy.address().port});socket.setTimeout(5000,()=>socket.destroy(Error('FIXTURE_TIMEOUT')));
  let data='';const onData=chunk=>{data+=chunk.toString('latin1');if(data.includes('\r\n\r\n')){socket.removeListener('data',onData);socket.setTimeout(0);socket.pause();resolve({socket,status:Number(data.split(' ')[1])});}};
  socket.once('error',reject);socket.on('data',onData);socket.once('connect',()=>socket.write('CONNECT '+authority+' HTTP/1.1\r\nHost: '+authority+'\r\n\r\n'));
 });
 try{
  edge=https.createServer({key:tls.key,cert:tls.cert},(_req,res)=>res.end('fixture'));await listen(edge);
  proxy=await openLocalMapping(host,edge.address().port,sockets);
  const denied=await connectTunnel('other.invalid:443');assert.equal(denied.status,403);denied.socket.destroy();
  const allowed=await connectTunnel(host+':443');assert.equal(allowed.status,200);
  secure=tlsConnect({socket:allowed.socket,servername:host,ca:tls.cert,rejectUnauthorized:true});
  await new Promise((resolve,reject)=>{secure.once('secureConnect',resolve);secure.once('error',reject);});
  assert.equal(secure.authorized,true);
  const pin=createHash('sha256').update(new X509Certificate(secure.getPeerCertificate().raw).publicKey.export({type:'spki',format:'der'})).digest('base64');
  assert.equal(pin,tls.pin);return {localTls:true,foreignAuthorityDenied:true};
 }finally{secure?.destroy();for(const socket of sockets)socket.destroy();await close(proxy);await close(edge);await tls.close();}
}
export async function openReviewBrowserFixture(){
 const pair=await crypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']),publicKeySpki=new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)),audience=hex(32);
 const policy={externalOrigin,backendOrigin,keyIdHex:await edgePublicKeyId(publicKeySpki,crypto),opaqueSubjectAliasHex:hex(32),accessAudienceDigestHex:Buffer.from(await crypto.subtle.digest('SHA-256',text.encode(audience))).toString('hex')};
 const nonces=new Set(),bridge=createReviewRequestBridge({policy,publicKeySpki,reserveQuota:async()=>true,reserveNonce:async row=>{const key=row.keyId+row.nonceDigest;if(nonces.has(key))return false;nonces.add(key);return true;}});
 return {policy,publicKeySpki,privateKey:pair.privateKey,audience,bridge,read:bridge.read,close:async()=>bridge.dispose(),inspect:async()=>nonces.size};
}
export async function exerciseHttpsBrowser({chromium,executablePath,fixture}){
 const {policy,bridge,read,publicKeySpki,privateKey,audience}=fixture,external=new URL(policy.externalOrigin),host=external.hostname;
 assert.equal(external.origin,externalOrigin);assert.equal(policy.backendOrigin,backendOrigin);
 const tls=await createTlsFixture(host),session=token(),csrf=token(),gate=String(Date.now()+300000)+'.'+hex(16)+'.'+hex(32);
 let origin,edge,proxy,browser,dispatches=0,originCalls=0,formOrigin=false,apiOrigin=false,context,captured;
 const sockets=new Set();
 const failures=[],requests=[];
 try{
  origin=http.createServer((req,res)=>{void bridge.dispatch(req,res,(r,s)=>{
   const view=read(r);dispatches++;
   assert.equal(view.header('authorization'),undefined);assert.equal(view.header('cf-access-jwt-assertion'),undefined);assert.equal(view.header('x-forwarded-for'),undefined);
   if(view.target==='/access'&&view.method==='GET'){replyHtml(s,'<!doctype html><title>Private synthetic transport</title><form method="post" action="/access"><label>Gate key <input name="key"></label><button>Continue</button></form>');return;}
   if(view.target==='/access'&&view.method==='POST'){
    formOrigin=view.header('origin')===externalOrigin;assert.match(view.body.key,/^[a-f0-9]{64}$/);s.statusCode=303;s.setHeader('Location','/preview');s.setHeader('Set-Cookie','__Host-grs_edge_access='+gate+'; Max-Age=300; Path=/; HttpOnly; Secure; SameSite=Strict');s.end();return;
   }
   if(view.target==='/preview'){assert.match(view.header('cookie'),/__Host-grs_edge_access=/);replyHtml(s,'<!doctype html><title>Edge browser transport fixture</title><h1>Fixture only</h1>');return;}
   if(view.target==='/api/pilot/login'){
    apiOrigin=view.header('origin')===externalOrigin;assert.equal(view.header('sec-fetch-site'),'same-origin');assert.equal(view.header('x-grs-pilot'),'1');assert.equal(view.body.email,fixtureEmail);assert.equal(view.header('cookie'),'__Host-grs_edge_access='+gate);
    s.setHeader('Set-Cookie',['__Host-grs_edge_session='+session+'; Max-Age=300; Path=/; HttpOnly; Secure; SameSite=Strict','__Host-grs_edge_csrf='+csrf+'; Max-Age=300; Path=/; Secure; SameSite=Strict']);
    replyJson(s,{syntheticTransport:true});return;
   }
   s.statusCode=403;replyJson(s,{error:'UNAVAILABLE'});
  });});
  await listen(origin);
  const handler=await createEdgeWorkerHandler({policy,publicKeySpki,privateKey,accessAudience:audience,approvedEmail:fixtureEmail,approvedStableId:'synthetic-browser',cryptoImpl:crypto,fetchOrigin:(url,init)=>{originCalls++;if(url.endsWith('/api/pilot/login'))captured={url,init:{...init,headers:new Headers(init.headers),body:new Uint8Array(init.body),signal:undefined}};return localOriginSend(origin,policy,url,init);}});
  edge=https.createServer({key:tls.key,cert:tls.cert,maxHeaderSize:32768},async(req,res)=>{
   try{
    if(req.headers.host!==host||!req.url.startsWith('/')||req.url.startsWith('//'))throw Error('FIXTURE_REFUSED');
    const h=new Headers();for(let i=0;i<req.rawHeaders.length;i+=2)h.append(req.rawHeaders[i],req.rawHeaders[i+1]);
    const body=await requestBytes(req);
    const response=await handler(new Request(externalOrigin+req.url,{method:req.method,headers:h,...(req.method==='POST'?{body}:{} )}),{access:{aud:audience,getIdentity:async()=>({email:fixtureEmail,user_uuid:'synthetic-browser'})}});
    res.statusCode=response.status;
    for(const [name,value] of response.headers)if(name!=='set-cookie')res.setHeader(name,value);
    const cookies=response.headers.getSetCookie();if(cookies.length)res.setHeader('Set-Cookie',cookies);
    res.end(Buffer.from(await response.arrayBuffer()));
   }catch{res.statusCode=403;res.end('UNAVAILABLE');}
  });
  await listen(edge);
  // Dedicated deny-by-default loopback CONNECT proxy maps only the exact
  // Worker-shaped authority to the owned ephemeral TLS listener. No external
  // DNS lookup, system proxy modification, or global certificate bypass.
  proxy=await openLocalMapping(host,edge.address().port,sockets);
  browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{}),proxy:{server:'http://127.0.0.1:'+proxy.address().port},args:[
   '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--ignore-certificate-errors-spki-list='+tls.pin,
   '--disable-background-networking','--disable-sync','--disable-component-update'
  ]});
  context=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block'});
  await context.route('**/*',async route=>{const url=new URL(route.request().url());if(url.origin!==externalOrigin){failures.push('foreign-browser-request');return route.abort('blockedbyclient');}return route.continue();});
  const page=await context.newPage();page.on('request',r=>requests.push(new URL(r.url()).origin));
  await page.goto(externalOrigin+'/access',{waitUntil:'domcontentloaded'});
  assert.equal(await page.evaluate(()=>location.origin),externalOrigin);assert.equal(await page.evaluate(()=>isSecureContext),true);
  await page.getByLabel('Gate key').fill(hex(32));
  await Promise.all([page.waitForURL(externalOrigin+'/preview'),page.getByRole('button',{name:'Continue'}).click()]);
  assert.equal(formOrigin,true);assert.equal(await page.getByRole('heading',{name:'Fixture only'}).count(),1);
  const data=await page.evaluate(async email=>{const r=await fetch('/api/pilot/login',{method:'POST',headers:{'Content-Type':'application/json','X-GRS-Pilot':'1'},credentials:'same-origin',cache:'no-store',redirect:'error',body:JSON.stringify({email})});return {status:r.status,value:await r.json()};},fixtureEmail);
  assert.deepEqual(data,{status:200,value:{syntheticTransport:true}});assert.equal(apiOrigin,true);
  const cookies=await context.cookies();const lookup=name=>cookies.find(c=>c.name===name);
  for(const name of ['__Host-grs_edge_access','__Host-grs_edge_session','__Host-grs_edge_csrf']){const c=lookup(name);assert(c);assert.equal(c.domain,host);assert.equal(c.path,'/');assert.equal(c.secure,true);assert.equal(c.sameSite,'Strict');assert.equal(c.httpOnly,!name.endsWith('_csrf'));}
  assert.equal(await page.evaluate(()=>document.cookie),'__Host-grs_edge_csrf='+csrf);
  // Real browser secure-context/RP feasibility, not server passkey acceptance.
  const cdp=await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  try{
   const result=await page.evaluate(async host=>{const bytes=crypto.getRandomValues(new Uint8Array(32));const options=rp=>({publicKey:{challenge:bytes,rp:{id:rp,name:'Synthetic fixture'},user:{id:bytes,name:'fixture@example.invalid',displayName:'Fixture'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:5000,attestation:'none'}});
    const credential=await navigator.credentials.create(options(host));let wrong=false;try{await navigator.credentials.create(options('grs-canonical-edge-preview-fixture.onrender.com'));}catch(e){wrong=e.name==='SecurityError';}
    return {created:credential?.type==='public-key',wrong};},host);
   assert.deepEqual(result,{created:true,wrong:true});
  }finally{await cdp.send('WebAuthn.removeVirtualAuthenticator',{authenticatorId});await cdp.detach();}
  assert.equal(failures.length,0);assert(requests.every(v=>v===externalOrigin));assert.equal(dispatches,originCalls);assert.equal(dispatches,4);assert.equal(await fixture.inspect(),4);
  assert.equal((await localOriginSend(origin,policy,policy.backendOrigin+'/preview',{method:'GET',headers:new Headers()})).status,403);
  assert.equal((await localOriginSend(origin,policy,captured.url,captured.init)).status,403);
  assert.equal(dispatches,4);assert.equal(await fixture.inspect(),4);
  return {signedBrowserRequests:dispatches,secureContext:true,virtualRp:true,distinctCookies:3};
 }finally{
  let failures=0;const attempt=async fn=>{try{await fn();}catch{failures++;}};
  await attempt(()=>context?.close());await attempt(()=>browser?.close());for(const socket of sockets)await attempt(()=>socket.destroy());
  await attempt(()=>close(proxy));await attempt(()=>close(edge));await attempt(()=>close(origin));await attempt(()=>tls.close());await attempt(()=>fixture.close());
  if(failures)throw Error('EDGE_BROWSER_FIXTURE_CLEANUP_REFUSED');
 }
}
