// Offline Chromium cross-site top-level callback. Both HTTPS hostnames are
// mapped by a deny-by-default loopback proxy; no real GitHub or Worker call.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import {connect as tcpConnect} from 'node:net';
import {createHash,X509Certificate,randomBytes} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {fixture,external,hex} from './github-oauth-test-fixture.mjs';
import {EDGE_COOKIE_NAMES} from './edge-request-protocol.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
const listen=s=>new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',resolve);});
const stop=async s=>{if(s){s.closeAllConnections();await new Promise(r=>s.close(r));}};
const host=new URL(external).hostname,providerHost='github.com';
async function cert(){
 const dir=await mkdtemp(join(tmpdir(),'grs-oauth-browser-tls-'));let key;
 try{execFileSync('/usr/bin/openssl',['req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host+',DNS:'+providerHost,'-keyout',join(dir,'key.pem'),'-out',join(dir,'cert.pem')],{stdio:'ignore',timeout:10000});
  key=await readFile(join(dir,'key.pem'));const certificate=await readFile(join(dir,'cert.pem')),pin=createHash('sha256').update(new X509Certificate(certificate).publicKey.export({type:'spki',format:'der'})).digest('base64');
  return {key,cert:certificate,pin,async close(){key.fill(0);await rm(dir,{recursive:true,force:true});}};
 }catch{key?.fill(0);await rm(dir,{recursive:true,force:true});throw Error('BROWSER_TLS_REFUSED');}
}
async function body(req){const chunks=[];let n=0;for await(const c of req){n+=c.length;if(n>65536)throw Error();chunks.push(c);}return Buffer.concat(chunks,n);}
test('actual Chromium cross-site top-level PKCE callback and Strict session/logout through real gate',{timeout:120000},async()=>{
 let f,tls,outer,proxy,browser,context,stage='startup',callbackStateCookie=false,callbackSite=false,externalRequests=0;const sockets=new Set();
 try{
  stage='fixture';f=await fixture();stage='certificate';tls=await cert();
  stage='outer listener';outer=https.createServer({key:tls.key,cert:tls.cert,maxHeaderSize:32768},async(req,res)=>{
   try{const h=req.headers.host,path=req.url;
    if(h===providerHost){
     if(req.method!=='GET'||!path.startsWith('/login/oauth/authorize?'))throw Error();
     const loc=new URL('https://'+providerHost+path);f.noteAuthorize(loc.href);
     const state=loc.searchParams.get('state');if(!/^[A-Za-z0-9_-]{43}$/.test(state||''))throw Error();
     const callback=external+'/oauth/callback?code='+hex(10)+'&amp;iss='+encodeURIComponent('https://github.com/login/oauth')+'&amp;state='+state;
     res.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; frame-ancestors 'none'"});res.end('<!doctype html><title>Local synthetic OAuth mock</title><a href="'+callback+'">Authorize synthetic</a>');return;
    }
    if(h!==host||!path.startsWith('/')||path.startsWith('//'))throw Error();
    if(path.startsWith('/oauth/callback?')){callbackStateCookie=/(?:^|; )__Host-grs_oauth_state=/.test(req.headers.cookie||'');callbackSite=req.headers['sec-fetch-site']==='cross-site';}
    const headers=new Headers();for(let i=0;i<req.rawHeaders.length;i+=2)headers.append(req.rawHeaders[i],req.rawHeaders[i+1]);const b=await body(req);
    const response=await f.app.fetch(new Request(external+path,{method:req.method,headers,...(req.method==='POST'&&b.length?{body:b}:{})}),f.env,{});
    res.statusCode=response.status;for(const [k,v] of response.headers)if(k!=='set-cookie')res.setHeader(k,v);
    const lines=response.headers.getSetCookie();if(lines.length)res.setHeader('Set-Cookie',lines);res.end(Buffer.from(await response.arrayBuffer()));
   }catch{res.statusCode=403;res.end('UNAVAILABLE');}
  });await listen(outer);
  stage='proxy listener';proxy=http.createServer((_req,res)=>{res.statusCode=403;res.end();});
  proxy.on('connect',(req,client,head)=>{
   if(![host+':443',providerHost+':443'].includes(req.url)||req.headers.host!==req.url||head.length){client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');return;}
   const upstream=tcpConnect({host:'127.0.0.1',port:outer.address().port});sockets.add(client);sockets.add(upstream);
   const done=()=>{client.destroy();upstream.destroy();sockets.delete(client);sockets.delete(upstream);};client.on('error',done);upstream.on('error',done);client.on('close',done);upstream.on('close',done);
   upstream.once('connect',()=>{client.write('HTTP/1.1 200 Connection Established\r\n\r\n');client.pipe(upstream);upstream.pipe(client);});
  });await listen(proxy);
  stage='browser launch';const {chromium}=require('playwright');const executablePath=process.env.GRS_OAUTH_BROWSER_EXECUTABLE;
  browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{}),proxy:{server:'http://127.0.0.1:'+proxy.address().port},args:['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--ignore-certificate-errors-spki-list='+tls.pin,'--disable-background-networking','--disable-sync','--disable-component-update']});
  stage='browser context';context=await browser.newContext({ignoreHTTPSErrors:false,serviceWorkers:'block',viewport:{width:390,height:840}});
  stage='browser route';await context.route('**/*',route=>{if(![external,'https://'+providerHost].includes(new URL(route.request().url()).origin)){externalRequests++;return route.abort('blockedbyclient');}return route.continue();});
  stage='browser page';const page=await context.newPage();page.setDefaultTimeout(15000);page.setDefaultNavigationTimeout(15000);
  stage='login';await page.goto(external+'/oauth/login');assert(await page.evaluate(()=>isSecureContext));await page.getByRole('button',{name:'Continue with GitHub'}).click();
  stage='cross-site authorize';await page.getByRole('link',{name:'Authorize synthetic'}).waitFor();assert.equal(new URL(page.url()).hostname,providerHost);
  const before=await context.cookies(external);assert(before.some(c=>c.name==='__Host-grs_oauth_state'&&c.sameSite==='Lax'&&c.httpOnly&&c.secure));
  await page.getByRole('link',{name:'Authorize synthetic'}).click();
  stage='clean callback landing';await page.waitForURL(external+'/oauth/complete');assert(callbackStateCookie&&callbackSite);assert.equal(f.calls.revoke,1);
  const after=await context.cookies(external);assert(!after.some(c=>c.name==='__Host-grs_oauth_state'));for(const name of ['__Host-grs_oauth_session','__Host-grs_oauth_csrf'])assert(after.some(c=>c.name===name&&c.sameSite==='Strict'&&c.httpOnly&&c.secure&&c.path==='/'));
  await page.getByRole('link',{name:'Continue',exact:true}).click();await page.waitForURL(external+'/oauth/account');
  stage='signed preview';await page.getByRole('link',{name:'Open GRS'}).click();await page.waitForURL(external+'/preview');assert.equal(f.calls.dispatch,1);
  stage='logout';
  // Synthetic cookie shape test only: the inner durable account is not part
  // of this inert B2 fixture. Populate all eight browser cookies to prove
  // actual outer logout clears them, not to claim inner account revocation.
  const inner=EDGE_COOKIE_NAMES.map(name=>({name,value:name.endsWith('_access')||name.endsWith('_operator')?String(Date.now()+60000)+'.'+hex(16)+'.'+hex(32):randomBytes(32).toString('base64url'),url:external+'/',secure:true,httpOnly:!name.endsWith('_csrf'),sameSite:'Strict'}));
  await context.addCookies(inner);const present=await context.cookies(external);assert(EDGE_COOKIE_NAMES.every(name=>present.some(c=>c.name===name)));
  await page.goto(external+'/oauth/account');await page.getByRole('button',{name:'Sign out of private preview'}).click();await page.waitForURL(external+'/oauth/login');
  assert(!(await context.cookies(external)).some(c=>c.name.startsWith('__Host-grs_oauth_')||c.name.startsWith('__Host-grs_edge_')));
  await context.addCookies([inner.find(c=>c.name==='__Host-grs_edge_session')]);await page.goto(external+'/preview');await page.waitForURL(external+'/oauth/login');assert.equal(f.calls.dispatch,1);assert.equal(externalRequests,0);
 }catch{throw Error('OAuth Chromium integration refused at '+stage);}
 finally{let failed=false;for(const cleanup of [()=>context?.close(),()=>browser?.close(),()=>{for(const socket of sockets)socket.destroy();},()=>stop(proxy),()=>stop(outer),()=>tls?.close(),()=>f?.close()])try{await cleanup();}catch{failed=true;}if(failed)throw Error('OAuth Chromium cleanup refused');}
});
