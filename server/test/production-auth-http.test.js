'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {COOKIE,cookieValue,originContract,createCanonicalPilotHttp}=require('../identity/production-auth-http');
test('strict loopback origin and single opaque cookie parsing',()=>{
 assert.equal(originContract('http://127.0.0.1:31337').host,'127.0.0.1:31337');
 assert.equal(originContract('http://localhost:31337').host,'localhost:31337');
 for(const bad of ['https://127.0.0.1:31337','http://127.0.0.1:31337/','http://127.0.0.1:80','http://other.example.invalid:31337'])assert.throws(()=>originContract(bad),/REFUSED/);
 const value=randomBytes(32).toString('base64url'),name=COOKIE.session;
 assert.equal(cookieValue(name+'='+value,name),value);assert.equal(cookieValue(undefined,name),null);
 for(const bad of [name+'='+value+'; '+name+'='+value,name+'=bad',name,name+' ='+value,name+'='+value+'; '+name]) {
  assert.throws(()=>cookieValue(bad,name),/REFUSED/);
 }
});

test('actual loopback HTTP guards reject invalid transport before any core method',async()=>{
 const http=require('node:http');let app,calls=0;
 const core=Object.fromEntries(['prepareOwner','bootstrapOwner','login','currentSession','ownerContext','logout','revokeAll'].map(k=>[k,async()=>{calls++;throw Error('unexpected');}]));
 const server=http.createServer((req,res)=>app(req,res));
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 const call=(path,headers={},body='{}',method='POST')=>new Promise((resolve,reject)=>{
  const request=http.request(origin+'/api/pilot/'+path,{method,headers:{'X-GRS-Pilot':'1','Origin':origin,'Content-Type':'application/json',...headers}},res=>{let text='';res.on('data',b=>text+=b);res.on('end',()=>resolve({status:res.statusCode,value:JSON.parse(text),cache:res.headers['cache-control']}));});request.on('error',reject);request.end(method==='GET'?undefined:body);
 });
 try{
  for(const headers of [{Origin:'https://foreign.example.invalid'},{Host:'foreign.example.invalid'},{'X-Forwarded-Port':'443'},{'X-GRS-Pilot':'0'}]){
   const r=await call('owner/prepare',headers);assert.equal(r.status,403);assert.equal(r.cache,'no-store');assert.deepEqual(r.value,{error:'REQUEST_REFUSED'});
  }
  assert.equal((await call('owner/prepare',{'Content-Type':'text/plain'})).status,415);
  assert.equal((await call('owner/prepare',{},'{')).status,400);
  assert.equal((await call('session',{},'', 'GET')).status,403);
  const t=randomBytes(32).toString('base64url');
  assert.equal((await call('session',{Cookie:COOKIE.session+'='+t+'; '+COOKIE.session+'='+t},'','GET')).status,403);
  assert.equal((await call('owner/complete',{},'{}')).status,404);
  assert.equal(calls,0);
 }finally{await new Promise(r=>server.close(r));}
});

test('configured owner HTTP rejects raw mailbox receipt before any bootstrap and serves private local UI',async()=>{
 const http=require('node:http');let app,calls=0;
 const core=Object.fromEntries(['prepareOwner','bootstrapOwner','login','currentSession','ownerContext','logout','revokeAll'].map(k=>[k,async()=>{calls++;throw Error('unexpected');}]));
 core.ownerMailbox={start:async()=>{calls++;},verify:async()=>{calls++;}};
 const server=http.createServer((req,res)=>app(req,res));
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 try{
  const ui=await fetch(origin+'/owner');assert.equal(ui.status,200);assert.equal(ui.headers.get('cache-control'),'no-store');assert.match(ui.headers.get('content-security-policy'),/script-src 'self'/);
  const html=await ui.text();assert.match(html,/Verify mailbox ownership/);assert.match(html,/independent/i);assert(!/https?:\/\//.test(html));
  const token=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url');
  const response=await fetch(origin+'/api/pilot/owner/complete',{method:'POST',headers:{'Content-Type':'application/json','X-GRS-Pilot':'1',Origin:origin,Cookie:COOKIE.ceremony+'='+token+'; '+COOKIE.ceremonyCsrf+'='+csrf,'X-GRS-Ceremony-CSRF':csrf},body:JSON.stringify({approval:{},possession:{},password:randomBytes(24).toString('base64url'),authenticatorCode:'000000'})});
  assert.equal(response.status,403);assert.equal(calls,0);
 }finally{await new Promise(r=>server.close(r));}
});
