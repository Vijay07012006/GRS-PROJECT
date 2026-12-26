'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),{randomBytes}=require('node:crypto');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {attachCanonicalAccountHttp}=require('../identity/canonical-account-http');
const refused=e=>e?.code==='REQUEST_REFUSED'&&e.message==='REQUEST_REFUSED';
const deny=()=>Object.assign(new Error('REQUEST_REFUSED'),{code:'REQUEST_REFUSED'});
const core=()=>Object.fromEntries(['prepareOwner','bootstrapOwner','login','currentSession','ownerContext','logout','revokeAll'].map(k=>[k,()=>{throw Error('unavailable')} ]));
const origin='https://preview.synthetic-account.workers.dev',local='http://localhost:4080';
test('edge HTTP factory rejects fake/mixed context, arbitrary trust functions and HTTPS legacy fallback',()=>{
 const c=core(),fake={scope:'private-synthetic-edge-preview'};for(const args of [{core:c,origin,edgeContext:fake,connection:{}},{core:c,origin,edgeContext:fake,connection:{},previewContext:{}},{core:c,origin,edgeContext:fake,connection:{},trusted:()=>true},{core:c,origin,edgeContext:fake,connection:{},readEdgeRequest:()=>({})},{core:c,origin},{core:c,origin:local,edgeContext:fake,connection:{}}])assert.throws(()=>createCanonicalPilotHttp(args),refused);
 assert.throws(()=>attachCanonicalAccountHttp({}, {account:{},COOKIE,cookieValue:()=>{throw Error('must not consult fallback');},options:()=>({}),wrap:x=>x,denied:deny,edgeContext:fake,connection:{},origin}),refused);
});
test('legacy local HTTP preserves its own cookie issuance/deletion and ignores edge token for old session',async()=>{
 const bearer=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url');let calls=0,server;
 const c={...core(),login:async()=>({bearer,csrf,expiresAt:new Date(Date.now()+28800000)}),currentSession:async()=>{calls++;return {identityId:'a'.repeat(24),expiresAt:new Date(Date.now()+28800000)};},logout:async()=>{calls++;}};
 try{server=http.createServer();await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r);});const origin='http://localhost:'+server.address().port;server.on('request',createCanonicalPilotHttp({core:c,origin}));
 const call=(path,body,headers={})=>new Promise((resolve,reject)=>{const json=body===undefined?undefined:JSON.stringify(body),req=http.request('http://127.0.0.1:'+server.address().port+path,{method:json===undefined?'GET':'POST',headers:{Host:new URL(origin).host,'X-GRS-Pilot':'1',...(json===undefined?{}:{Origin:origin,'Content-Type':'application/json','Content-Length':Buffer.byteLength(json)}),...headers}},res=>{res.resume();res.on('end',()=>resolve({status:res.statusCode,cookies:res.headers['set-cookie']||[]}));});req.once('error',reject);req.end(json);});
 const session=await call('/api/pilot/login',{});assert.equal(session.status,200);assert.equal(session.cookies.length,2);assert(session.cookies[0].startsWith(COOKIE.session+'='));assert.match(session.cookies[0],/HttpOnly/);assert.match(session.cookies[1],/Secure/);assert(!session.cookies.some(x=>x.startsWith('__Host-grs_edge_')));
 assert.equal((await call('/api/pilot/session',undefined,{Cookie:'__Host-grs_edge_session='+bearer})).status,403);assert.equal(calls,0);
 const headers={Cookie:COOKIE.session+'='+bearer+'; '+COOKIE.csrf+'='+csrf,'X-GRS-CSRF':csrf};assert.equal((await call('/api/pilot/session',undefined,headers)).status,200);const logout=await call('/api/pilot/logout',{},headers);assert.equal(logout.status,200);assert.equal(logout.cookies.length,2);assert(logout.cookies.every(x=>x.startsWith(COOKIE.session+'=;')||x.startsWith(COOKIE.csrf+'=;')));assert.equal(calls,2);
 }finally{if(server)await new Promise(r=>server.close(r));}
});
