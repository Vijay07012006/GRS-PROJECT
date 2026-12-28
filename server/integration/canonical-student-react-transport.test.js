'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const ready=import('./fixtures/canon-student-react/transport.mjs');
const origin='http://localhost:43198',identity='1'.repeat(24),school='2'.repeat(24),dept='3'.repeat(24),pending='4'.repeat(24),date='2026-12-26T00:00:00.000Z';
const cookieName='__Host-grs_pilot_csrf',token=()=>randomBytes(32).toString('base64url'),reply=(ok,value,status=ok?200:401)=>({ok,status,json:async()=>value});
const begin={path:'/api/pilot/memberships/student/begin',method:'POST',body:{}};
const status={path:'/api/pilot/memberships/student/status/'+school+'/'+dept+'/'+pending,method:'GET'};
test('read only exact unique canonical anti-CSRF cookie and require explicit loopback fixture',async()=>{
 const {readStudentFixtureCsrf,createStudentFixtureTransport}=await ready,v=token();
 assert(readStudentFixtureCsrf('other=thing; '+cookieName+'='+v)===v);
 for(const invalid of ['',cookieName+'='+v+'; '+cookieName+'='+v,cookieName+'=bad',cookieName+' ='+v,cookieName+'='+v.slice(0,-1)+'!'])assert.equal(readStudentFixtureCsrf(invalid),null);
 const options={fetchImpl:async()=>{},readCookie:()=>'',onSessionChange:()=>{}};
 for(const value of ['https://localhost:43198','http://localhost:43198.example.invalid','http://localhost.evil.invalid:43198','http://127.0.0.1:43198/extra'])assert.throws(()=>createStudentFixtureTransport({...options,origin:value}));
});
test('fixture transport puts CSRF only on exact protected same-origin POST, never arbitrary URLs or read-only queries',async()=>{
 const {createStudentFixtureTransport}=await ready,v=token(),states=[];let calls=0;
 const client=createStudentFixtureTransport({origin,readCookie:()=>cookieName+'='+v,onSessionChange:x=>states.push(x),fetchImpl:async(path,opts)=>{
  calls++;assert(opts.redirect==='error'&&opts.credentials==='same-origin'&&opts.cache==='no-store'&&opts.headers['X-GRS-Pilot']==='1');
  if(path==='/api/pilot/session'){assert.equal(Object.hasOwn(opts.headers,'X-GRS-CSRF'),false);return reply(true,{identityId:identity,expiresAt:date});}
  if(path===begin.path){assert(opts.method==='POST'&&opts.headers['X-GRS-CSRF']===v&&opts.headers['Content-Type']==='application/json');return reply(true,{});}
  if(path===status.path){assert(opts.method==='GET'&&!Object.hasOwn(opts.headers,'X-GRS-CSRF')&&!Object.hasOwn(opts,'body'));return reply(true,{});}
  if(path==='/api/pilot/logout'){assert(opts.headers['X-GRS-CSRF']===v);return reply(true,{status:'revoked'});}
  throw Error('Unexpected path');
 }});
 await assert.rejects(client.membership(begin));assert.equal(calls,0);assert.equal(await client.restore(),true);
 for(const path of ['https://external.example.invalid'+begin.path,begin.path+'?x=1','/api/pilot/memberships/student/revoke','/api/pilot/memberships/student/../verify'])await assert.rejects(client.membership({...begin,path}));
 assert.equal(calls,1);assert.equal((await client.membership(begin)).ok,true);assert.equal((await client.membership(status)).ok,true);
 assert.equal(await client.logout(),true);assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2}]);await assert.rejects(client.membership(begin));assert.equal(calls,4);
});
test('generic 401 denial rechecks own session without retry; expired or changed identity/cookie disables further actions',async()=>{
 const {createStudentFixtureTransport}=await ready,states=[];let v=token(),enabled=true,actor=identity,actions=0,sessions=0;
 const client=createStudentFixtureTransport({origin,readCookie:()=>cookieName+'='+v,onSessionChange:x=>states.push(x),fetchImpl:async(path)=>{
  if(path==='/api/pilot/session'){sessions++;return enabled?reply(true,{identityId:actor,expiresAt:date}):reply(false,{error:'AUTH_UNAVAILABLE'});}
  actions++;return reply(false,{error:'AUTH_UNAVAILABLE'});
 }});
 await client.restore();assert.equal((await client.membership(begin)).status,401);assert.equal(actions,1);assert.equal(sessions,2);assert.deepEqual(states,[{authenticated:true,epoch:1}]);
 enabled=false;assert.equal((await client.membership(begin)).status,401);await assert.rejects(client.membership(begin));assert.equal(actions,2);
 enabled=true;await client.restore();v=token();await assert.rejects(client.membership(begin));assert.equal(actions,2);
 await client.restore();actor='5'.repeat(24);assert.equal((await client.membership(begin)).status,401);await assert.rejects(client.membership(begin));assert.equal(actions,3);
 assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2},{authenticated:true,epoch:3},{authenticated:false,epoch:4},{authenticated:true,epoch:5},{authenticated:false,epoch:6}]);
});
test('login verifies current session, rejects unsafe input, abort prevents UI receipt; unknown logout leaves unavailable',async()=>{
 const {createStudentFixtureTransport}=await ready,v=token(),states=[];let calls=0;
 const client=createStudentFixtureTransport({origin,readCookie:()=>cookieName+'='+v,onSessionChange:x=>states.push(x),fetchImpl:async(path,opts)=>{
  calls++;
  if(path==='/api/pilot/login'){assert.equal(Object.hasOwn(opts.headers,'X-GRS-CSRF'),false);return reply(true,{status:'authenticated',expiresAt:date});}
  if(path==='/api/pilot/session')return reply(true,{identityId:identity,expiresAt:date});
  if(path==='/api/pilot/logout')throw Error('Unknown outcome');
  return reply(true,{});
 }});
 const creds={email:'synthetic@example.invalid',password:randomBytes(24).toString('base64url'),authenticatorCode:'000000'};
 assert.equal(await client.login({...creds,email:'not-fixture@example.com'}),false);assert.equal(calls,0);
 assert.equal(await client.login(creds),true);
 const ac=new AbortController();ac.abort();await assert.rejects(client.membership(begin,{signal:ac.signal}));assert.equal(calls,2);
 assert.equal(await client.logout(),false);assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2}]);await assert.rejects(client.membership(begin));
});
