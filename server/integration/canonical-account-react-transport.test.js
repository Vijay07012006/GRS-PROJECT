'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const ready=import('./fixtures/canon-account-react/transport.mjs');
const origin='http://localhost:43198',name='__Host-grs_pilot_account_csrf',token=()=>randomBytes(32).toString('base64url');
const request=action=>({method:'POST',path:'/api/pilot/account/'+action,body:{}});
test('account CSRF cookie parser reads only a canonical unique ceremony cookie, never a session cookie',async()=>{
 const {accountCookieState,createAccountFixtureTransport}=await ready,v=token();
 const result=accountCookieState('__Host-grs_pilot_csrf='+token()+'; '+name+'='+v);assert(result.present&&result.token===v);
 assert.deepEqual(accountCookieState('__Host-grs_pilot_csrf='+v),{present:false,token:null});
 for(const value of [name+'=bad',name+' ='+v,name+'='+v+'; '+name+'='+v])assert.deepEqual(accountCookieState(value),{present:true,token:null});
 for(const value of ['https://localhost:43198','http://localhost.evil.invalid:43198','http://127.0.0.1:43198/extra'])assert.throws(()=>createAccountFixtureTransport({origin:value,fetchImpl:async()=>{},readCookie:()=>''}));
});
test('prepare has no account or session CSRF; later exact ceremony actions use only own account CSRF and require confirmed closure',async()=>{
 const {createAccountFixtureTransport}=await ready,v=token();let cookie='',calls=0;
 const transport=createAccountFixtureTransport({origin,readCookie:()=>cookie,fetchImpl:async(path,opts)=>{
  calls++;assert(opts.credentials==='same-origin'&&opts.cache==='no-store'&&opts.redirect==='error'&&opts.headers['X-GRS-Pilot']==='1');
  assert.equal(Object.hasOwn(opts.headers,'X-GRS-CSRF'),false);
  if(path.endsWith('/prepare')){assert.equal(Object.hasOwn(opts.headers,'X-GRS-Account-CSRF'),false);cookie=name+'='+v;return {ok:true,status:201};}
  assert(opts.headers['X-GRS-Account-CSRF']===v);
  if(path.endsWith('/revoke')||path.endsWith('/complete'))cookie='';
  return {ok:true,status:200};
 }});
 assert.equal(transport.hasCeremony(),false);await assert.rejects(transport.account(request('verify')));assert.equal(calls,0);
 for(const path of ['https://abc.example.invalid/api/pilot/account/prepare','/api/pilot/account/prepare?edit=1','/api/pilot/account/../verify','/api/pilot/login'])await assert.rejects(transport.account({...request('prepare'),path}));
 assert.equal(calls,0);assert.equal((await transport.account(request('prepare'))).ok,true);assert.equal(transport.hasCeremony(),true);
 await assert.rejects(transport.account(request('prepare')));assert.equal((await transport.account(request('verify'))).ok,true);assert.equal((await transport.account(request('complete'))).ok,true);
 assert.equal(transport.hasCeremony(),false);await assert.rejects(transport.account(request('complete')));assert.equal(calls,3);
});
test('ambiguous cookies, missing cookie receipt, changed proof and uncleared closure fail closed without retry',async()=>{
 const {createAccountFixtureTransport}=await ready,v=token();let cookie=name+'=malformed',calls=0;
 const transport=createAccountFixtureTransport({origin,readCookie:()=>cookie,fetchImpl:async(path)=>{
  calls++;
  if(path.endsWith('/prepare'))return {ok:true,status:201};
  if(path.endsWith('/verify'))cookie=name+'='+token();
  return {ok:true,status:200};
 }});
 assert.equal(transport.hasCeremony(),true);await assert.rejects(transport.account(request('prepare')));await assert.rejects(transport.account(request('verify')));assert.equal(calls,0);
 cookie='';await assert.rejects(transport.account(request('prepare')));assert.equal(calls,1);
 cookie=name+'='+v;await assert.rejects(transport.account(request('verify')));assert.equal(calls,2);
 await assert.rejects(transport.account(request('revoke')));assert.equal(calls,3);
});
test('aborted and concurrent requests cannot start a second account operation',async()=>{
 const {createAccountFixtureTransport}=await ready,v=token();let resolve, cookie='',calls=0;
 const transport=createAccountFixtureTransport({origin,readCookie:()=>cookie,fetchImpl:async()=>{calls++;return new Promise(r=>{resolve=r;});}});
 const ac=new AbortController(),pending=transport.account(request('prepare'),{signal:ac.signal});
 await assert.rejects(transport.account(request('prepare')));assert.equal(calls,1);
 ac.abort();cookie=name+'='+v;resolve({ok:true,status:201});await assert.rejects(pending);assert.equal(transport.hasCeremony(),true);
 await assert.rejects(transport.account(request('prepare')));assert.equal(calls,1);
});
