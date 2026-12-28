'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const ready=import('./fixtures/canon-react/transport.mjs');
const origin='http://127.0.0.1:43198',id='1'.repeat(24),other='2'.repeat(24),member='3'.repeat(24);
const response=(ok,value,status=ok?200:403)=>({ok,status,json:async()=>value});
const invite={path:'/api/fixture/invitations',method:'POST',body:{}};
test('fixture transport refuses non-loopback, unauthenticated or arbitrary request paths',async()=>{
 const {createCanonReactTransport}=await ready;let calls=0;
 const fetchImpl=async()=>{calls++;return response(false,{error:'FORBIDDEN'});},onSessionChange=()=>{};
 for(const invalid of ['https://127.0.0.1:43198','http://localhost:43198','http://127.0.0.1:43198.example.invalid','http://127.0.0.1:100000'])assert.throws(()=>createCanonReactTransport({origin:invalid,fetchImpl,onSessionChange}));
 const client=createCanonReactTransport({origin,fetchImpl,onSessionChange});
 await assert.rejects(client.invitation(invite));assert.equal(calls,0);
 assert.equal(await client.login({email:'real@example.com',currentPassword:'',authenticatorCode:'000000'}),false);assert.equal(calls,0);
});
test('authenticated transport confines CSRF to exact same-origin mutations and validates school context',async()=>{
 const {createCanonReactTransport}=await ready,csrf=randomBytes(32).toString('base64url'),states=[];let calls=0;
 const client=createCanonReactTransport({origin,onSessionChange:v=>states.push(v),fetchImpl:async(path,options)=>{
  calls++;assert(options.credentials==='same-origin'&&options.redirect==='error'&&options.cache==='no-store'&&options.headers['X-GRS-Fixture']==='1');
  if(path==='/api/fixture/session'){assert.equal(Object.hasOwn(options.headers,'X-GRS-CSRF'),false);return response(true,{state:'authenticated',csrfToken:csrf});}
  if(path==='/api/fixture/invitations'){assert(options.method==='POST'&&options.headers['X-GRS-CSRF']===csrf);assert.equal(options.headers['Content-Type'],'application/json');return response(true,{state:'awaiting_code'});}
  if(path==='/api/fixture/context/'+id){assert.equal(Object.hasOwn(options.headers,'X-GRS-CSRF'),false);return response(true,{institutionId:id,role:'Resolver',membershipId:member,membershipRevision:1});}
  if(path==='/api/fixture/context/'+other)return response(true,{institutionId:id,role:'Resolver',membershipId:member,membershipRevision:1});
  if(path==='/api/fixture/logout'){assert(options.headers['X-GRS-CSRF']===csrf);return response(true,{state:'signed_out'});}
  throw Error('Unexpected path');
 }});
 assert.equal(await client.restore(),true);assert.deepEqual(states,[{authenticated:true,epoch:1}]);
 for(const path of ['https://external.example.invalid/api/fixture/invitations','/api/fixture/invitations?redirect=x','/api/fixture/invitations/../verify','/api/fixture/invitations/'+id+'/delete'])await assert.rejects(client.invitation({...invite,path}));
 assert.equal(calls,1);assert.equal((await client.invitation(invite)).ok,true);
 assert.equal((await client.context(id)).role,'Resolver');assert.equal(await client.context(other),null);
 assert.equal(await client.logout(),true);assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2}]);
 await assert.rejects(client.invitation(invite));assert.equal(calls,5);
});
test('failed login and uncertain logout are unavailable; no raw CSRF or server body reaches shell state',async()=>{
 const {createCanonReactTransport}=await ready,states=[],csrf=randomBytes(32).toString('base64url');let signed=false;
 const client=createCanonReactTransport({origin,onSessionChange:v=>states.push(v),fetchImpl:async(path,options)=>{
  if(path==='/api/fixture/login'){assert.equal(Object.hasOwn(options.headers,'X-GRS-CSRF'),false);return signed?response(true,{state:'authenticated',csrfToken:csrf}):response(false,{error:'AUTHENTICATION_FAILED'},401);}
  if(path==='/api/fixture/logout')throw Error('Unconfirmed response');
  throw Error('Unexpected path');
 }});
 const input={email:'synthetic@example.invalid',currentPassword:randomBytes(24).toString('hex'),authenticatorCode:'000000'};
 assert.equal(await client.login(input),false);assert.deepEqual(states,[]);
 signed=true;assert.equal(await client.login(input),true);assert.equal(await client.logout(),false);
 assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2}]);await assert.rejects(client.invitation(invite));
});
test('expired session and aborted or superseded actions cannot authorize stale transport output',async()=>{
 const {createCanonReactTransport}=await ready,csrf=randomBytes(32).toString('base64url'),states=[];
 let resolveAction;
 const client=createCanonReactTransport({origin,onSessionChange:v=>states.push(v),fetchImpl:async(path)=>{
  if(path==='/api/fixture/session')return response(true,{state:'authenticated',csrfToken:csrf});
  if(path==='/api/fixture/logout')return response(true,{state:'signed_out'});
  return new Promise(resolve=>{resolveAction=resolve;});
 }});
 await client.restore();const ac=new AbortController(),pending=client.invitation(invite,{signal:ac.signal});ac.abort();resolveAction(response(true,{state:'awaiting_code'}));await assert.rejects(pending);
 const next=client.invitation(invite);assert.equal(await client.logout(),true);resolveAction(response(true,{state:'awaiting_code'}));await assert.rejects(next);
 await client.restore();const expired=client.invitation(invite);resolveAction(response(false,{error:'UNAUTHORIZED'},401));assert.equal((await expired).status,401);
 assert.deepEqual(states,[{authenticated:true,epoch:1},{authenticated:false,epoch:2},{authenticated:true,epoch:3},{authenticated:false,epoch:4}]);await assert.rejects(client.invitation(invite));
});
