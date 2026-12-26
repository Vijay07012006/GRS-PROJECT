'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http'),{randomBytes}=require('node:crypto');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const id=()=>randomBytes(12).toString('hex'),token=()=>randomBytes(32).toString('base64url');
test('actual loopback canonical HTTP membership/account transport strips unknown DTO fields and rejects untrusted requests',async()=>{
 const institutionId=id(),invitationId=id(),identityId=id(),departmentId=id(),session=token(),csrf=token(),account=token(),accountCsrf=token(),privateMarker=token();
 const calls=[];
 const core=Object.fromEntries(['prepareOwner','bootstrapOwner','login','currentSession','ownerContext','logout','revokeAll'].map(k=>[k,async()=>{throw Error('unexpected');}]));
 core.memberships=Object.fromEntries(['issue','verifyInvite','accept','revokeInvite','beginStudent','verifyStudent','reviewStudent','activate','roleContext','revokeMembership','pendingStatus','inviteStatus'].map(k=>[k,async(...args)=>{
  calls.push([k,args]);
  if(k==='issue'||k==='inviteStatus')return {institutionId,invitationId,role:'Resolver',state:'awaiting_code',revision:1,expiresAt:new Date(),rawProof:privateMarker,...(k==='inviteStatus'?{mailboxExpiresAt:new Date(),mailboxCodeUsable:false,invitationExpired:false,attempts:4,targetEmail:privateMarker}:{})};
  if(k==='roleContext')return {institutionId,identityId,role:'Student',departmentId,enrollmentId:id(),revision:0,secret:privateMarker};
  throw Error('unexpected');
 }]));
 core.accountProvisioning={begin:async()=>({handle:account,csrf:accountCsrf,state:'awaiting_code',expiresAt:new Date(),receipt:privateMarker}),verify:async(...args)=>{calls.push(['verify',args]);return {state:'verified',attemptsRemaining:0,setupKey:'A'.repeat(32),digest:privateMarker};},complete:async()=>{throw Error('unexpected');},revoke:async()=>({status:'revoked'})};
 let app;const server=http.createServer((req,res)=>app(req,res));
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 try{
  const call=async(path,body,headers={})=>{const res=await fetch(origin+'/api/pilot/'+path,{method:body===undefined?'GET':'POST',headers:{'X-GRS-Pilot':'1',...(body===undefined?{}:{Origin:origin,'Content-Type':'application/json'}),...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});assert.equal(res.headers.get('cache-control'),'no-store');return {status:res.status,value:await res.json(),cookies:res.headers.getSetCookie()};};
  const auth={Cookie:COOKIE.session+'='+session+'; '+COOKIE.csrf+'='+csrf,'X-GRS-CSRF':csrf};
  const issue={institutionId,targetEmail:'fixture@example.invalid',role:'Resolver',currentPassword:token(),authenticatorCode:'000000'};
  assert.equal((await call('memberships/staff/issue',issue)).status,403);
  assert.equal((await call('memberships/staff/issue',issue,{...auth,'X-GRS-CSRF':token()})).status,403);
  assert.equal((await call('memberships/staff/issue',{...issue,identityId},auth)).status,403);
  assert.equal((await call('memberships/staff/status/'+institutionId+'/'+invitationId+'?owner=true',undefined,auth)).status,403);
  assert.equal(calls.length,0);
  const issued=await call('memberships/staff/issue',issue,auth);assert.equal(issued.status,200);assert(!JSON.stringify(issued.value).includes(privateMarker));assert.deepEqual(Object.keys(issued.value),['invitationId','institutionId','role','state','revision','expiresAt']);
  assert.equal(calls[0][1][0],session);assert.equal(calls[0][1][1],csrf);
  const status=await call('memberships/staff/status/'+institutionId+'/'+invitationId,undefined,auth);assert.equal(status.status,200);assert(!JSON.stringify(status.value).includes(privateMarker));assert.deepEqual(Object.keys(status.value),['invitationId','institutionId','role','state','revision','expiresAt','mailboxExpiresAt','mailboxCodeUsable','invitationExpired']);assert.equal(status.value.mailboxCodeUsable,false);assert(!Object.hasOwn(status.value,'attempts'));
  const context=await call('memberships/context/'+institutionId+'/student',undefined,auth);assert.equal(context.status,200);assert(!JSON.stringify(context.value).includes(privateMarker));
  const prepared=await call('account/prepare',{approval:{}});assert.equal(prepared.status,201);assert(!JSON.stringify(prepared.value).includes(account));assert(!JSON.stringify(prepared.value).includes(accountCsrf));assert(!JSON.stringify(prepared.value).includes(privateMarker));
  assert(prepared.cookies.some(c=>c.startsWith(COOKIE.account+'=')&&/HttpOnly/i.test(c)&&/Secure/i.test(c)));
  const capability={Cookie:COOKIE.account+'='+account+'; '+COOKIE.accountCsrf+'='+accountCsrf,'X-GRS-Account-CSRF':accountCsrf};
  assert.equal((await call('account/verify',{code:'000000'},{...capability,'X-GRS-Account-CSRF':token()})).status,403);
  const verified=await call('account/verify',{code:'000000'},capability);assert.equal(verified.status,200);assert(!JSON.stringify(verified.value).includes(privateMarker));
 }finally{await new Promise(r=>server.close(r));}
});
