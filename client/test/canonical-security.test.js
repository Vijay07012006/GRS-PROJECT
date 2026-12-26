import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {securityRequest,securityReceipt,strongPassword,endsSecuritySession} from '../src/workflow/canonical/securityProtocol.js';
import {createPreviewTransport} from '../preview/transport.js';
const id=randomBytes(12).toString('hex'),secret=()=>randomBytes(24).toString('base64url'),csrf=randomBytes(32).toString('base64url'),session={identityId:id,expiresAt:'2040-01-01T00:00:00Z'},cookie='__Host-grs_pilot_csrf='+csrf;
const ok=(value,status=200)=>({ok:status<400,status,json:async()=>value});
test('security exact request allowlist, no role/account override, strong password validation',()=>{
 const old=secret(),next=secret(),body={currentPassword:old,newPassword:next,authenticatorCode:'012345'};
 assert(strongPassword(next,next));assert(!strongPassword(next,old));assert.equal(securityRequest('password-change',body).path,'/api/pilot/security/password/change');
 assert.throws(()=>securityRequest('password-change',{...body,identityId:id}));assert.throws(()=>securityRequest('password-change',{...body,newPassword:old}));
 assert.throws(()=>securityRequest('https://foreign.example.invalid',{}));assert.throws(()=>securityRequest('email-start',{newEmail:'someone@example.org',currentPassword:old,authenticatorCode:'012345'}));
 assert.throws(()=>securityRequest('email-verify',{requestId:id,side:'both',code:'012345'}));assert(endsSecuritySession('email-commit'));assert(!endsSecuritySession('email-verify'));
 assert.deepEqual(securityRequest('recovery-policy'),{method:'GET',path:'/api/pilot/security/recovery-policy'});
});
test('closed receipts reject hidden fields, wrong request, inconsistent verification and recovery override',()=>{
 const v={requestId:id,state:'verified',revision:3,expiresAt:session.expiresAt,oldVerified:true,newVerified:true};
 assert.equal(securityReceipt('email-verify',{requestId:id},v),v);
 assert.throws(()=>securityReceipt('email-verify',{requestId:'b'.repeat(24)},{...v}));
 assert.throws(()=>securityReceipt('email-verify',{requestId:id},{...v,newVerified:false}));
 assert.throws(()=>securityReceipt('email-verify',{requestId:id},{...v,digest:'not-a-public-field'}));
 assert.throws(()=>securityReceipt('recovery-policy',{}, {status:'manual_review_required',automaticRecovery:true,reason:'INDEPENDENT_IDENTITY_AND_SECURITY_REVIEW_REQUIRED'}));
 assert.throws(()=>securityReceipt('passkey-list',{}, {items:[{credentialId:'abc',label:'Device',createdAt:session.expiresAt,lastUsedAt:null,privateKey:'not-a-public-field'}]}));
});
test('protected security transport fences exact CSRF/session, successful password change drops local session without retry',async()=>{
 let jar=cookie,calls=[],events=[];
 const client=createPreviewTransport({readCookie:()=>jar,onSessionChange:e=>events.push(e),fetchImpl:async(path,options)=>{calls.push({path,options});if(path.endsWith('/session'))return ok(session);if(path.endsWith('/password/change')){jar='';return ok({status:'changed'});}return ok({error:'REQUEST_REFUSED'},403);}});
 await client.restore();const input={currentPassword:secret(),newPassword:secret(),authenticatorCode:'012345'};
 await assert.rejects(client.security('passkey-login-options',{email:'student@example.invalid'}));
 assert.deepEqual(await client.security('password-change',input),{status:'changed'});
 assert.equal(events.at(-1).authenticated,false);const change=calls.filter(x=>x.path.endsWith('/password/change'));assert.equal(change.length,1);assert.equal(change[0].options.headers['X-GRS-CSRF'],csrf);assert.equal(change[0].options.redirect,'error');await assert.rejects(client.security('passkey-list',{}));
});
test('known denied mutation preserves only independently confirmed session; ambiguous change drops local view and no retry',async()=>{
 let calls=[],events=[],unknown=false;
 const client=createPreviewTransport({readCookie:()=>cookie,onSessionChange:e=>events.push(e),fetchImpl:async(path,options)=>{calls.push({path,options});if(path.endsWith('/session'))return ok(session);if(unknown)throw Error('network');return ok({error:'AUTH_UNAVAILABLE'},401);}});
 await client.restore();const input={currentPassword:secret(),newPassword:secret(),authenticatorCode:'012345'};await assert.rejects(client.security('password-change',input));assert.equal(events.at(-1).authenticated,true);
 unknown=true;await assert.rejects(client.security('password-change',input));assert.equal(events.at(-1).authenticated,false);assert.equal(calls.filter(x=>x.path.endsWith('/password/change')).length,2);
});
test('passkey login verified response must restore server session plus valid CSRF before showing signed-in view',async()=>{
 let jar='',events=[],calls=[];
 const client=createPreviewTransport({readCookie:()=>jar,onSessionChange:e=>events.push(e),fetchImpl:async(path,options)=>{calls.push({path,options});if(path.endsWith('/login/options'))return ok({options:{challenge:'abc'}});if(path.endsWith('/login/verify')){jar=cookie;return ok({status:'authenticated',expiresAt:session.expiresAt});}return ok(session);}});
 const email='student@example.invalid',response={id:'ab',rawId:'ab',type:'public-key',response:{}};
 await client.security('passkey-login-options',{email});await client.security('passkey-login-verify',{email,response});assert.equal(events.at(-1).authenticated,true);assert.equal(calls.at(-1).path,'/api/pilot/session');assert(!calls[0].options.headers['X-GRS-CSRF']);
});
