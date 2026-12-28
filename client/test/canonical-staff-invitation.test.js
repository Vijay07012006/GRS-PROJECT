import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {invitationRequest,invitationReceipt,performInvitationAction,syntheticInvitationEmail,invitationErrorMessage} from '../src/workflow/canonical/staffInvitationProtocol.js';
const school='1'.repeat(24),other='2'.repeat(24),invite='3'.repeat(24),member='4'.repeat(24);
const proof=()=>({currentPassword:randomBytes(16).toString('hex'),authenticatorCode:'000000'});
const expiresAt='2026-12-25T12:00:00.000Z';
const issued={institutionId:school,invitationId:invite,role:'Resolver',state:'awaiting_code',revision:1,expiresAt};
test('exact invitation request fields, allowlisted roles, synthetic recipient and no caller authority claims',()=>{
 const fields={institutionId:school,targetEmail:'staff@example.invalid',role:'Resolver',...proof()};
 const request=invitationRequest('issue',fields);
 assert.equal(request.path,'/api/fixture/invitations');
 assert.deepEqual(request.body,fields);
 for(const extra of [{identityId:other},{mfaVerified:true},{sessionVersion:3},{owner:true}])assert.throws(()=>invitationRequest('issue',{...fields,...extra}),{code:'INVALID_INPUT'});
 for(const role of ['InstitutionAdmin','Student','Owner'])assert.throws(()=>invitationRequest('issue',{...fields,role}),{code:'INVALID_INPUT'});
 assert.equal(syntheticInvitationEmail('a@school.invalid'),true);
 for(const value of ['a@school.com','A@school.invalid','x..y@school.invalid','x@not-valid.invalid.','x@-.invalid','x@invalid'])assert.equal(syntheticInvitationEmail(value),false);
});
test('verify/accept/revoke requests carry exact institution, invitation, proof and locked revision fields',()=>{
 const verify={institutionId:school,invitationId:invite,code:'000001',...proof()};
 const req=invitationRequest('verify',verify);
 assert.equal(req.path,'/api/fixture/invitations/'+invite+'/verify');
 assert.equal(Object.hasOwn(req.body,'invitationId'),false);
 assert.throws(()=>invitationRequest('verify',{...verify,role:'Resolver'}),{code:'INVALID_INPUT'});
 const next={institutionId:school,invitationId:invite,expectedRevision:2,...proof()};
 for(const action of ['accept','revoke']){
  const request=invitationRequest(action,next);
  assert.equal(request.path,'/api/fixture/invitations/'+invite+'/'+action);
  assert.equal(request.body.expectedRevision,2);
  assert.throws(()=>invitationRequest(action,{...next,expectedRevision:'2'}),{code:'INVALID_INPUT'});
  assert.throws(()=>invitationRequest(action,{...next,invitationId:'../invalid'}),{code:'INVALID_INPUT'});
 }
});
test('only exact response receipt fields and same school/role/invitation accepted',()=>{
 const fields={institutionId:school,targetEmail:'staff@example.invalid',role:'Resolver',...proof()};
 assert.deepEqual(invitationReceipt('issue',fields,issued),issued);
 for(const mutated of [{...issued,role:'Supervisor'},{...issued,institutionId:other},{...issued,state:'accepted'},{...issued,otp:'000001'},{...issued,revision:-1},{...issued,expiresAt:'invalid'}])assert.throws(()=>invitationReceipt('issue',fields,mutated),{code:'REQUEST_UNAVAILABLE'});
 const verify={institutionId:school,invitationId:invite,code:'000001',...proof()};
 const verified={...issued,state:'email_verified',revision:2};
 assert.deepEqual(invitationReceipt('verify',verify,verified),verified);
 assert.throws(()=>invitationReceipt('verify',verify,{...verified,invitationId:other}),{code:'REQUEST_UNAVAILABLE'});
 const next={institutionId:school,invitationId:invite,expectedRevision:2,...proof()};
 const accepted={...verified,state:'accepted',revision:3,membershipId:member};
 assert.deepEqual(invitationReceipt('accept',next,accepted),accepted);
 assert.throws(()=>invitationReceipt('accept',next,{...accepted,revision:2}),{code:'REQUEST_UNAVAILABLE'});
 assert.throws(()=>invitationReceipt('accept',next,{...accepted,membershipId:'missing'}),{code:'REQUEST_UNAVAILABLE'});
 assert.deepEqual(invitationReceipt('revoke',next,{...verified,state:'revoked',revision:3}),{...verified,state:'revoked',revision:3});
});
test('unavailable, malformed, aborted and denied invitation responses fail closed without exposing raw details',async()=>{
 const fields={institutionId:school,targetEmail:'staff@example.invalid',role:'Resolver',...proof()};
 const ac=new AbortController();
 const valid=async(request,options)=>{assert.equal(options.signal,ac.signal);assert.deepEqual(request,invitationRequest('issue',fields));return {ok:true,json:async()=>issued};};
 assert.deepEqual(await performInvitationAction(valid,'issue',fields,ac.signal),issued);
 await assert.rejects(performInvitationAction(null,'issue',fields),{code:'REQUEST_UNAVAILABLE'});
 await assert.rejects(performInvitationAction(async()=>({ok:false,json:async()=>({error:'FORBIDDEN'})}),'issue',fields),{code:'FORBIDDEN'});
 await assert.rejects(performInvitationAction(async()=>({ok:true,json:async()=>({state:'accepted'})}),'issue',fields),{code:'REQUEST_UNAVAILABLE'});
 await assert.rejects(performInvitationAction(async()=>{throw Error('opaque implementation failure');},'issue',fields),{code:'REQUEST_UNAVAILABLE'});
 ac.abort();
 let calls=0;await assert.rejects(performInvitationAction(async()=>{calls++;},'issue',fields,ac.signal),{code:'REQUEST_UNAVAILABLE'});assert.equal(calls,0);
 assert.equal(invitationErrorMessage('unknown'),invitationErrorMessage('REQUEST_UNAVAILABLE'));
});

test('status lookup uses exact school/reference without credentials and trusts only closed deadline metadata',async()=>{
 const fields={institutionId:school,invitationId:invite},request=invitationRequest('status',fields);
 assert.deepEqual(request,{method:'GET',path:'/api/fixture/invitations/'+school+'/'+invite+'/status'});
 for(const extra of [{currentPassword:randomBytes(24).toString('base64url')},{owner:true},{invitationId:'../invalid'}])assert.throws(()=>invitationRequest('status',{...fields,...extra}),{code:'INVALID_INPUT'});
 const status={...issued,mailboxExpiresAt:'2026-12-25T11:00:00.000Z',mailboxCodeUsable:false,invitationExpired:false};
 assert.deepEqual(await performInvitationAction(async req=>{assert.deepEqual(req,request);return {ok:true,json:async()=>status};},'status',fields),status);
 for(const bad of [{...status,mailboxCodeUsable:'false'},{...status,invitationId:other},{...status,mailboxCodeUsable:true,invitationExpired:true},{...status,mailboxExpiresAt:'invalid'},{...status,attempts:2},{...status,code:'012345'}])assert.throws(()=>invitationReceipt('status',fields,bad),{code:'REQUEST_UNAVAILABLE'});
 assert.deepEqual(invitationReceipt('status',fields,{...status,state:'revoked'}),{...status,state:'revoked'});
});
