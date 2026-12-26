import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {Buffer} from 'node:buffer';
import {accountApproval,accountPasswordValid,accountSetupError,accountSetupReceipt,accountSetupRequest,parseAccountApproval,performAccountSetup,validSetupKey} from '../src/workflow/canonical/accountSetupProtocol.js';
const school='1'.repeat(24),identity='2'.repeat(24),other='3'.repeat(24),{privateKey}=generateKeyPairSync('ed25519');
const issuedAt=100000,expiresAt=issuedAt+300000,expiry=new Date(expiresAt).toISOString();
function approval(changes={}){
 const payload={purpose:'student-account',institutionId:school,email:'synthetic@example.invalid',approvalId:randomBytes(32).toString('base64url'),issuedAt,expiresAt,...changes};
 return {payload,signature:sign(null,Buffer.from(JSON.stringify(payload)),privateKey).toString('base64url')};
}
const setup=()=>({password:randomBytes(24).toString('base64url'),authenticatorCode:'000000'});
test('signed exact school approval structurally checks purpose, scope, expiry, canonical address and signature shape, no authority flags',()=>{
 const receipt=approval();assert.deepEqual(parseAccountApproval(JSON.stringify(receipt)),receipt);
 assert.deepEqual(accountApproval(approval({purpose:'staff-account'})).payload.purpose,'staff-account');
 for(const change of [{purpose:'InstitutionAdmin'},{purpose:'Student'},{email:'real@example.com'},{email:'FOO@example.invalid'},{institutionId:'bad'},{expiresAt:expiresAt+1},{approvalId:'short'},{role:'Resolver'},{identityId:identity}])assert.throws(()=>accountApproval(approval(change)),{code:'INVALID_INPUT'});
 assert.throws(()=>accountApproval({...receipt,owner:true}),{code:'INVALID_INPUT'});
 assert.throws(()=>accountApproval({...receipt,signature:'wrong'}),{code:'INVALID_INPUT'});
 assert.throws(()=>parseAccountApproval('x'.repeat(4097)),{code:'INVALID_INPUT'});
});
test('exact account API sends no role/email override or confirmation password, and checks password UTF-8 bounds',()=>{
 const receipt=approval(),password=setup().password,body={password,authenticatorCode:'000000'};
 assert.deepEqual(accountSetupRequest('prepare',{approval:receipt}),{method:'POST',path:'/api/pilot/account/prepare',body:{approval:receipt}});
 assert.deepEqual(accountSetupRequest('verify',{code:'000001'}),{method:'POST',path:'/api/pilot/account/verify',body:{code:'000001'}});
 assert.deepEqual(accountSetupRequest('complete',body),{method:'POST',path:'/api/pilot/account/complete',body});
 assert.deepEqual(accountSetupRequest('revoke',{}),{method:'POST',path:'/api/pilot/account/revoke',body:{}});
 for(const extra of [{role:'Student'},{email:'other@example.invalid'},{identityId:identity},{confirmation:password}])assert.throws(()=>accountSetupRequest('complete',{...body,...extra}),{code:'INVALID_INPUT'});
 assert.equal(accountPasswordValid(password,password),true);assert.equal(accountPasswordValid(password,'mismatch'),false);
 assert.equal(accountPasswordValid(' ', ' '),false);
 assert.equal(accountPasswordValid('漢'.repeat(25),'漢'.repeat(25)),false);
 assert.throws(()=>accountSetupRequest('verify',{code:'123'}),{code:'INVALID_INPUT'});
});
test('response boundary denies prompt secrets before verification, enforces exact attempts, created scope and no role grant',()=>{
 const input={approval:approval()},prepared={state:'awaiting_code',expiresAt:expiry};
 assert.deepEqual(accountSetupReceipt('prepare',input,prepared),prepared);
 for(const value of [{...prepared,setupKey:'A'.repeat(32)},{...prepared,handle:randomBytes(32).toString('base64url')},{...prepared,expiresAt:'invalid'},{...prepared,expiresAt:new Date(expiresAt+1).toISOString()}])assert.throws(()=>accountSetupReceipt('prepare',input,value),{code:'REQUEST_UNAVAILABLE'});
 const proof={code:'000000'},seed='A'.repeat(32);
 assert(validSetupKey(seed));assert.equal(validSetupKey('bad'),false);
 for(const value of [{state:'awaiting_code',attemptsRemaining:4},{state:'locked',attemptsRemaining:0},{state:'verified',attemptsRemaining:0,setupKey:seed}])assert.deepEqual(accountSetupReceipt('verify',proof,value),value);
 for(const value of [{state:'verified',attemptsRemaining:1,setupKey:seed},{state:'awaiting_code',attemptsRemaining:0},{state:'awaiting_code',attemptsRemaining:4,setupKey:seed},{state:'locked',attemptsRemaining:2},{state:'verified',attemptsRemaining:0,setupKey:'invalid'}])assert.throws(()=>accountSetupReceipt('verify',proof,value),{code:'REQUEST_UNAVAILABLE'});
 const expected={institutionId:school,purpose:'student-account'},created={status:'created',identityId:identity,...expected};
 assert.deepEqual(accountSetupReceipt('complete',setup(),created,expected),created);
 for(const value of [{...created,role:'Student'},{...created,session:true},{...created,institutionId:other},{...created,purpose:'staff-account'},{...created,identityId:'bad'}])assert.throws(()=>accountSetupReceipt('complete',setup(),value,expected),{code:'REQUEST_UNAVAILABLE'});
 assert.throws(()=>accountSetupReceipt('complete',setup(),created),{code:'REQUEST_UNAVAILABLE'});
 assert.deepEqual(accountSetupReceipt('revoke',{}, {status:'revoked'}),{status:'revoked'});
});
test('unavailable or aborted account setup transport never retries or surfaces raw provider detail',async()=>{
 const ac=new AbortController(),input={approval:approval()},prepared={state:'awaiting_code',expiresAt:expiry};
 const transport=async(request,opts)=>{assert.deepEqual(request,accountSetupRequest('prepare',input));assert.equal(opts.signal,ac.signal);return {ok:true,json:async()=>prepared};};
 assert.deepEqual(await performAccountSetup(transport,'prepare',input,{signal:ac.signal}),prepared);
 for(const error of ['AUTH_UNAVAILABLE','REQUEST_REFUSED','THROTTLED'])await assert.rejects(performAccountSetup(async()=>({ok:false,json:async()=>({error})}),'prepare',input),{code:error});
 await assert.rejects(performAccountSetup(async()=>({ok:false,json:async()=>({error:'raw unknown error'})}),'prepare',input),{code:'REQUEST_UNAVAILABLE'});
 await assert.rejects(performAccountSetup(async()=>({ok:true,json:async()=>({...prepared,role:'Staff'})}),'prepare',input),{code:'REQUEST_UNAVAILABLE'});
 assert.equal(accountSetupError('raw unknown error'),accountSetupError('REQUEST_UNAVAILABLE'));
 ac.abort();let calls=0;await assert.rejects(performAccountSetup(async()=>{calls++;},'prepare',input,{signal:ac.signal}),{code:'REQUEST_UNAVAILABLE'});assert.equal(calls,0);
});
