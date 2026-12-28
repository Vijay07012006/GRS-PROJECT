'use strict';
const {randomBytes}=require('node:crypto');
const {id,exact,fail,syntheticKey}=require('./policy');
const {createEmailChallenge,matchesEmailChallenge}=require('./email-challenge');
const PURPOSE='student-email-verification';
const scopeFields=['institutionId','departmentId','pendingId','email'];
const validScope=s=>exact(s,scopeFields)&&id(s.institutionId)&&id(s.departmentId)&&id(s.pendingId)&&syntheticKey(s.email);
const context=s=>({institutionId:s.institutionId,pendingId:s.pendingId,email:s.email,purpose:PURPOSE});
const challengeIdOK=s=>typeof s==='string'&&/^[a-f0-9]{48}$/.test(s);
const codeOK=s=>typeof s==='string'&&/^\d{6}$/.test(s);
// No environment discovery, transport, HTTP handler, account creation or enrollment approval.
// Only a disposable synthetic integration can supply the repository and explicit test key.
function createPendingStudentEmailService(repo,{key,clock=Date.now}={}){
 if(!repo||!Buffer.isBuffer(key)||key.length!==32||typeof clock!=='function')throw Error('Pending proof configuration unavailable');
 // The caller is an internal delivery adapter, never an HTTP DTO.
 async function prepare(input){
  if(!exact(input,['institutionId','departmentId','email'])||!id(input.institutionId)||!id(input.departmentId)||!syntheticKey(input.email))fail('INVALID_INPUT');
  const scope={...input,pendingId:randomBytes(12).toString('hex')};
  const {otp,record}=createEmailChallenge(key,context(scope),clock());
  await repo.prepare(scope,record);
  return {scope,delivery:{email:scope.email,purpose:PURPOSE,otp,challengeId:record.challengeId,expiresAt:record.expiresAt}};
 }
 async function settle(scope,challengeId,outcome){
  if(!validScope(scope)||!challengeIdOK(challengeId)||!['accepted','failed'].includes(outcome))fail('INVALID_INPUT');
  return repo.settle(scope,challengeId,outcome,clock);
 }
 async function verify(scope,supplied){
  if(!validScope(scope)||!codeOK(supplied))fail('INVALID_INPUT');
  const success=await repo.verify(scope,clock,(record,at)=>matchesEmailChallenge(key,context(scope),record,supplied,at));
  if(!success)fail('EMAIL_CODE_INVALID');
  // Ownership proof alone must not create an account or change role/membership.
  return {state:'email_verified'};
 }
 return {prepare,settle,verify};
}
module.exports={createPendingStudentEmailService};
