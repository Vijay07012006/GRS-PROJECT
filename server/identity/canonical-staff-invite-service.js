'use strict';
const {id,exact,syntheticKey,fail}=require('./policy');
const {staffRoles}=require('../institution/membership-policy');
const validRequest=b=>exact(b,['institutionId','invitationId','expectedRevision'])&&id(b.institutionId)&&id(b.invitationId)&&Number.isSafeInteger(b.expectedRevision)&&b.expectedRevision>=0&&b.expectedRevision<Number.MAX_SAFE_INTEGER;
function createCanonicalStaffInviteService(repo,{mockTransport}={}){
 if(!repo||typeof mockTransport!=='function')throw Error('Synthetic invite configuration unavailable');
 async function issue(credential,b){
  if(!exact(b,['institutionId','targetEmail','role'])||!id(b.institutionId)||!syntheticKey(b.targetEmail)||!staffRoles.includes(b.role))fail('INVALID_INPUT');
  const prepared=await repo.issue(await repo.authenticate(credential),b);
  // Only an injected synthetic mock. Never a network provider or transaction callback.
  let outcome='failed';
  try{if(await mockTransport(prepared.delivery)==='accepted')outcome='accepted';}catch{}
  return repo.settle(prepared.transportToken,outcome);
 }
 async function verify(credential,b){
  if(!exact(b,['institutionId','invitationId','code'])||!id(b.institutionId)||!id(b.invitationId)||typeof b.code!=='string'||!/^\d{6}$/.test(b.code))fail('INVALID_INPUT');
  const result=await repo.verify(await repo.authenticate(credential),b);
  if(!result)fail('EMAIL_CODE_INVALID');return result;
 }
 async function accept(credential,b){
  if(!validRequest(b))fail('INVALID_INPUT');
  return repo.accept(await repo.authenticate(credential),b);
 }
 async function revoke(credential,b){
  if(!validRequest(b))fail('INVALID_INPUT');
  return repo.revoke(await repo.authenticate(credential),b);
 }
 return {issue,verify,accept,revoke};
}
module.exports={createCanonicalStaffInviteService};
