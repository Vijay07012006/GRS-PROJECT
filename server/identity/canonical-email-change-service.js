'use strict';
const {fail}=require('./policy');
const {validStart,validVerify,validDecision}=require('./canonical-email-change-policy');
// Disposable synthetic transport only. No global login mutation route or admin override.
function createCanonicalEmailChangeService(repo,{mockTransport}={}){
 if(!repo||typeof mockTransport!=='function')throw Error('Synthetic email change configuration unavailable');
 async function start(credential,b){
  if(!validStart(b))fail('INVALID_INPUT');
  const result=await repo.start(await repo.authenticate(credential),b);
  let accepted=true;
  // Two private mock deliveries only after the pending request transaction commits.
  for(const delivery of result.deliveries){try{if(await mockTransport(delivery)!=='accepted')accepted=false;}catch{accepted=false;}}
  return repo.settle(result.transportToken,accepted?'accepted':'failed');
 }
 async function verify(credential,b){
  if(!validVerify(b))fail('INVALID_INPUT');
  const result=await repo.verify(await repo.authenticate(credential),b);
  if(!result)fail('EMAIL_CODE_INVALID');return result;
 }
 async function commit(credential,b){
  if(!validDecision(b))fail('INVALID_INPUT');return repo.commit(await repo.authenticate(credential),b);
 }
 async function revoke(credential,b){
  if(!validDecision(b))fail('INVALID_INPUT');return repo.revoke(await repo.authenticate(credential),b);
 }
 return {start,verify,commit,revoke};
}
module.exports={createCanonicalEmailChangeService};
