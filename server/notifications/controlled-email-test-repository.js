'use strict';
const Admin=require('../model/Admin'), Owner=require('../model/InstitutionOwner');
const {createRepository}=require('../workflow/repository');
const {PolicyError}=require('../workflow/policy');
const {MAX_ATTEMPTS}=require('../identity/email-challenge');
const OWNER='institution-admin@grs-staging.example.invalid';
const fail=code=>{throw new PolicyError(code);};
// Compare the same three database fields explicitly; none is a literal credential.
const proofFields=Object.freeze(['password','mfaCipher','mfaLastStep']);
const sameStoredProof=(row,snapshot)=>Boolean(row&&snapshot&&proofFields.every(field=>row[field]===snapshot[field]));
function createControlledEmailTestRepository(scoped=createRepository()){
 const filter=a=>({_id:a.id,loginKey:OWNER,email:OWNER,sessionVersion:a.sessionVersion,mfaEnabled:true,disabled:{$ne:true}});
 const projection='_id password sessionVersion mfaLastStep +mfaCipher +emailDeliveryTest';
 async function authorized(a,org,s,write=false){
  const actor=await scoped.checkActor(a,org,s,write);
  if(actor.role!=='InstitutionAdmin')fail('FORBIDDEN');
  const grant={institutionId:org,adminId:a.id,active:true,verifiedAt:{$type:'date',$lte:new Date()}};
  const owner=write?await Owner.findOneAndUpdate(grant,{$inc:{fence:1}},{session:s,returnDocument:'after'}).select('_id'):await Owner.exists(grant).session(s);
  if(!owner)fail('FORBIDDEN');
  const row=await Admin.findOne(filter(a)).select(projection).session(s).lean();
  if(!row)fail('FORBIDDEN');return row;
 }
 const match=(a,r)=>({...filter(a),'emailDeliveryTest.challengeId':r.challengeId,'emailDeliveryTest.institutionId':r.institutionId,'emailDeliveryTest.sessionVersion':a.sessionVersion,'emailDeliveryTest.state':r.state,'emailDeliveryTest.attempts':r.attempts,'emailDeliveryTest.digest':r.digest,'emailDeliveryTest.consumedAt':null});
 const activeRecord=(a,org,r,at)=>r&&String(r.institutionId)===org&&r.sessionVersion===a.sessionVersion&&r.expiresAt>at&&r.consumedAt===null;
 async function update(where,changes,s){const result=await Admin.updateOne(where,changes,{session:s,runValidators:true});return result.modifiedCount===1;}
 return {
  read:(a,org)=>scoped.transaction(s=>authorized(a,org,s)),
  begin:(a,org,snapshot,step,record,at)=>scoped.transaction(async s=>{
   const row=await authorized(a,org,s,true);
   if(!sameStoredProof(row,snapshot))fail('TEST_PROOF_FAILED');
   if(activeRecord(a,org,row.emailDeliveryTest,at)&&['sending','accepted'].includes(row.emailDeliveryTest.state))fail('TEST_ALREADY_PENDING');
   if(!await update({...filter(a),password:row.password,mfaCipher:row.mfaCipher,mfaLastStep:row.mfaLastStep},{$set:{mfaLastStep:step,emailDeliveryTest:{...record,institutionId:org,sessionVersion:a.sessionVersion,state:'sending'}},$inc:{workflowFence:1}},s))fail('TEST_PROOF_FAILED');
  }),
  settle:(a,org,cid,outcome)=>scoped.transaction(async s=>{
   const row=await authorized(a,org,s,true),r=row.emailDeliveryTest;
   if(!activeRecord(a,org,r,Date.now())||r.challengeId!==cid||r.state!=='sending')return false;
   const result=await update(match(a,r),{$set:{'emailDeliveryTest.state':outcome==='accepted'?'accepted':'failed'},...(outcome==='accepted'?{}:{$unset:{'emailDeliveryTest.digest':1}})},s);
   return result;
  }),
  verify:(a,org,at,matches)=>scoped.transaction(async s=>{
   const row=await authorized(a,org,s,true),r=row.emailDeliveryTest;
   if(!activeRecord(a,org,r,at)||r.state!=='accepted'||r.attempts>=MAX_ATTEMPTS)return false;
   const correct=matches(r),next=r.attempts+1;
   const set={'emailDeliveryTest.attempts':next};let unset;
   if(correct){set['emailDeliveryTest.state']='verified';set['emailDeliveryTest.consumedAt']=at;unset={'emailDeliveryTest.digest':1};}
   else if(next>=MAX_ATTEMPTS){set['emailDeliveryTest.state']='locked';unset={'emailDeliveryTest.digest':1};}
   if(!await update({...match(a,r),'emailDeliveryTest.expiresAt':{$gt:at}},{$set:set,...(unset?{$unset:unset}:{})},s))return false;
   return correct;
  })
 };
}
module.exports={createControlledEmailTestRepository,sameStoredProof};
