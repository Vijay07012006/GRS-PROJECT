const Challenge=require('../model/StaffMfaChallenge'),Event=require('../model/StaffMfaEvent'),Admin=require('../model/Admin');const {createRepository}=require('../workflow/repository');const {staffLoginReady}=require('./repository');const {managedFilter,fail}=require('./policy');
const active={disabled:{$ne:true},...managedFilter};
function createMfaRepository(scoped=createRepository()){
 const index=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('MFA_UNAVAILABLE');throw e;}}
 const pending=(id,accountId,tokenHash,attempts,at)=>({_id:id,accountId,tokenHash,state:'pending',attempts,expiresAt:{$gt:at}});
 return {
  transaction:scoped.transaction,
  async assertReady(){if(!await staffLoginReady()||!await index(Challenge,{tokenHash:1})||!await index(Challenge,{accountId:1},{state:'pending'})||!await index(Event,{challengeId:1,kind:1}))throw Error('MFA storage not provisioned');},
  startAccount:(id,key,sessionVersion,password,s)=>Admin.findOneAndUpdate({_id:id,...active,loginKey:key,sessionVersion,password},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id email loginKey mfaEnabled +mfaCipher mfaLastStep disabled sessionVersion').lean(),
  revokePending:(accountId,at,s)=>Challenge.findOneAndUpdate({accountId,state:'pending'},{$set:{state:'revoked',closedAt:at},$unset:{enrollmentCipher:1}},{session:s,returnDocument:'after'}).select('_id').lean(),
  create:(d,s)=>insert(Challenge,d,s),
  findPending:(tokenHash,at,s)=>Challenge.findOne({tokenHash,state:'pending',expiresAt:{$gt:at},attempts:{$lt:5}}).select('_id accountId sessionVersion kind attempts +enrollmentCipher').session(s).lean(),
  currentAccount:(id,sessionVersion,s)=>Admin.findOne({_id:id,...active,sessionVersion}).select('_id email loginKey mfaEnabled +mfaCipher mfaLastStep disabled sessionVersion').session(s).lean(),
  failAttempt:(id,accountId,tokenHash,attempts,at,s)=>Challenge.findOneAndUpdate(pending(id,accountId,tokenHash,attempts,at),{$inc:{attempts:1},...(attempts===4?{$set:{state:'locked',closedAt:at},$unset:{enrollmentCipher:1}}:{})},{session:s,returnDocument:'after',runValidators:true}).select('_id state attempts').lean(),
  acceptAccount:(id,sessionVersion,enroll,cipher,step,at,s)=>Admin.findOneAndUpdate({_id:id,...active,sessionVersion,...(enroll?{mfaEnabled:{$ne:true}}:{mfaEnabled:true,mfaCipher:cipher,mfaLastStep:{$lt:step}})},enroll?{$set:{mfaEnabled:true,mfaCipher:cipher,mfaLastStep:step,mfaEnabledAt:at},$inc:{sessionVersion:1,workflowFence:1}}:{$set:{mfaLastStep:step},$inc:{workflowFence:1}},{session:s,returnDocument:'after',runValidators:true}).select('_id sessionVersion').lean(),
  consume:(id,accountId,tokenHash,attempts,at,s)=>Challenge.findOneAndUpdate(pending(id,accountId,tokenHash,attempts,at),{$set:{state:'consumed',closedAt:at},$unset:{enrollmentCipher:1}},{session:s,returnDocument:'after'}).select('_id'),
  event:(d,s)=>insert(Event,d,s)
 };
}
module.exports={createMfaRepository};
