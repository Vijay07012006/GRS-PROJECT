const Recovery=require('../model/StaffRecovery'),Event=require('../model/RecoveryEvent'),Admin=require('../model/Admin');const {createRepository}=require('../workflow/repository');const {staffLoginReady}=require('./repository');const {managedFilter,fail}=require('./policy');
function createRecoveryRepository(scoped=createRepository()){
 const index=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('RECOVERY_UNAVAILABLE');throw e;}}
 return {
  transaction:scoped.transaction,
  async assertReady(){if(!await staffLoginReady()||!await index(Recovery,{tokenHash:1})||!await index(Recovery,{accountId:1},{state:'pending'})||!await index(Event,{requestId:1,kind:1}))throw Error('Recovery storage not provisioned');},
  currentAccount:(id,s)=>Admin.findOneAndUpdate({_id:id,...managedFilter,disabled:{$ne:true}},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id email loginKey disabled sessionVersion').lean(),
  expirePending:(accountId,at,s)=>Recovery.findOneAndUpdate({accountId,state:'pending',expiresAt:{$lte:at}},{$set:{state:'expired',closedAt:at}},{session:s,returnDocument:'after'}).select('_id').lean(),
  create:(d,s)=>insert(Recovery,d,s),
  findPending:(tokenHash,at,s)=>Recovery.findOne({tokenHash,state:'pending',expiresAt:{$gt:at}}).select('_id accountId issuedSessionVersion').session(s).lean(),
  changePassword:(accountId,key,sessionVersion,passwordHash,s)=>Admin.findOneAndUpdate({_id:accountId,loginKey:key,email:key,disabled:{$ne:true},sessionVersion},{$set:{password:passwordHash},$inc:{sessionVersion:1,workflowFence:1}},{session:s,returnDocument:'after',runValidators:true}).select('_id'),
  consume:(id,accountId,tokenHash,at,s)=>Recovery.findOneAndUpdate({_id:id,accountId,tokenHash,state:'pending',expiresAt:{$gt:at}},{$set:{state:'consumed',closedAt:at}},{session:s,returnDocument:'after'}).select('_id'),
  revoke:(accountId,id,at,s)=>Recovery.findOneAndUpdate({_id:id,accountId,state:'pending'},{$set:{state:'revoked',closedAt:at}},{session:s,returnDocument:'after'}).select('_id accountId').lean(),
  event:(d,s)=>insert(Event,d,s)
 };
}
module.exports={createRecoveryRepository};
