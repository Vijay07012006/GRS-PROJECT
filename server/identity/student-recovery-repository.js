const Recovery=require('../model/StudentRecovery'),Event=require('../model/StudentRecoveryEvent'),Student=require('../model/student');
const {createRepository}=require('../workflow/repository');
const {studentLoginReady,createStudentEnrollmentRepository}=require('./student-enrollment-repository');
const {managedFilter,fail}=require('./policy');
function createStudentRecoveryRepository(scoped=createRepository()){
 const enrollment=createStudentEnrollmentRepository(scoped);
 const index=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
 const filter=scope=>({_id:scope.accountId,collageId:scope.institutionId,...managedFilter,disabled:{$ne:true},verifiedEnrollmentAt:{$type:'date',$lte:new Date()}});
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('RECOVERY_UNAVAILABLE');throw e;}}
 async function activeScope(scope,row,s){
  if(!row||!row.departmentId||!await enrollment.institution(scope.institutionId,s)||!await enrollment.fenceDepartment(scope.institutionId,row.departmentId,s))fail('RECOVERY_UNAVAILABLE');
 }
 return {transaction:scoped.transaction,
  async assertReady(){if(!await studentLoginReady()||!await index(Recovery,{tokenHash:1})||!await index(Recovery,{accountId:1},{state:'pending'})||!await index(Event,{requestId:1,kind:1}))throw Error('Student recovery storage not provisioned');},
  async currentAccount(scope,s){const row=await Student.findOneAndUpdate(filter(scope),{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id email loginKey disabled sessionVersion departmentId').lean();await activeScope(scope,row,s);return row;},
  expirePending:(scope,at,s)=>Recovery.findOneAndUpdate({...scope,state:'pending',expiresAt:{$lte:at}},{$set:{state:'expired',closedAt:at}},{session:s,returnDocument:'after'}).select('_id').lean(),
  create:(d,s)=>insert(Recovery,d,s),
  findPending:(tokenHash,at,s)=>Recovery.findOne({tokenHash,state:'pending',expiresAt:{$gt:at}}).select('_id institutionId accountId issuedSessionVersion').session(s).lean(),
  async changePassword(scope,key,sessionVersion,passwordHash,s){
   // Fence the same student row and active enrollment/department. Concurrent
   // revocation or archival conflicts, so the transaction re-evaluates them.
   const row=await Student.findOneAndUpdate({...filter(scope),loginKey:key,email:key,sessionVersion},{$set:{password:passwordHash},$inc:{sessionVersion:1,workflowFence:1}},{session:s,returnDocument:'after',runValidators:true}).select('_id departmentId').lean();
   await activeScope(scope,row,s);return row;
  },
  consume:(scope,id,tokenHash,at,s)=>Recovery.findOneAndUpdate({_id:id,...scope,tokenHash,state:'pending',expiresAt:{$gt:at}},{$set:{state:'consumed',closedAt:at}},{session:s,returnDocument:'after'}).select('_id'),
  revoke:(scope,id,at,s)=>Recovery.findOneAndUpdate({_id:id,...scope,state:'pending'},{$set:{state:'revoked',closedAt:at}},{session:s,returnDocument:'after'}).select('_id'),
  event:(d,s)=>insert(Event,d,s)
 };
}
module.exports={createStudentRecoveryRepository};
