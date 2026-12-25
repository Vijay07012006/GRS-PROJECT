const Challenge=require('../model/StudentMfaChallenge'),Event=require('../model/StudentMfaEvent'),Student=require('../model/student'),LoginEvent=require('../model/StudentSecurityEvent');
const {createRepository}=require('../workflow/repository');const {studentLoginReady,createStudentEnrollmentRepository}=require('./student-enrollment-repository');const {managedFilter,fail}=require('./policy');
function createStudentMfaRepository(scoped=createRepository()){
 const enrollment=createStudentEnrollmentRepository(scoped);
 const index=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
 const filter=scope=>({_id:scope.accountId,collageId:scope.institutionId,...managedFilter,disabled:{$ne:true},verifiedEnrollmentAt:{$type:'date',$lte:new Date()}});
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('MFA_UNAVAILABLE');throw e;}}
 async function activeScope(scope,row,s){if(!row||!row.departmentId||!await enrollment.institution(scope.institutionId,s)||!await enrollment.fenceDepartment(scope.institutionId,row.departmentId,s))return null;return row;}
 const accountProjection='_id email loginKey mfaEnabled +mfaCipher mfaLastStep disabled sessionVersion departmentId';
 const pending=(scope,id,tokenHash,attempts,at)=>({_id:id,...scope,tokenHash,state:'pending',attempts,expiresAt:{$gt:at}});
 return {transaction:scoped.transaction,
  async assertReady(){if(!await studentLoginReady()||!await index(Challenge,{tokenHash:1})||!await index(Challenge,{accountId:1},{state:'pending'})||!await index(Event,{challengeId:1,kind:1}))throw Error('Student MFA storage not provisioned');},
  async startAccount(scope,key,sessionVersion,password,s){const row=await Student.findOneAndUpdate({...filter(scope),loginKey:key,email:key,sessionVersion,password},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select(accountProjection).lean();return activeScope(scope,row,s);},
  revokePending:(scope,at,s)=>Challenge.findOneAndUpdate({...scope,state:'pending'},{$set:{state:'revoked',closedAt:at},$unset:{enrollmentCipher:1}},{session:s,returnDocument:'after'}).select('_id').lean(),
  create:(d,s)=>insert(Challenge,d,s),
  findPending:(tokenHash,at,s)=>Challenge.findOne({tokenHash,state:'pending',expiresAt:{$gt:at},attempts:{$lt:5}}).select('_id institutionId accountId sessionVersion kind attempts +enrollmentCipher').session(s).lean(),
  async currentAccount(scope,sessionVersion,s){const row=await Student.findOneAndUpdate({...filter(scope),sessionVersion},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select(accountProjection).lean();return activeScope(scope,row,s);},
  failAttempt:(scope,id,tokenHash,attempts,at,s)=>Challenge.findOneAndUpdate(pending(scope,id,tokenHash,attempts,at),{$inc:{attempts:1},...(attempts===4?{$set:{state:'locked',closedAt:at},$unset:{enrollmentCipher:1}}:{})},{session:s,returnDocument:'after',runValidators:true}).select('_id state attempts').lean(),
  acceptAccount:(scope,sessionVersion,enroll,cipher,step,at,s)=>Student.findOneAndUpdate({...filter(scope),sessionVersion,...(enroll?{mfaEnabled:{$ne:true}}:{mfaEnabled:true,mfaCipher:cipher,mfaLastStep:{$lt:step}})},enroll?{$set:{mfaEnabled:true,mfaCipher:cipher,mfaLastStep:step,mfaEnabledAt:at},$inc:{sessionVersion:1,workflowFence:1}}:{$set:{mfaLastStep:step},$inc:{workflowFence:1}},{session:s,returnDocument:'after',runValidators:true}).select('_id sessionVersion').lean(),
  consume:(scope,id,tokenHash,attempts,at,s)=>Challenge.findOneAndUpdate(pending(scope,id,tokenHash,attempts,at),{$set:{state:'consumed',closedAt:at},$unset:{enrollmentCipher:1}},{session:s,returnDocument:'after'}).select('_id'),
  event:(d,s)=>insert(Event,d,s),
  loginEvent:(accountId,at,s)=>insert(LoginEvent,{accountId,kind:'login',at},s)
 };
}
module.exports={createStudentMfaRepository};
