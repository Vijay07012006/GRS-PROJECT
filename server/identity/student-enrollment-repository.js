const Student=require('../model/student'),Unit=require('../model/InstitutionUnit'),College=require('../model/collage'),Event=require('../model/IdentityProvisionEvent');const {createRepository}=require('../workflow/repository');const {fail,managedFilter}=require('./policy');
const exactIndex=async(model,key,partial=null)=>{const indexes=await model.collection.indexes();return indexes.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
const studentLoginReady=()=>exactIndex(Student,{loginKey:1},{loginKey:{$type:'string'}});
function createStudentEnrollmentRepository(scoped=createRepository()){
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('CONFLICT');throw e;}}
 return {transaction:scoped.transaction,async assertReady(){if(!await studentLoginReady()||!await exactIndex(Unit,{institutionId:1,kind:1,code:1})||!await exactIndex(Event,{kind:1,subjectId:1,institutionId:1}))throw Error('Student enrollment storage not provisioned');},institution:(id,s)=>College.exists({_id:id}).session(s),
  // Touch both the department and its parent. Archival and enrollment cannot
  // concurrently produce a verified enrollment in an inactive unit.
  async fenceDepartment(org,id,s){const row=await Unit.findOneAndUpdate({_id:id,institutionId:org,kind:'department',active:true},{$inc:{childFence:1}},{session:s,returnDocument:'after'}).select('_id parentCampusId').lean();if(!row?.parentCampusId)return false;return Boolean(await Unit.findOneAndUpdate({_id:row.parentCampusId,institutionId:org,kind:'campus',active:true},{$inc:{childFence:1}},{session:s,returnDocument:'after'}).select('_id'));},
  accountByKey:(key,s)=>Student.findOne({loginKey:key}).select('_id email loginKey name collageId departmentId verifiedEnrollmentAt disabled').session(s).lean(),
  legacyConflict:(key,s)=>Student.exists({loginKey:{$ne:key},email:new RegExp('^'+key.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$','i')}).session(s),
  createAccount:(d,s)=>insert(Student,d,s),
  revoke:(org,id,s)=>Student.findOneAndUpdate({_id:id,collageId:org,...managedFilter,loginKey:{$type:'string',$regex:/\.invalid$/},disabled:{$ne:true},verifiedEnrollmentAt:{$type:'date',$lte:new Date()}},{$set:{disabled:true,verifiedEnrollmentAt:null},$inc:{sessionVersion:1,workflowFence:1}},{session:s,returnDocument:'after'}).select('_id').lean(),
  event:(d,s)=>insert(Event,d,s)
 };
}
module.exports={createStudentEnrollmentRepository,studentLoginReady};
