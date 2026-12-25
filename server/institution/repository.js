const Unit=require('../model/InstitutionUnit');
const Event=require('../model/InstitutionEvent');
const Membership=require('../model/WorkflowMembership');
const Student=require('../model/student');
const {createRepository}=require('../workflow/repository');
const {PolicyError}=require('../workflow/policy');
function createInstitutionRepository(scoped=createRepository()){
 const uniqueIndex=async(model,expected)=>{const indexes=await model.collection.indexes();return indexes.some(x=>x.unique===true&&!x.partialFilterExpression&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(expected));};
 const page=(institutionId,before)=>({institutionId,...(before?{_id:{$lt:before}}:{})});
 return {
  transaction:scoped.transaction,checkActor:scoped.checkActor,
  async assertReady(){if(!await uniqueIndex(Unit,{institutionId:1,kind:1,code:1})||!await uniqueIndex(Event,{institutionId:1,unitId:1,revision:1}))throw Error('Institution storage is not provisioned');},
  units:(org,limit,before,s)=>Unit.find(page(org,before)).select('_id kind code name parentCampusId active revision updatedAt').sort({_id:-1}).limit(limit).session(s).lean(),
  memberships:(org,limit,before,s)=>Membership.find(page(org,before)).select('_id adminId role active verifiedAt').sort({_id:-1}).limit(limit).session(s).lean(),
  events:(org,limit,before,s)=>Event.find(page(org,before)).select('_id unitId kind revision at').sort({_id:-1}).limit(limit).session(s).lean(),
  unit:(org,id,s)=>Unit.findOne({institutionId:org,_id:id}).session(s).lean(),
  // Parent and archival updates touch the same document in a transaction.
  // A racing department creation must retry after a campus is archived.
  fenceCampus:(org,id,s)=>Unit.findOneAndUpdate({institutionId:org,_id:id,kind:'campus',active:true},{$inc:{childFence:1}},{session:s,returnDocument:'after'}).select('_id'),
  activeEnrollments:(org,id,s)=>Student.exists({collageId:org,departmentId:id,loginKey:{$type:'string'},disabled:{$ne:true},verifiedEnrollmentAt:{$type:'date',$lte:new Date()}}).session(s),
  activeChildren:(org,id,s)=>Unit.exists({institutionId:org,parentCampusId:id,kind:'department',active:true}).session(s),
  async create(data,s){try{const [row]=await Unit.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)throw new PolicyError('CONFLICT');throw e;}},
  change:(org,id,revision,patch,s)=>Unit.findOneAndUpdate({institutionId:org,_id:id,active:true,revision},{$set:patch,$inc:{revision:1}},{session:s,returnDocument:'after',runValidators:true}).lean(),
  async event(data,s){await Event.create([data],{session:s});}
 };
}
module.exports={createInstitutionRepository};
