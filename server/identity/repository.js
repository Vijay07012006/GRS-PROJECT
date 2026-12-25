const Admin=require('../model/Admin'),College=require('../model/collage'),Owner=require('../model/InstitutionOwner'),Membership=require('../model/WorkflowMembership'),Event=require('../model/IdentityProvisionEvent');
const {createRepository}=require('../workflow/repository');const {fail,managedFilter}=require('./policy');
const exactIndex=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
const staffLoginReady=()=>exactIndex(Admin,{loginKey:1},{loginKey:{$type:'string'}});
function createIdentityRepository(scoped=createRepository()){
 async function insert(model,data,s){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail('CONFLICT');throw e;}}
 return {
  transaction:scoped.transaction,
  async assertReady(){if(!await staffLoginReady()||!await exactIndex(College,{code:1})||!await exactIndex(Owner,{institutionId:1})||!await exactIndex(Membership,{institutionId:1,adminId:1})||!await exactIndex(Event,{kind:1,subjectId:1,institutionId:1}))throw Error('Identity storage not provisioned');},
  institutionByCode:(code,s)=>College.findOne({code}).select('_id name code').session(s).lean(),institution:(id,s)=>College.exists({_id:id}).session(s),createInstitution:(d,s)=>insert(College,d,s),
  accountByKey:(key,s)=>Admin.findOne({loginKey:key}).select('_id email loginKey disabled').session(s).lean(),
  legacyConflict:(key,s)=>Admin.exists({loginKey:{$ne:key},email:new RegExp('^'+key.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$','i')}).session(s),
  createAccount:(d,s)=>insert(Admin,d,s),
  currentAccount:(id,s)=>Admin.findOneAndUpdate({_id:id,...managedFilter,disabled:{$ne:true}},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id loginKey email disabled').lean(),
  owner:(org,s)=>Owner.findOne({institutionId:org}).session(s).lean(),
  membership:(org,admin,s)=>Membership.findOne({institutionId:org,adminId:admin}).session(s).lean(),
  createOwner:(data,s)=>insert(Owner,data,s),createMembership:(data,s)=>insert(Membership,data,s),event:(d,s)=>insert(Event,d,s)
 };
}
module.exports={createIdentityRepository,staffLoginReady};
