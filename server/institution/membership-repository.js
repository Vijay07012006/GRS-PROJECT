const Owner=require('../model/InstitutionOwner'),Invite=require('../model/StaffInvitation'),Event=require('../model/MembershipEvent'),Membership=require('../model/WorkflowMembership'),Admin=require('../model/Admin'),College=require('../model/collage');
const {createRepository}=require('../workflow/repository');
const {staffRoles,fail}=require('./membership-policy');
const {managedFilter}=require('../identity/policy');
const {staffLoginReady}=require('../identity/repository');
const active={disabled:{$ne:true}},validDate=()=>({$type:'date',$lte:new Date()}),versionMatch=v=>v===0?{$or:[{sessionVersion:0},{sessionVersion:{$exists:false}}]}:{sessionVersion:v};
function createMembershipRepository(scoped=createRepository()){
 const indexes=async(model,key,partial=null)=>{const rows=await model.collection.indexes();return rows.some(x=>x.unique===true&&!x.sparse&&JSON.stringify(x.key)===JSON.stringify(key)&&JSON.stringify(x.partialFilterExpression??null)===JSON.stringify(partial));};
 const page=(institutionId,before)=>({institutionId,...(before?{_id:{$lt:before}}:{})});
 async function owner(org,adminId,s,write){const f={institutionId:org,adminId,active:true,verifiedAt:validDate()};return write?Owner.findOneAndUpdate(f,{$inc:{fence:1}},{session:s,returnDocument:'after'}).select('_id'):Owner.exists(f).session(s);}
 async function insert(model,data,s,errorCode='CONFLICT'){try{const [row]=await model.create([data],{session:s});return row.toObject();}catch(e){if(e?.code===11000)fail(errorCode);throw e;}}
 return {
  transaction:scoped.transaction,checkActor:scoped.checkActor,owner,
  async assertReady(){if(!await staffLoginReady()||!await indexes(Owner,{institutionId:1})||!await indexes(Invite,{tokenHash:1})||!await indexes(Invite,{institutionId:1,targetAdminId:1},{state:'pending'})||!await indexes(Event,{institutionId:1,subjectId:1,kind:1})||!await indexes(Membership,{institutionId:1,adminId:1}))throw Error('Membership storage is not provisioned');},
  targetAccount:(id,s)=>Admin.findOneAndUpdate({_id:id,...active,...managedFilter},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id'),
  authenticatedAccount:(a,s)=>Admin.findOneAndUpdate({_id:a.id,...active,...managedFilter,...versionMatch(a.sessionVersion)},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id'),
  membership:(org,id,s)=>Membership.exists({institutionId:org,adminId:id}).session(s),
  async currentIssuer(org,id,s){
   if(!await College.exists({_id:org}).session(s)||!await Admin.findOneAndUpdate({_id:id,...active,...managedFilter},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id'))return false;
   if(!await Membership.findOneAndUpdate({institutionId:org,adminId:id,role:'InstitutionAdmin',active:true,verifiedAt:validDate()},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id'))return false;
   return Boolean(await owner(org,id,s,true));
  },
  listInvites:(org,limit,before,s)=>Invite.find(page(org,before)).select('_id targetAdminId role state expiresAt createdAt').sort({_id:-1}).limit(limit).session(s).lean(),
  listEvents:(org,limit,before,s)=>Event.find(page(org,before)).select('_id subjectId kind role at').sort({_id:-1}).limit(limit).session(s).lean(),
  expirePending:(org,target,at,s)=>Invite.findOneAndUpdate({institutionId:org,targetAdminId:target,state:'pending',expiresAt:{$lte:at}},{$set:{state:'expired',closedAt:at}},{session:s,returnDocument:'after'}).select('_id role').lean(),
  createInvite:(data,s)=>insert(Invite,data,s,'INVITE_UNAVAILABLE'),
  findInvite:(digest,target,at,s)=>Invite.findOne({tokenHash:digest,targetAdminId:target,state:'pending',expiresAt:{$gt:at}}).select('_id institutionId targetAdminId issuerAdminId role').session(s).lean(),
  consume:(id,org,digest,target,at,s)=>Invite.findOneAndUpdate({_id:id,institutionId:org,tokenHash:digest,targetAdminId:target,state:'pending',expiresAt:{$gt:at}},{$set:{state:'accepted',closedAt:at}},{session:s,returnDocument:'after'}).select('_id'),
  createMembership:(data,s)=>insert(Membership,data,s,'INVITE_UNAVAILABLE'),
  revokeInvite:(org,id,at,s)=>Invite.findOneAndUpdate({_id:id,institutionId:org,state:'pending'},{$set:{state:'revoked',closedAt:at}},{session:s,returnDocument:'after'}).select('_id targetAdminId role state expiresAt createdAt').lean(),
  // Operational grants only; never the owner's own grant or any InstitutionAdmin.
  revokeMembership:(org,id,actor,s)=>Membership.findOneAndUpdate({_id:id,institutionId:org,adminId:{$ne:actor},role:{$in:staffRoles},active:true},{$set:{active:false},$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id adminId role active').lean(),
  event:(data,s)=>insert(Event,data,s)
 };
}
module.exports={createMembershipRepository};
