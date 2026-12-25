const mongoose=require('mongoose');
const Admin=require('../model/Admin');
const Student=require('../model/student');
const College=require('../model/collage');
const Unit=require('../model/InstitutionUnit');
const Membership=require('../model/WorkflowMembership');
const Case=require('../model/WorkflowCase');
const Evidence=require('../model/CaseEvidence');
const {reportPipeline}=require('./reporting');
const {MAX_EVIDENCE}=require('./evidence');
const {PolicyError,roles}=require('./policy');
const {managedFilter}=require('../identity/policy');
const {currentPolicy}=require('../institution/sla-policy-repository');
const now=()=>new Date();
const active={disabled:{$ne:true}};
const sessionMatch=version=>version===0?{$or:[{sessionVersion:0},{sessionVersion:{$exists:false}}]}:{sessionVersion:version};
const validDate=value=>value instanceof Date&&Number.isFinite(value.valueOf())&&value<=now();
const norm=row=>({...row,_id:String(row._id),institutionId:String(row.institutionId),studentId:String(row.studentId),assigneeId:row.assigneeId?String(row.assigneeId):null});
function deny(code='FORBIDDEN'){throw new PolicyError(code);}
function createRepository(models={Admin,Student,College,Membership,Case,Unit,Evidence},connection=mongoose.connection){
 async function transaction(work){
  const session=await connection.startSession();
  try{
   let result;
   await session.withTransaction(async()=>{result=await work(session);},{readConcern:{level:'snapshot'},writeConcern:{w:'majority'},readPreference:'primary',maxCommitTimeMS:5000});
   return result;
  }finally{await session.endSession();}
 }
 async function activeDepartment(institutionId,departmentId,s){
  if(!departmentId)return null;const department=await models.Unit.findOne({_id:departmentId,institutionId,kind:'department',active:true}).select('_id parentCampusId code name').session(s).lean();
  if(!department?.parentCampusId||!await models.Unit.exists({_id:department.parentCampusId,institutionId,kind:'campus',active:true}).session(s))return null;
  return {id:String(department._id),code:department.code,name:department.name};
 }
 async function checkActor(auth,institutionId,session,write=false){
  if(!auth||!['Student','Admin'].includes(auth.role)||!Number.isSafeInteger(auth.sessionVersion)||auth.sessionVersion<0)deny();
  const college=await models.College.exists({_id:institutionId}).session(session);
  if(!college)deny();
  if(auth.role==='Student'){
   const filter={_id:auth.id,collageId:institutionId,...active,...managedFilter,...sessionMatch(auth.sessionVersion),verifiedEnrollmentAt:{$type:'date',$lte:now()}};
   const row=write?await models.Student.findOneAndUpdate(filter,{$inc:{workflowFence:1}},{session,returnDocument:"after"}).select('_id verifiedEnrollmentAt departmentId'):await models.Student.findOne(filter).select('_id verifiedEnrollmentAt departmentId').session(session).lean();
   if(!row||!validDate(row.verifiedEnrollmentAt))deny();const department=await activeDepartment(institutionId,row.departmentId,session);if(!department)deny();
   return {id:auth.id,institutionId,departmentId:department.id,department,role:'Student',verified:true};
  }
  const accountFilter={_id:auth.id,...active,...sessionMatch(auth.sessionVersion),...(auth.role==='Admin'?managedFilter:{})};
  const account=write?await models.Admin.findOneAndUpdate(accountFilter,{$inc:{workflowFence:1}},{session,returnDocument:"after"}).select('_id'):await models.Admin.findOne(accountFilter).select('_id').session(session).lean();
  if(!account)deny();
  const membershipFilter={adminId:auth.id,institutionId,active:true,verifiedAt:{$type:'date',$lte:now()}};
  const membership=write?await models.Membership.findOneAndUpdate(membershipFilter,{$inc:{workflowFence:1}},{session,returnDocument:"after"}):await models.Membership.findOne(membershipFilter).session(session).lean();
  if(!membership||!validDate(membership.verifiedAt)||!roles.includes(membership.role)||membership.role==='Student')deny();
  return {id:auth.id,institutionId,role:membership.role,verified:true};
 }
 async function contexts(auth,session){
  if(!auth||!['Student','Admin'].includes(auth.role)||!Number.isSafeInteger(auth.sessionVersion)||auth.sessionVersion<0)deny();
  const accountFilter={_id:auth.id,...active,...sessionMatch(auth.sessionVersion),...(auth.role==='Admin'?managedFilter:{})};
  if(auth.role==='Student'){
   const row=await models.Student.findOne({...accountFilter,...managedFilter,verifiedEnrollmentAt:{$type:'date',$lte:now()}}).select('collageId verifiedEnrollmentAt departmentId').session(session).lean();
   if(!row||!row.collageId||!validDate(row.verifiedEnrollmentAt)||!await activeDepartment(String(row.collageId),row.departmentId,session))return [];
   const college=await models.College.findOne({_id:row.collageId}).select('name').session(session).lean();
   return college?[{institutionId:String(college._id),name:college.name,role:'Student'}]:[];
  }
  if(!await models.Admin.findOne(accountFilter).select('_id').session(session).lean())deny();
  const memberships=await models.Membership.find({adminId:auth.id,active:true,verifiedAt:{$type:'date',$lte:now()}}).select('institutionId role verifiedAt').sort({institutionId:1}).limit(25).session(session).lean();
  const valid=memberships.filter(m=>validDate(m.verifiedAt)&&m.institutionId&&roles.includes(m.role)&&m.role!=='Student');
  const colleges=await models.College.find({_id:{$in:valid.map(m=>m.institutionId)}}).select('name').session(session).lean();
  const names=new Map(colleges.map(row=>[String(row._id),row.name]));
  return valid.filter(m=>names.has(String(m.institutionId))).map(m=>({institutionId:String(m.institutionId),name:names.get(String(m.institutionId)),role:m.role}));
 }
 async function departments(actor,limit,before,session){
  if(actor.role==='Student')return actor.department&&(!before||actor.department.id<before)?[{_id:actor.department.id,code:actor.department.code,name:actor.department.name,active:true}]:[];
  const filter={institutionId:actor.institutionId,kind:'department',...(before?{_id:{$lt:before}}:{})};
  return models.Unit.find(filter).select('_id code name active').sort({_id:-1}).limit(limit).maxTimeMS(2500).session(session).lean();
 }
 async function resolverOptions(institutionId,session){
  const memberships=await models.Membership.find({institutionId,role:'Resolver',active:true,verifiedAt:{$type:'date',$lte:now()}}).select('adminId verifiedAt').sort({adminId:1}).limit(50).session(session).lean();
  const ids=memberships.filter(m=>validDate(m.verifiedAt)&&m.adminId).map(m=>m.adminId);
  const accounts=await models.Admin.find({_id:{$in:ids},...active,...managedFilter}).select('_id').session(session).lean();
  return accounts.map(a=>({id:String(a._id),label:'Resolution officer · '+String(a._id).slice(-6).toUpperCase()}));
 }
 async function report(scope,range,redacted,session){
  return models.Case.aggregate(reportPipeline(scope,range,redacted)).session(session).option({maxTimeMS:2500,allowDiskUse:false});
 }
 async function listAudit(filter,limit,before,session){
  if(before)filter={...filter,_id:{$lt:before}};
  const rows=await models.Case.find(filter).select('_id state revision updatedAt').sort({_id:-1}).limit(limit).maxTimeMS(2500).session(session).lean();
  return rows.map(row=>({id:String(row._id),state:row.state,revision:row.revision,updatedAt:row.updatedAt}));
 }
 async function resolver(id,institutionId,session){
  // Both rows are touched transactionally. Concurrent membership/account
  // revocation conflicts with the assignment and forces a re-evaluation.
  const account=await models.Admin.findOneAndUpdate({_id:id,...active,...managedFilter},{$inc:{workflowFence:1}},{session,returnDocument:"after"}).select('_id');
  const membership=await models.Membership.findOneAndUpdate({adminId:id,institutionId,role:'Resolver',active:true,verifiedAt:{$type:'date',$lte:now()}},{$inc:{workflowFence:1}},{session,returnDocument:"after"});
  if(!account||!membership||!validDate(membership.verifiedAt))deny('INVALID_ASSIGNEE');
  return {id,institutionId,role:'Resolver',verified:true};
 }
 async function list(filter,limit,before,session){
  if(before)filter={...filter,_id:{$lt:before}};
  const rows=await models.Case.find(filter).select('_id institutionId studentId assigneeId title category priority state revision departmentId departmentCode departmentName slaPolicyVersion slaHours slaStartedAt dueAt escalatedAt createdAt updatedAt').sort({_id:-1}).limit(limit).maxTimeMS(2500).session(session).lean();
  return rows.map(norm);
 }
 async function read(filter,session){
  const row=await models.Case.findOne(filter).session(session).lean();return row?norm(row):null;
 }
 async function create(data,session){
  const [row]=await models.Case.create([data],{session});return norm(row.toObject());
 }
 async function transition(plan,session){
  const eventIndex=plan.event.revision;
  const filter={...plan.filter,['events.'+(eventIndex-1)]:{$exists:true},['events.'+eventIndex]:{$exists:false}};
  const row=await models.Case.findOneAndUpdate(filter,{$set:plan.patch,$inc:{revision:1},$push:{events:{...plan.event,at:now()}}},{returnDocument:"after",runValidators:true,session}).lean();
  return row?norm(row):null;
 }
 async function evidenceReady(){
  const indexes=await models.Evidence.collection.indexes();
  if(!indexes.some(x=>x.unique===true&&!x.sparse&&!x.partialFilterExpression&&JSON.stringify(x.key)===JSON.stringify({institutionId:1,caseId:1,ordinal:1})))throw Error('Evidence storage not provisioned');
 }
 async function listEvidence(institutionId,caseId,session){
  await evidenceReady();
  return models.Evidence.find({institutionId,caseId}).select('_id ordinal filename byteLength createdAt').sort({ordinal:1}).limit(MAX_EVIDENCE+1).maxTimeMS(2500).session(session).lean();
 }
 async function readEvidence(institutionId,caseId,evidenceId,session){
  await evidenceReady();
  return models.Evidence.findOne({institutionId,caseId,_id:evidenceId}).select('filename byteLength +text +sha256').session(session).lean();
 }
 async function addEvidence(filter,plan,session){
  await evidenceReady();
  const rows=await listEvidence(plan.data.institutionId,plan.data.caseId,session);
  if(rows.length!==plan.count||rows.some((r,i)=>r.ordinal!==i+1))throw Error('Evidence count mismatch');
  const n=plan.event.revision;
  const guard={...filter,['events.'+(n-1)]:{$exists:true},['events.'+n]:{$exists:false},...(plan.count===0?{$or:[{evidenceCount:0},{evidenceCount:{$exists:false}}]}:{evidenceCount:plan.count})};
  const row=await models.Case.findOneAndUpdate(guard,{$inc:{revision:1,evidenceCount:1},$push:{events:{...plan.event,at:now()}}},{returnDocument:'after',runValidators:true,session}).lean();
  if(!row)return null;
  try{await models.Evidence.create([plan.data],{session});}catch(e){if(e?.code===11000)deny('CONFLICT');throw e;}
  return norm(row);
 }
 async function audit(filter,session){
  const row=await models.Case.findOne(filter).select('_id revision events.kind events.actorRole events.from events.to events.revision events.at').session(session).lean();
  return row?{id:String(row._id),revision:row.revision,events:row.events}:null;
 }
 return {transaction,checkActor,contexts,slaPolicy:currentPolicy,departments,resolverOptions,report,listAudit,resolver,list,read,create,transition,listEvidence,readEvidence,addEvidence,audit};
}
module.exports={createRepository};
