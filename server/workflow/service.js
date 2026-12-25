const {reportQuery,reportScope,reportDTO}=require('./reporting');
const {validateEvidence,planEvidence,evidenceCount,metadata,verifyDownload}=require('./evidence');
const {caseFilter,planTransition,auditFilter,redactedEvent,PolicyError}=require('./policy');
const {deadline,slaState,notificationPreview,snapshotHours}=require('./sla');
const {parseCaseQuery,intersect,normalizeTitle}=require('./query');
const id=value=>typeof value==='string'&&/^[a-f0-9]{24}$/.test(value);
const categories=['academic','facilities','administration','technology','other'];
const fail=code=>{throw new PolicyError(code);};
function exact(body,keys){return body&&typeof body==='object'&&!Array.isArray(body)&&Object.keys(body).length===keys.length&&keys.every(k=>Object.hasOwn(body,k));}
function bounded(value,max){if(typeof value!=='string'||!value.trim()||value.length>max)fail('INVALID_INPUT');return value.trim();}
function validIds(institutionId,caseId){
 if(!id(institutionId)||(caseId!==undefined&&!id(caseId)))fail('INVALID_ID');
}
function caseDTO(row,role,detail=false){
 const dto={id:row._id,title:row.title,category:row.category,priority:row.priority,state:row.state,revision:row.revision,dueAt:row.dueAt,escalatedAt:row.escalatedAt,slaState:slaState(row),createdAt:row.createdAt,updatedAt:row.updatedAt};
 dto.slaPolicyVersion=row.slaPolicyVersion??null;dto.slaTargetHours=snapshotHours(row)[row.priority]??null;
 dto.department=row.departmentId?{id:String(row.departmentId),code:row.departmentCode,name:row.departmentName}:null;
 if(role==='Supervisor'||role==='Triage')dto.assigneeId=row.assigneeId;
 if(detail){dto.evidenceCount=evidenceCount(row);dto.description=row.description;dto.events=(row.events||[]).map(e=>({...redactedEvent(e),...(typeof e.note==='string'?{note:e.note}:{})}));dto.notificationPreview=notificationPreview(row.events?.at(-1));if(['Student','Supervisor'].includes(role))dto.feedback=row.feedback?{rating:row.feedback.rating,note:row.feedback.note,submittedAt:row.feedback.submittedAt}:null;}
 return dto;
}
function makeService(repo){
 async function scoped(auth,institutionId,write,run){
  validIds(institutionId);
  return repo.transaction(async session=>{
   const actor=await repo.checkActor(auth,institutionId,session,write);
   return run(actor,session);
  });
 }
 async function contexts(auth){return repo.transaction(async s=>({items:await repo.contexts(auth,s)}));}
 async function resolverOptions(auth,institutionId){
  return scoped(auth,institutionId,false,async(actor,s)=>{
   if(!['Triage','Supervisor'].includes(actor.role))fail('FORBIDDEN');
   return {items:await repo.resolverOptions(actor.institutionId,s)};
  });
 }
 async function report(auth,institutionId,query){
  const range=reportQuery(query);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const redacted=actor.role==='Auditor';
   const rows=await repo.report(reportScope(actor),range,redacted,s);
   return reportDTO(rows,range,redacted);
  });
 }
 async function listAudit(auth,institutionId,query){
  const {limit,before,filter}=parseCaseQuery(query,{audit:true});
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const rows=await repo.listAudit(intersect(auditFilter(actor),filter),limit+1,before,s);
   return {items:rows.slice(0,limit),nextCursor:rows.length>limit?rows[limit-1].id:null};
  });
 }
 async function context(auth,institutionId){
  return scoped(auth,institutionId,false,async actor=>({role:actor.role,institutionId:actor.institutionId,...(actor.role==='Student'&&actor.department?{department:actor.department}:{})}));
 }
 async function departments(auth,institutionId,query){
  const {limit,before}=parseCaseQuery(query,{directory:true});
  return scoped(auth,institutionId,false,async(actor,s)=>{
   if(!['Student','Triage','Resolver','Supervisor'].includes(actor.role))fail('FORBIDDEN');
   const rows=await repo.departments(actor,limit+1,before,s);
   return {items:rows.slice(0,limit).map(r=>({id:String(r._id),code:r.code,name:r.name,active:r.active})),nextCursor:rows.length>limit?String(rows[limit-1]._id):null};
  });
 }
 async function list(auth,institutionId,query){
  const {limit,before,filter}=parseCaseQuery(query);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const rows=await repo.list(intersect(caseFilter(actor),filter),limit+1,before,s);
   return {items:rows.slice(0,limit).map(r=>caseDTO(r,actor.role)),nextCursor:rows.length>limit?rows[limit-1]._id:null};
  });
 }
 async function read(auth,institutionId,caseId){
  validIds(institutionId,caseId);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const row=await repo.read(caseFilter(actor,caseId),s);
   if(!row)fail('NOT_FOUND');return caseDTO(row,actor.role,true);
  });
 }
 async function create(auth,institutionId,body){
  if(!exact(body,['title','description','category'])||!categories.includes(body.category))fail('INVALID_INPUT');
  const title=bounded(body.title,160),description=bounded(body.description,5000);
  return scoped(auth,institutionId,true,async(actor,s)=>{
   if(actor.role!=='Student'||!id(actor.departmentId)||actor.department?.id!==actor.departmentId||typeof actor.department.code!=='string'||typeof actor.department.name!=='string')fail('FORBIDDEN');
   const at=new Date(),policy=await repo.slaPolicy(actor.institutionId,s);
   const row=await repo.create({institutionId:actor.institutionId,studentId:actor.id,departmentId:actor.departmentId,departmentCode:actor.department.code,departmentName:actor.department.name,title,titleSearch:normalizeTitle(title),description,category:body.category,state:'submitted',priority:'normal',revision:0,assigneeId:null,slaPolicyVersion:policy.version,slaHours:policy.hours,slaStartedAt:at,dueAt:deadline(at,'normal',policy.hours),escalatedAt:null,feedback:null,events:[{kind:'submitted',actorId:actor.id,actorRole:actor.role,to:'submitted',revision:0,at}]},s);
   return caseDTO(row,actor.role,true);
  });
 }
 async function transition(auth,institutionId,caseId,body){
  validIds(institutionId,caseId);
  if(!exact(body,['action','expectedRevision','input'])||typeof body.action!=='string'||!Number.isSafeInteger(body.expectedRevision)||body.expectedRevision<0||!body.input||typeof body.input!=='object'||Array.isArray(body.input))fail('INVALID_INPUT');
  return scoped(auth,institutionId,true,async(actor,s)=>{
   const filter=caseFilter(actor,caseId);const row=await repo.read(filter,s);
   if(!row)fail('NOT_FOUND');if(row.revision!==body.expectedRevision)fail('CONFLICT');
   if(!Array.isArray(row.events)||row.events.length!==row.revision+1)fail('INVALID_REVISION');
   let target;
   if(['assign','reassign'].includes(body.action)){
    if(!id(body.input.assigneeId))fail('INVALID_ASSIGNEE');
    // Reject impossible actor/state/input before any resolver membership lookup.
    planTransition(actor,row,body.action,body.input,{id:body.input.assigneeId,institutionId,role:'Resolver',verified:true});
    target=await repo.resolver(body.input.assigneeId,institutionId,s);
   }
   const plan=planTransition(actor,row,body.action,body.input,target);
   const updated=await repo.transition(plan,s);
   if(!updated)fail('CONFLICT');
   // Triage loses read scope immediately after assigning; return a minimal receipt,
   // not post-transition case content which is no longer authorized.
   if(actor.role==='Triage'&&!['submitted','triaged','reopened'].includes(updated.state))return {id:updated._id,state:updated.state,revision:updated.revision};
   return caseDTO(updated,actor.role,true);
  });
 }
 async function listEvidence(auth,institutionId,caseId){
  validIds(institutionId,caseId);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const row=await repo.read(caseFilter(actor,caseId),s);if(!row)fail('NOT_FOUND');
   const rows=await repo.listEvidence(institutionId,caseId,s);
   if(rows.length!==evidenceCount(row)||rows.some((r,i)=>r.ordinal!==i+1))throw Error('Evidence count mismatch');
   return {items:rows.map(metadata)};
  });
 }
 async function addEvidence(auth,institutionId,caseId,body){
  validIds(institutionId,caseId);const payload=validateEvidence(body);
  return scoped(auth,institutionId,true,async(actor,s)=>{
   const filter=caseFilter(actor,caseId),row=await repo.read(filter,s);if(!row)fail('NOT_FOUND');
   const plan=planEvidence(actor,row,payload),updated=await repo.addEvidence({...filter,state:row.state,revision:row.revision},plan,s);
   if(!updated)fail('CONFLICT');return caseDTO(updated,actor.role,true);
  });
 }
 async function downloadEvidence(auth,institutionId,caseId,evidenceId){
  validIds(institutionId,caseId);if(!id(evidenceId))fail('INVALID_ID');
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const row=await repo.read(caseFilter(actor,caseId),s);if(!row)fail('NOT_FOUND');
   const attachment=await repo.readEvidence(institutionId,caseId,evidenceId,s);if(!attachment)fail('NOT_FOUND');
   return verifyDownload(attachment);
  });
 }
 async function audit(auth,institutionId,caseId){
  validIds(institutionId,caseId);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const row=await repo.audit(auditFilter(actor,caseId),s);
   if(!row)fail('NOT_FOUND');return {id:row.id,revision:row.revision,events:(row.events||[]).map(redactedEvent)};
  });
 }
 return {contexts,context,departments,resolverOptions,report,listAudit,list,read,create,transition,listEvidence,addEvidence,downloadEvidence,audit};
}
module.exports={makeService};
