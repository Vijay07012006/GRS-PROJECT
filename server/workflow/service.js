const {caseFilter,planTransition,auditFilter,redactedEvent,PolicyError}=require('./policy');
const {deadline,slaState,notificationPreview}=require('./sla');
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
 if(role==='Supervisor'||role==='Triage')dto.assigneeId=row.assigneeId;
 if(detail){dto.description=row.description;dto.events=(row.events||[]).map(e=>({...redactedEvent(e),...(typeof e.note==='string'?{note:e.note}:{})}));dto.notificationPreview=notificationPreview(row.events?.at(-1));if(['Student','Supervisor'].includes(role))dto.feedback=row.feedback?{rating:row.feedback.rating,note:row.feedback.note,submittedAt:row.feedback.submittedAt}:null;}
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
 function pagination(query){
  if(Object.keys(query).some(k=>!['limit','before'].includes(k)))fail('INVALID_INPUT');
  const limit=query.limit===undefined?20:typeof query.limit==='string'&&/^\d{1,2}$/.test(query.limit)?Number(query.limit):NaN;
  if(!Number.isSafeInteger(limit)||limit<1||limit>50||(query.before!==undefined&&!id(query.before)))fail('INVALID_INPUT');
  return limit;
 }
 async function listAudit(auth,institutionId,query){
  const limit=pagination(query);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const rows=await repo.listAudit(auditFilter(actor),limit+1,query.before,s);
   return {items:rows.slice(0,limit),nextCursor:rows.length>limit?rows[limit-1].id:null};
  });
 }
 async function context(auth,institutionId){
  return scoped(auth,institutionId,false,async actor=>({role:actor.role,institutionId:actor.institutionId}));
 }
 async function list(auth,institutionId,query){
  const limit=pagination(query);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const rows=await repo.list(caseFilter(actor),limit+1,query.before,s);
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
   if(actor.role!=='Student')fail('FORBIDDEN');
   const at=new Date();
   const row=await repo.create({institutionId:actor.institutionId,studentId:actor.id,title,description,category:body.category,state:'submitted',priority:'normal',revision:0,assigneeId:null,slaStartedAt:at,dueAt:deadline(at,'normal'),escalatedAt:null,feedback:null,events:[{kind:'submitted',actorId:actor.id,actorRole:actor.role,to:'submitted',revision:0,at}]},s);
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
 async function audit(auth,institutionId,caseId){
  validIds(institutionId,caseId);
  return scoped(auth,institutionId,false,async(actor,s)=>{
   const row=await repo.audit(auditFilter(actor,caseId),s);
   if(!row)fail('NOT_FOUND');return {id:row.id,revision:row.revision,events:(row.events||[]).map(redactedEvent)};
  });
 }
 return {contexts,context,resolverOptions,listAudit,list,read,create,transition,audit};
}
module.exports={makeService};
