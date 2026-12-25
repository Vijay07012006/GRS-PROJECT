const {PolicyError}=require('../workflow/policy');
const id=v=>typeof v==='string'&&/^[a-f0-9]{24}$/.test(v);
const fail=code=>{throw new PolicyError(code);};
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
const name=v=>{if(typeof v!=='string'||!v.trim()||v.length>100||/[\u0000-\u001f\u007f]/u.test(v))fail('INVALID_INPUT');return v.trim();};
const unitDTO=row=>({id:String(row._id),kind:row.kind,code:row.code,name:row.name,parentCampusId:row.parentCampusId?String(row.parentCampusId):null,active:row.active,revision:row.revision,updatedAt:row.updatedAt});
const eventDTO=row=>({id:String(row._id),unitId:String(row.unitId),kind:row.kind,revision:row.revision,at:row.at});
const membershipDTO=row=>({id:String(row._id),accountId:String(row.adminId),role:row.role,active:row.active,verifiedAt:row.verifiedAt});
function pagination(query){
 if(!query||Object.keys(query).some(k=>!['limit','before'].includes(k)))fail('INVALID_INPUT');
 const limit=query.limit===undefined?50:typeof query.limit==='string'&&/^\d{1,2}$/.test(query.limit)?Number(query.limit):NaN;
 if(!Number.isSafeInteger(limit)||limit<1||limit>50||(query.before!==undefined&&!id(query.before)))fail('INVALID_INPUT');return {limit,before:query.before};
}
const page=(rows,limit,dto)=>({items:rows.slice(0,limit).map(dto),nextCursor:rows.length>limit?String(rows[limit-1]._id):null});
function createInstitutionService(repo){
 async function scoped(auth,institutionId,write,run,allowAudit=false){
  if(!id(institutionId))fail('INVALID_ID');
  return repo.transaction(async s=>{
   const a=await repo.checkActor(auth,institutionId,s,write);
   if(a.role!=='InstitutionAdmin'&&!(allowAudit&&a.role==='Auditor'))fail('FORBIDDEN');
   if(a.institutionId!==institutionId||a.verified!==true)fail('FORBIDDEN');
   await repo.assertReady();
   return run(a,s);
  });
 }
 async function units(auth,org,query){const {limit,before}=pagination(query);return scoped(auth,org,false,async(a,s)=>page(await repo.units(a.institutionId,limit+1,before,s),limit,unitDTO));}
 async function memberships(auth,org,query){const {limit,before}=pagination(query);return scoped(auth,org,false,async(a,s)=>page(await repo.memberships(a.institutionId,limit+1,before,s),limit,membershipDTO));}
 async function events(auth,org,query){const {limit,before}=pagination(query);return scoped(auth,org,false,async(a,s)=>page(await repo.events(a.institutionId,limit+1,before,s),limit,eventDTO),true);}
 async function create(auth,org,body){
  if(!exact(body,['kind','code','name','parentCampusId'])||!['campus','department'].includes(body.kind)||typeof body.code!=='string'||!/^[A-Z0-9][A-Z0-9-]{1,31}$/.test(body.code)||(body.kind==='campus'?body.parentCampusId!==null:!id(body.parentCampusId)))fail('INVALID_INPUT');
  const label=name(body.name);
  return scoped(auth,org,true,async(a,s)=>{
   if(body.kind==='department'&&!await repo.fenceCampus(a.institutionId,body.parentCampusId,s))fail('INVALID_PARENT');
   const row=await repo.create({institutionId:a.institutionId,kind:body.kind,code:body.code,name:label,parentCampusId:body.parentCampusId,active:true,revision:0},s);
   await repo.event({institutionId:a.institutionId,unitId:row._id,actorId:a.id,kind:'created',revision:0,at:new Date()},s);
   return unitDTO(row);
  });
 }
 async function change(auth,org,unitId,body){
  if(!id(unitId))fail('INVALID_ID');
  if(!body||!Number.isSafeInteger(body.expectedRevision)||body.expectedRevision<0||(!exact(body,['action','expectedRevision','name'])&&!exact(body,['action','expectedRevision'])))fail('INVALID_INPUT');
  let patch;
  if(body.action==='rename'&&exact(body,['action','expectedRevision','name']))patch={name:name(body.name)};
  else if(body.action==='archive'&&exact(body,['action','expectedRevision']))patch={active:false};
  else fail('INVALID_INPUT');
  return scoped(auth,org,true,async(a,s)=>{
   const row=await repo.unit(a.institutionId,unitId,s);if(!row)fail('NOT_FOUND');
   if(!row.active||row.revision!==body.expectedRevision)fail('CONFLICT');
   if(body.action==='archive'&&row.kind==='campus'&&await repo.activeChildren(a.institutionId,unitId,s))fail('ACTIVE_DEPARTMENTS');
   if(body.action==='archive'&&row.kind==='department'&&await repo.activeEnrollments(a.institutionId,unitId,s))fail('ACTIVE_ENROLLMENTS');
   const next=await repo.change(a.institutionId,unitId,body.expectedRevision,patch,s);if(!next)fail('CONFLICT');
   await repo.event({institutionId:a.institutionId,unitId:next._id,actorId:a.id,kind:body.action==='rename'?'renamed':'archived',revision:next.revision,at:new Date()},s);
   return unitDTO(next);
  });
 }
 return {units,memberships,events,create,change};
}
module.exports={createInstitutionService};
