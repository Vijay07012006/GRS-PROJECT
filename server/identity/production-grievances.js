'use strict';
// Canonical pilot only: no direct DB connection, HTTP mount, legacy identity,
// provider, or client-supplied roles. Private auth core owns all capabilities.
const {id,exact,normalizeStaffEmail,syntheticKey}=require('./policy');
const {staffRoles}=require('../institution/membership-policy');
const {reviewDTO}=require('./pending-student-review-policy');
const {caseFilter,planTransition,auditFilter,redactedEvent,MAX_CASE_EVENTS,canReadCase}=require('../workflow/policy');
const {hours,deadline,slaState,snapshotHours}=require('../workflow/sla');
const integer=n=>Number.isSafeInteger(n)&&n>=0&&n<Number.MAX_SAFE_INTEGER;
const same=(a,b)=>a!=null&&b!=null&&String(a)===String(b);
const dateOK=(d,n)=>d instanceof Date&&integer(d.valueOf())&&d.valueOf()<=n;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const categories=['academic','facilities','administration','technology','other'];
// Explicit student-visible business messages: a staff proposal/return,
// reassignment or escalation note is internal; students never receive it.
const studentMessageKinds=new Set(['request_information','provide_information','approve_resolution','reject','reopen']);
const visibleEvent=(e,role)=>({...redactedEvent(e),...(typeof e.note==='string'?(role==='Student'?(studentMessageKinds.has(e.kind)?{studentMessage:e.note}:{}):{note:e.note}):{})});
const norm=r=>({...r,_id:String(r._id),institutionId:String(r.institutionId),studentId:String(r.studentId),assigneeId:r.assigneeId===null?null:String(r.assigneeId),events:r.events?.map(e=>({...e,actorId:String(e.actorId),...(e.assigneeId?{assigneeId:String(e.assigneeId)}:{})}))});
function buildGrievances({collection,registry,ready,time,txn,session,currentAccount,deny,oid,objectId}={},privateScope=null){
 if([collection,ready,time,txn,session,currentAccount,deny,oid,objectId,registry?.school,registry?.department].some(fn=>typeof fn!=='function'))throw Error('Grievance capability unavailable');
 const c=collection,fail=()=>deny('AUTH_UNAVAILABLE'),asId=v=>{if(!id(v))fail();return objectId(v);};
 const bounded=(v,max)=>{if(typeof v!=='string'||!v.trim()||v.length>max||/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(v))fail();return v.trim();};
 const stamp=now=>new Date(now);
 const realEmail=v=>typeof v==='string'&&normalizeStaffEmail(v)===v&&!syntheticKey(v);
 const dto=(r,role,now,detail=false)=>({id:String(r._id),title:r.title,category:r.category,state:r.state,priority:r.priority,revision:r.revision,departmentId:String(r.departmentId),dueAt:r.dueAt,slaState:slaState(r,stamp(now)),slaTargetHours:snapshotHours(r)[r.priority],createdAt:r.createdAt,updatedAt:r.updatedAt,
  ...(['Supervisor','Triage'].includes(role)?{assigneeId:r.assigneeId?String(r.assigneeId):null}:{}),
  ...(detail?{description:r.description,events:r.events.map(e=>visibleEvent(e,role)),...(['Student','Supervisor'].includes(role)?{feedback:r.feedback}:{} )}:{})});
 // Current source receipt and the exact active row are verified while the same
 // transaction fences every mutable authority consumed by the operation.
 async function authority(s,org,identityId,kind,now,accountSnapshot){
  await registry.school(s,org,now,true);
  const a=await c('accounts').findOneAndUpdate({_id:identityId,disabled:false,fence:{$lt:Number.MAX_SAFE_INTEGER},...(accountSnapshot?{sessionVersion:accountSnapshot.sessionVersion,emailRevision:accountSnapshot.emailRevision}:{})},{$inc:{fence:1},$set:{updatedAt:stamp(now)}},{session:s,returnDocument:'after'});
  if(!currentAccount(a,now)||!await c('credentials').findOne({identityId:a._id,active:true},{session:s,projection:{_id:1}}))fail();
  const staff=kind==='staff',name=staff?'memberships':'enrollments';
  const rel=await c(name).findOneAndUpdate({institutionId:org,identityId:a._id,active:true,revokedAt:null,verifiedAt:{$lte:stamp(now)},revision:{$lt:Number.MAX_SAFE_INTEGER},fence:{$lt:Number.MAX_SAFE_INTEGER}},{$inc:{fence:1},$set:{updatedAt:stamp(now)}},{session:s,returnDocument:'after'});
  if(!rel||!dateOK(rel.verifiedAt,now)||!integer(rel.revision))fail();
  const source=staff?await c('invites').findOne({_id:rel.sourceInvitationId,institutionId:org,state:'accepted',targetIdentityId:a._id},{session:s}):await c('pending').findOne({_id:rel.sourcePendingId,institutionId:org,state:'enrollment_activated',departmentId:rel.departmentId,identityId:a._id},{session:s});
  if(!source)fail();
  if(privateScope){
   // Recheck the independent issuer/reviewer authority and fence it in the
   // same transaction, including for an assignment target. An old receipt
   // alone never authorizes case contents after school authority is revoked.
   const record=staff?source:source.review,issuer=staff?source.issuerIdentityId:source.review?.reviewerId,grantId=staff?rel.issuerGrantId:rel.reviewAuthorityGrantId,authorityId=staff?rel.issuerMembershipId:rel.reviewerMembershipId;
   const grantRevision=staff?rel.issuerGrantRevision:record?.authorityGrantRevision,authorityRevision=staff?rel.issuerMembershipRevision:record?.reviewerMembershipRevision;
   if(!record||!issuer||!grantId||!authorityId||!integer(grantRevision)||!integer(authorityRevision)||same(issuer,a._id)||!realEmail(a.canonicalEmail)||(staff?source.targetEmail:source.email)!==a.canonicalEmail)fail();
   const issuerAccount=await c('accounts').findOneAndUpdate({_id:issuer,disabled:false,fence:{$lt:Number.MAX_SAFE_INTEGER}},{$inc:{fence:1},$set:{updatedAt:stamp(now)}},{session:s,returnDocument:'after'});
   if(!currentAccount(issuerAccount,now)||!await c('credentials').findOne({identityId:issuer,active:true},{session:s,projection:{_id:1}}))fail();
   for(const [name,ref,revision] of [['owner_grants',grantId,grantRevision],['owner_authorities',authorityId,authorityRevision]]){
    const current=await c(name).findOneAndUpdate({_id:ref,institutionId:org,identityId:issuer,active:true,revision,fence:{$lt:Number.MAX_SAFE_INTEGER},...(name==='owner_authorities'?{role:'InstitutionAdmin'}:{})},{$inc:{fence:1},$set:{updatedAt:stamp(now)}},{session:s,returnDocument:'after'});
    if(!current||!dateOK(current.verifiedAt,now))fail();
   }
   if(staff){if(source.verifiedEmailRevision!==a.emailRevision||source.emailProofPurpose!=='staff-invite-email-verification'||!dateOK(source.emailProofConsumedAt,now))fail();}
   else{if(source.emailRevision!==a.emailRevision||record.decision!=='approve'||!record.eligibilitySignerId||!integer(record.eligibilitySignerRevision))fail();
    const proofSigner=await registry.signer(s,org,'eligibility',now,true,{signerId:record.eligibilitySignerId,signerRevision:record.eligibilitySignerRevision});
    if(await c('school_signers').findOne({institutionId:org,active:true,purpose:{$in:['owner','provisioning']},fingerprint:proofSigner.row.fingerprint},{session:s,projection:{_id:1}}))fail();
   }
  }
  const actor={institutionId:String(org),id:String(a._id),verified:true};
  if(staff){
   const r=source.acceptanceReceipt;
   if(source.open!==false||!staffRoles.includes(rel.role)||source.role!==rel.role||!r||!same(r.membershipId,rel._id)||!same(r.identityId,a._id)||r.acceptedAt?.valueOf()!==rel.verifiedAt.valueOf()||source.revision!==r.acceptedRevision+1||!same(source.issuerGrantId,rel.issuerGrantId)||!same(source.issuerMembershipId,rel.issuerMembershipId)||source.issuerGrantRevision!==rel.issuerGrantRevision||source.issuerMembershipRevision!==rel.issuerMembershipRevision)fail();
   return {...actor,role:rel.role};
  }
  const r=source.activationReceipt;
  if(!r||!same(r.enrollmentId,rel._id)||!same(r.identityId,a._id)||r.approvedRevision!==rel.approvedRevision||source.revision!==r.approvedRevision+1||r.activatedAt?.valueOf()!==rel.verifiedAt.valueOf()||reviewDTO(source,now,true,privateScope?realEmail:undefined)?.state!=='enrollment_activated'||!same(source.review.reviewerId,rel.reviewerId)||!same(source.review.authorityGrantId,rel.reviewAuthorityGrantId)||!same(source.review.reviewerMembershipId,rel.reviewerMembershipId))fail();
  await registry.department(s,org,rel.departmentId,now,true);
  return {...actor,role:'Student',enrollmentId:rel._id,departmentId:rel.departmentId};
 }
 async function scoped(bearer,csrf,scope,run){
  if(!token(bearer)||!token(csrf)||!exact(scope,['institutionId','kind'])||!id(scope.institutionId)||!['student','staff'].includes(scope.kind)||privateScope&&(scope.kind!==privateScope.kind||scope.institutionId!==privateScope.institutionId))fail();
  await ready();
  return txn(async s=>{
   const now=time(),{a,row}=await session(s,bearer,csrf,now),org=asId(scope.institutionId);
   const locked=await c('sessions').updateOne({_id:row._id,identityId:a._id,tokenDigest:row.tokenDigest,csrfDigest:row.csrfDigest,sessionVersion:a.sessionVersion,revokedAt:null,expiresAt:{$eq:row.expiresAt,$gt:stamp(now)},$or:[{workflowFence:{$exists:false}},{workflowFence:{$lt:Number.MAX_SAFE_INTEGER}}]},{$inc:{workflowFence:1}},{session:s});
   if(locked.modifiedCount!==1)fail();
   const actor=await authority(s,org,a._id,scope.kind,now,a);
   return run({s,actor,now,org});
  });
 }
 function mongoFilter(actor,caseId){
  const f=caseFilter(actor,caseId);for(const key of ['institutionId','_id','studentId','assigneeId'])if(typeof f[key]==='string')f[key]=asId(f[key]);
  if(actor.role==='Student')f.enrollmentId=actor.enrollmentId;
  return f;
 }
 async function writeAudit(org,caseId,event,s){
  await c('grievance_events').insertOne({_id:oid(),institutionId:org,caseId,kind:event.kind,actorRole:event.actorRole,from:event.from??null,to:event.to,revision:event.revision,at:event.at},{session:s});
 }
 async function submit(bearer,csrf,scope,body){
  if(!exact(body,['title','description','category'])||!categories.includes(body.category))fail();
  const title=bounded(body.title,160),description=bounded(body.description,5000);
  return scoped(bearer,csrf,scope,async({s,actor,now,org})=>{
   if(actor.role!=='Student')fail();
   const at=stamp(now),event={kind:'submitted',actorId:asId(actor.id),actorRole:'Student',to:'submitted',revision:0,at};
   const row={_id:oid(),institutionId:org,studentId:asId(actor.id),enrollmentId:actor.enrollmentId,departmentId:actor.departmentId,title,description,category:body.category,state:'submitted',priority:'normal',revision:0,assigneeId:null,slaPolicyVersion:0,slaHours:{...hours},slaStartedAt:at,dueAt:deadline(at,'normal',hours),escalatedAt:null,feedback:null,createdAt:at,updatedAt:at,events:[event]};
   await c('grievances').insertOne(row,{session:s});await writeAudit(org,row._id,event,s);return dto(row,actor.role,now,true);
  });
 }
 async function read(bearer,csrf,scope,caseId){
  if(!id(caseId))fail();
  return scoped(bearer,csrf,scope,async({s,actor,now})=>{
   const r=await c('grievances').findOne(mongoFilter(actor,caseId),{session:s});if(!r)fail();return dto(r,actor.role,now,true);
  });
 }
 async function list(bearer,csrf,scope,query={}){
  if(!query||typeof query!=='object'||Array.isArray(query)||Object.keys(query).some(k=>!['limit','before'].includes(k))||query.before!==undefined&&!id(query.before)||query.limit!==undefined&&(!Number.isInteger(query.limit)||query.limit<1||query.limit>50))fail();
  const limit=query.limit??25;
  return scoped(bearer,csrf,scope,async({s,actor,now})=>{
   const f=mongoFilter(actor);if(query.before)f._id={$lt:asId(query.before)};
   const rows=await c('grievances').find(f,{session:s,projection:{description:0,events:0,feedback:0}}).sort({_id:-1}).limit(limit+1).toArray();
   return {items:rows.slice(0,limit).map(r=>dto(r,actor.role,now)),nextCursor:rows.length>limit?String(rows[limit-1]._id):null};
  });
 }
 async function transition(bearer,csrf,scope,caseId,body){
  if(!id(caseId)||!exact(body,['action','expectedRevision','input'])||!integer(body.expectedRevision)||body.expectedRevision>=MAX_CASE_EVENTS||typeof body.action!=='string'||!body.input||typeof body.input!=='object'||Array.isArray(body.input))fail();
  if(typeof body.input.note==='string'&&body.action!=='submit_feedback')bounded(body.input.note,2000);
  if(typeof body.input.note==='string'&&body.action==='submit_feedback'&&/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(body.input.note))fail();
  return scoped(bearer,csrf,scope,async({s,actor,org,now})=>{
   const f=mongoFilter(actor,caseId),stored=await c('grievances').findOne(f,{session:s});if(!stored||stored.revision!==body.expectedRevision||!Array.isArray(stored.events)||stored.events.length!==stored.revision+1)fail();
   const row=norm(stored);let target;
   if(['assign','reassign'].includes(body.action)){
    // Validate client IDs/role/state before trying to fence a target account.
    if(!id(body.input.assigneeId))fail();
    planTransition(actor,row,body.action,body.input,{id:body.input.assigneeId,institutionId:actor.institutionId,role:'Resolver',verified:true},stamp(now));
    target=await authority(s,org,asId(body.input.assigneeId),'staff',now);if(target.role!=='Resolver')fail();
   }
   const plan=planTransition(actor,row,body.action,body.input,target,stamp(now)),n=plan.event.revision,patch={...plan.patch,updatedAt:stamp(now)};
   if(typeof patch.assigneeId==='string')patch.assigneeId=asId(patch.assigneeId);
   const event={...plan.event,actorId:asId(actor.id),at:stamp(now)};if(event.assigneeId)event.assigneeId=asId(event.assigneeId);
   const updated=await c('grievances').findOneAndUpdate({...f,state:row.state,revision:row.revision,['events.'+(n-1)]:{$exists:true},['events.'+n]:{$exists:false}},{$set:patch,$inc:{revision:1},$push:{events:event}},{session:s,returnDocument:'after'});
   if(!updated)fail();await writeAudit(org,stored._id,event,s);
   if(!canReadCase(actor,norm(updated)))return {id:String(updated._id),state:updated.state,revision:updated.revision};
   return dto(updated,actor.role,now,true);
  });
 }
 async function audit(bearer,csrf,scope,caseId){
  if(!id(caseId))fail();
  return scoped(bearer,csrf,scope,async({s,actor,org})=>{
   auditFilter(actor,caseId);
   const row=await c('grievances').findOne({_id:asId(caseId),institutionId:org},{session:s,projection:{revision:1}});
   if(!row||!integer(row.revision)||row.revision>=MAX_CASE_EVENTS)fail();
   const events=await c('grievance_events').find({institutionId:org,caseId:asId(caseId)},{session:s,projection:{_id:0,institutionId:0,caseId:0}}).sort({revision:1}).limit(MAX_CASE_EVENTS+1).toArray();
   if(events.length!==row.revision+1||events.some((e,i)=>e.revision!==i))fail();
   return {id:caseId,revision:row.revision,events};
  });
 }
 return Object.freeze({submit,read,list,transition,audit});
}
const createPilotGrievances=options=>buildGrievances(options);
async function createPrivateGrievances({sessionCore}={}){
 const {scope,capabilities}=await require('./private-owner-session').privateCaseworkCapabilities(sessionCore);
 return buildGrievances(capabilities,scope);
}
module.exports={createPilotGrievances,createPrivateGrievances};
