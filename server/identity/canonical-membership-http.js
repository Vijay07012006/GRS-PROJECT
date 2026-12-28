'use strict';
const {exact,id}=require('./policy');
const STAFF_STATES=['prepared','awaiting_code','delivery_failed','locked','email_verified','accepted','revoked'];
const STUDENT_STATES=['prepared','awaiting_code','delivery_failed','locked','email_verified','review_approved','review_denied','enrollment_activated'];
const ROLES=['Triage','Resolver','Supervisor','Auditor'],KINDS=['staff','student'];
const revision=v=>Number.isSafeInteger(v)&&v>=0;
function attachCanonicalMembershipHttp(app,{memberships,wrap,sessionToken,csrfToken,denied}){
 const methods=['issue','verifyInvite','accept','revokeInvite','beginStudent','verifyStudent','reviewStudent','activate','roleContext','revokeMembership','pendingStatus','inviteStatus'];
 if(methods.some(k=>typeof memberships[k]!=='function'))throw denied();
 const noQuery=req=>{if(Object.keys(req.query).length)throw denied();};
 const body=(req,keys)=>{noQuery(req);if(!exact(req.body,keys))throw denied();return req.body;};
 const fresh=['currentPassword','authenticatorCode'];
 // Deliberate DTO allowlists: never expose raw provider receipt, email,
 // challenge digest, proof, credentials, actor authority rows or audit internals.
 const invitation=(r,accepted=false)=>{
  if(!r||!id(r.invitationId)||!id(r.institutionId)||!ROLES.includes(r.role)||!STAFF_STATES.includes(r.state)||!revision(r.revision)||!(r.expiresAt instanceof Date)||!Number.isFinite(r.expiresAt.valueOf())||(accepted&&!id(r.membershipId)))throw denied();
  return {invitationId:r.invitationId,institutionId:r.institutionId,role:r.role,state:r.state,revision:r.revision,expiresAt:r.expiresAt,...(accepted?{membershipId:r.membershipId}:{})};
 };
 const invitationStatus=r=>{
  const base=invitation(r),expiry=r.mailboxExpiresAt;
  if(!(expiry===null||expiry instanceof Date&&Number.isFinite(expiry.valueOf()))||typeof r.mailboxCodeUsable!=='boolean'||typeof r.invitationExpired!=='boolean'||r.mailboxCodeUsable&&(r.state!=='awaiting_code'||expiry===null||r.invitationExpired))throw denied();
  return {...base,mailboxExpiresAt:expiry,mailboxCodeUsable:r.mailboxCodeUsable,invitationExpired:r.invitationExpired};
 };
 const pending=(r,activated=false)=>{
  if(!r||![r.pendingId,r.institutionId,r.departmentId].every(id)||!STUDENT_STATES.includes(r.state)||!revision(r.revision)||(activated&&!id(r.enrollmentId)))throw denied();
  return {pendingId:r.pendingId,institutionId:r.institutionId,departmentId:r.departmentId,state:r.state,revision:r.revision,...(activated?{enrollmentId:r.enrollmentId}:{})};
 };
 const context=(r,kind)=>{
  if(!r||![r.institutionId,r.identityId].every(id)||!revision(r.revision))throw denied();
  if(kind==='staff'&&ROLES.includes(r.role)&&id(r.membershipId))return {institutionId:r.institutionId,identityId:r.identityId,role:r.role,membershipId:r.membershipId,revision:r.revision};
  if(kind==='student'&&r.role==='Student'&&id(r.departmentId)&&id(r.enrollmentId))return {institutionId:r.institutionId,identityId:r.identityId,role:r.role,departmentId:r.departmentId,enrollmentId:r.enrollmentId,revision:r.revision};
  throw denied();
 };
 const base='/api/pilot/memberships';
 const post=(path,method,keys,dto)=>app.post(base+path,wrap(async(req,res)=>res.json(dto(await memberships[method](sessionToken(req),csrfToken(req),body(req,[...keys,...fresh]))))));
 post('/staff/issue','issue',['institutionId','targetEmail','role'],r=>invitation(r));
 post('/staff/verify','verifyInvite',['institutionId','invitationId','code'],r=>invitation(r));
 post('/staff/accept','accept',['institutionId','invitationId','expectedRevision'],r=>invitation(r,true));
 post('/staff/revoke-invite','revokeInvite',['institutionId','invitationId','expectedRevision'],r=>invitation(r));
 post('/student/begin','beginStudent',['institutionId','departmentId'],r=>pending(r));
 post('/student/verify','verifyStudent',['institutionId','departmentId','pendingId','code'],r=>pending(r));
 post('/student/review','reviewStudent',['institutionId','departmentId','pendingId','expectedRevision','eligibility'],r=>pending(r));
 post('/student/activate','activate',['institutionId','departmentId','pendingId','expectedRevision','eligibility'],r=>pending(r,true));
 post('/revoke','revokeMembership',['institutionId','kind','relationId','expectedRevision'],r=>{
  if(r?.status!=='revoked'||!id(r.institutionId)||!id(r.relationId)||!revision(r.revision))throw denied();
  return {status:'revoked',institutionId:r.institutionId,relationId:r.relationId,revision:r.revision};
 });
 app.get(base+'/staff/status/:institutionId/:invitationId',wrap(async(req,res)=>{
  noQuery(req);const {institutionId,invitationId}=req.params;if(![institutionId,invitationId].every(id))throw denied();
  res.json(invitationStatus(await memberships.inviteStatus(sessionToken(req),{institutionId,invitationId})));
 }));
 app.get(base+'/student/status/:institutionId/:departmentId/:pendingId',wrap(async(req,res)=>{
  noQuery(req);const {institutionId,departmentId,pendingId}=req.params;if(![institutionId,departmentId,pendingId].every(id))throw denied();
  res.json(pending(await memberships.pendingStatus(sessionToken(req),{institutionId,departmentId,pendingId})));
 }));
 app.get(base+'/context/:institutionId/:kind',wrap(async(req,res)=>{
  noQuery(req);const {institutionId,kind}=req.params;if(!id(institutionId)||!KINDS.includes(kind))throw denied();
  res.json(context(await memberships.roleContext(sessionToken(req),{institutionId,kind}),kind));
 }));
}
module.exports={attachCanonicalMembershipHttp};
