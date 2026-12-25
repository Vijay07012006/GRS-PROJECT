const {staffRoles,id,exact,fail,validToken,hash,issueToken,inviteDTO,journalDTO}=require('./membership-policy');
function pagination(q){if(!q||Object.keys(q).some(k=>!['limit','before'].includes(k)))fail('INVALID_INPUT');const limit=q.limit===undefined?25:typeof q.limit==='string'&&/^\d{1,2}$/.test(q.limit)?Number(q.limit):NaN;if(!Number.isSafeInteger(limit)||limit<1||limit>50||(q.before!==undefined&&!id(q.before)))fail('INVALID_INPUT');return {limit,before:q.before};}
const page=(rows,limit,dto)=>({items:rows.slice(0,limit).map(dto),nextCursor:rows.length>limit?String(rows[limit-1]._id):null});
const now=()=>new Date();
function createMembershipService(repo){
 async function owner(auth,org,write,run){
  if(!id(org))fail('INVALID_ID');
  return repo.transaction(async s=>{
   const a=await repo.checkActor(auth,org,s,write);
   if(a.role!=='InstitutionAdmin'||!a.verified||a.institutionId!==org)fail('FORBIDDEN');
   await repo.assertReady();
   if(!await repo.owner(org,a.id,s,write))fail('FORBIDDEN');
   return run(a,s);
  });
 }
 async function capability(auth,org){return owner(auth,org,false,async()=>({canManageMemberships:true}));}
 async function invites(auth,org,q){const {limit,before}=pagination(q);return owner(auth,org,false,async(a,s)=>page(await repo.listInvites(org,limit+1,before,s),limit,r=>inviteDTO(r,now())));}
 async function events(auth,org,q){const {limit,before}=pagination(q);if(!id(org))fail('INVALID_ID');return repo.transaction(async s=>{const a=await repo.checkActor(auth,org,s,false);if(!a.verified||a.institutionId!==org||!['InstitutionAdmin','Auditor'].includes(a.role))fail('FORBIDDEN');await repo.assertReady();if(a.role==='InstitutionAdmin'&&!await repo.owner(org,a.id,s,false))fail('FORBIDDEN');return page(await repo.listEvents(org,limit+1,before,s),limit,journalDTO);});}
 async function issue(auth,org,body){
  if(!exact(body,['targetAccountId','role'])||!id(body.targetAccountId)||!staffRoles.includes(body.role))fail('INVALID_INPUT');
  if(body.targetAccountId===auth?.id)fail('FORBIDDEN');
  const token=issueToken(),tokenHash=hash(token); // generated once per request, never logged or persisted plaintext
  return owner(auth,org,true,async(a,s)=>{
   const at=now();if(!await repo.targetAccount(body.targetAccountId,s)||await repo.membership(org,body.targetAccountId,s))fail('INVITE_UNAVAILABLE');
   const expired=await repo.expirePending(org,body.targetAccountId,at,s);
   if(expired)await repo.event({institutionId:org,actorId:a.id,targetAdminId:body.targetAccountId,subjectId:expired._id,kind:'invite_expired',role:expired.role,at},s);
   const created=await repo.createInvite({institutionId:org,targetAdminId:body.targetAccountId,issuerAdminId:a.id,role:body.role,tokenHash,state:'pending',expiresAt:new Date(at.valueOf()+24*60*60*1000)},s);
   await repo.event({institutionId:org,actorId:a.id,targetAdminId:body.targetAccountId,subjectId:created._id,kind:'invite_issued',role:body.role,at},s);
   return {...inviteDTO(created,at),token};
  });
 }
 async function accept(auth,body){
  if(!exact(body,['token'])||!validToken(body.token))fail('INVITE_UNAVAILABLE');
  if(!auth||auth.role!=='Admin'||!id(auth.id)||!Number.isSafeInteger(auth.sessionVersion)||auth.sessionVersion<0)fail('FORBIDDEN');
  const digest=hash(body.token);
  return repo.transaction(async s=>{
   const at=now();await repo.assertReady();
   if(!await repo.authenticatedAccount(auth,s))fail('INVITE_UNAVAILABLE');
   const row=await repo.findInvite(digest,auth.id,at,s);
   if(!row||!staffRoles.includes(row.role)||String(row.targetAdminId)!==auth.id||String(row.issuerAdminId)===auth.id)fail('INVITE_UNAVAILABLE');
   const org=String(row.institutionId),issuer=String(row.issuerAdminId);
   // The issuer's verified owner authority must still be active. Fence it and
   // both accounts so a concurrent loss of authority forces a fresh decision.
   if(!await repo.currentIssuer(org,issuer,s)||await repo.membership(org,auth.id,s))fail('INVITE_UNAVAILABLE');
   if(!await repo.consume(row._id,org,digest,auth.id,at,s))fail('INVITE_UNAVAILABLE');
   await repo.createMembership({institutionId:org,adminId:auth.id,role:row.role,active:true,verifiedAt:at},s);
   await repo.event({institutionId:org,actorId:auth.id,targetAdminId:auth.id,subjectId:row._id,kind:'invite_accepted',role:row.role,at},s);
   return {institutionId:org,role:row.role,status:'accepted'};
  });
 }
 async function revokeInvite(auth,org,inviteId){
  if(!id(inviteId))fail('INVALID_ID');return owner(auth,org,true,async(a,s)=>{
   const at=now(),row=await repo.revokeInvite(org,inviteId,at,s);if(!row)fail('NOT_FOUND');
   await repo.event({institutionId:org,actorId:a.id,targetAdminId:row.targetAdminId,subjectId:row._id,kind:'invite_revoked',role:row.role,at},s);return inviteDTO(row,at);
  });
 }
 async function revokeMembership(auth,org,membershipId){
  if(!id(membershipId))fail('INVALID_ID');return owner(auth,org,true,async(a,s)=>{
   const at=now(),row=await repo.revokeMembership(org,membershipId,a.id,s);if(!row)fail('NOT_FOUND');
   await repo.event({institutionId:org,actorId:a.id,targetAdminId:row.adminId,subjectId:row._id,kind:'membership_revoked',role:row.role,at},s);return {id:String(row._id),role:row.role,active:false};
  });
 }
 return {capability,invites,events,issue,accept,revokeInvite,revokeMembership};
}
module.exports={createMembershipService};
