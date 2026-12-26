'use strict';
const Pending=require('../model/PendingStudentEmail'),Admin=require('../model/Admin'),Owner=require('../model/InstitutionOwner'),Membership=require('../model/WorkflowMembership'),Unit=require('../model/InstitutionUnit');
const {createRepository}=require('../workflow/repository');
const {createStudentEnrollmentRepository}=require('./student-enrollment-repository');
const {createPendingProofStoreGuard}=require('./pending-student-email-repository');
const {staffLoginReady}=require('./repository');
const {fail,syntheticKey,id,managedFilter}=require('./policy');
const {validActor,reviewable,sameDecisionSnapshot,validDecisionMetadata}=require('./pending-student-review-policy');
const proofFields=Object.freeze(['loginKey','email','sessionVersion','password','mfaCipher','mfaLastStep']);
const sameProof=(a,b)=>Boolean(a&&b&&proofFields.every(k=>a[k]===b[k]));
const filter=a=>({_id:a.id,...managedFilter,sessionVersion:a.sessionVersion,mfaEnabled:true,disabled:{$ne:true}});
const pendingFilter=(org,pendingId)=>({_id:pendingId,institutionId:org});
const unique=async(model,key)=>(await model.collection.indexes()).some(i=>i.unique===true&&!i.sparse&&!i.partialFilterExpression&&JSON.stringify(i.key)===JSON.stringify(key));
function createPendingStudentReviewRepository({marker}={},scoped=createRepository(),enrollment=createStudentEnrollmentRepository(scoped)){
 const storeReady=createPendingProofStoreGuard(marker);
 async function ready(){
  await storeReady();
  if(!await staffLoginReady()||!await unique(Owner,{institutionId:1})||!await unique(Membership,{institutionId:1,adminId:1})||!await unique(Unit,{institutionId:1,kind:1,code:1}))throw Error('Pending review authority indexes unavailable');
 }
 async function authorized(a,org,s,write,withProof){
  if(!validActor(a)||!id(org))fail('FORBIDDEN');
  const actor=await scoped.checkActor(a,org,s,write);
  if(!actor.verified||actor.role!=='InstitutionAdmin'||actor.institutionId!==org)fail('FORBIDDEN');
  const grantFilter={institutionId:org,adminId:a.id,active:true,verifiedAt:{$type:'date',$lte:new Date()}};
  const grant=write?await Owner.findOneAndUpdate(grantFilter,{$inc:{fence:1}},{session:s,returnDocument:'after'}).select('_id verifiedAt').lean():await Owner.findOne(grantFilter).select('_id verifiedAt').session(s).lean();
  if(!grant)fail('FORBIDDEN');
  const membership=await Membership.findOne({institutionId:org,adminId:a.id,active:true,role:'InstitutionAdmin',verifiedAt:{$type:'date',$lte:new Date()}}).select('_id verifiedAt').session(s).lean();
  if(!membership)fail('FORBIDDEN');
  const account=await Admin.findOne(filter(a)).select('_id loginKey email sessionVersion'+(withProof?' password +mfaCipher mfaLastStep':'')).session(s).lean();
  if(!account||!syntheticKey(account.loginKey)||account.email!==account.loginKey)fail('FORBIDDEN');
  return {grantId:String(grant._id),grantVerifiedAt:grant.verifiedAt,membershipId:String(membership._id),membershipVerifiedAt:membership.verifiedAt,account};
 }
 const readPending=(org,pendingId,s)=>Pending.findOne(pendingFilter(org,pendingId)).select('_id institutionId departmentId state revision emailVerifiedAt +email +challenge +review +activationReceipt').session(s).lean();
 async function departmentActive(org,dept,s){
  const row=await Unit.findOne({_id:dept,institutionId:org,kind:'department',active:true}).select('_id parentCampusId').session(s).lean();
  return Boolean(row?.parentCampusId&&await Unit.exists({_id:row.parentCampusId,institutionId:org,kind:'campus',active:true}).session(s));
 }
 return {
  async read(a,org,pendingId,withProof=false){
   if(!validActor(a)||!id(org)||!id(pendingId))fail('FORBIDDEN');
   await ready();
   return scoped.transaction(async s=>{
    const actor=await authorized(a,org,s,false,withProof),row=await readPending(org,pendingId,s);
    if(!row)fail('REVIEW_UNAVAILABLE');
    const active=await departmentActive(org,String(row.departmentId),s);
    return {row,departmentActive:active,...(withProof?{proof:actor.account,authorityGrantId:actor.grantId,authorityGrantVerifiedAt:actor.grantVerifiedAt,reviewerMembershipId:actor.membershipId,reviewerMembershipVerifiedAt:actor.membershipVerifiedAt}:{})};
   });
  },
  async decide(a,org,pendingId,snapshot,decision,step,clock){
   if(!validActor(a)||!id(org)||!id(pendingId)||!validDecisionMetadata(decision)||!Number.isSafeInteger(step)||step<0||typeof clock!=='function')fail('INVALID_INPUT');
   await ready();
   return scoped.transaction(async s=>{
    const actor=await authorized(a,org,s,true,true),row=await readPending(org,pendingId,s),now=clock();
    if(actor.grantId!==snapshot?.authorityGrantId||actor.grantVerifiedAt.valueOf()!==snapshot?.authorityGrantVerifiedAt?.valueOf()||actor.membershipId!==snapshot?.reviewerMembershipId||actor.membershipVerifiedAt.valueOf()!==snapshot?.reviewerMembershipVerifiedAt?.valueOf()||!sameProof(actor.account,snapshot?.proof)||!Number.isSafeInteger(actor.account.mfaLastStep)||
     step<=actor.account.mfaLastStep||!Number.isSafeInteger(now)||Math.abs(step-Math.floor(now/30000))>1)fail('REVIEW_PROOF_FAILED');
    if(!reviewable(row,now)||!sameDecisionSnapshot(row,snapshot?.row)||row.revision!==decision.expectedRevision||String(row.departmentId)!==decision.departmentId||
     !await enrollment.fenceDepartment(org,decision.departmentId,s))fail('REVIEW_UNAVAILABLE');
    // All authority fences, TOTP consumption and one decision receipt commit together.
    const proofMatch=Object.fromEntries(proofFields.map(k=>[k,actor.account[k]]));
    const used=await Admin.updateOne({...filter(a),...proofMatch},{$set:{mfaLastStep:step},$inc:{workflowFence:1}},{session:s,runValidators:true});
    if(used.modifiedCount!==1)fail('REVIEW_PROOF_FAILED');
    const c=row.challenge,review={reviewerId:a.id,authorityGrantId:actor.grantId,authorityGrantVerifiedAt:actor.grantVerifiedAt,reviewerMembershipId:actor.membershipId,reviewerMembershipVerifiedAt:actor.membershipVerifiedAt,reviewerSessionVersion:a.sessionVersion,actorRole:'InstitutionAdmin',decision:decision.decision,reason:decision.reason,
     reviewedRevision:row.revision,reviewedEmailVerifiedAt:row.emailVerifiedAt,decidedAt:new Date(now)};
    const changed=await Pending.findOneAndUpdate({...pendingFilter(org,pendingId),departmentId:decision.departmentId,email:row.email,state:'email_verified',revision:row.revision,emailVerifiedAt:row.emailVerifiedAt,
     review:{$exists:false},activationReceipt:{$exists:false},'challenge.challengeId':c.challengeId,'challenge.issuedAt':c.issuedAt,'challenge.expiresAt':c.expiresAt,'challenge.attempts':c.attempts,'challenge.consumedAt':c.consumedAt,'challenge.digest':{$exists:false}},
    {$set:{state:decision.decision==='approve'?'review_approved':'review_denied',review},$inc:{revision:1}},{session:s,returnDocument:'after',runValidators:true}).select('_id institutionId departmentId state revision emailVerifiedAt +email +challenge +review +activationReceipt').lean();
    if(!changed)fail('REVIEW_UNAVAILABLE');
    return {row:changed};
   });
  }
 };
}
module.exports={createPendingStudentReviewRepository,sameProof};
