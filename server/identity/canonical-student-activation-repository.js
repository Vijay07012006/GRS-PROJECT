'use strict';
const bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Credential=require('../model/CanonicalCredentialFixture'),Enrollment=require('../model/CanonicalStudentEnrollment'),Pending=require('../model/PendingStudentEmail');
const Admin=require('../model/Admin'),Owner=require('../model/InstitutionOwner'),Membership=require('../model/WorkflowMembership'),Unit=require('../model/InstitutionUnit');
const {createRepository}=require('../workflow/repository');
const {createStudentEnrollmentRepository}=require('./student-enrollment-repository');
const {createPendingProofStoreGuard}=require('./pending-student-email-repository');
const {createCanonicalFixtureProofBoundary}=require('./canonical-fixture-proof-boundary');
const {staffLoginReady}=require('./repository');
const {reviewDTO}=require('./pending-student-review-policy');
const {id,exact,syntheticKey,managedFilter,fail}=require('./policy');
const {validRequest,eligibleActivation,studentContext}=require('./canonical-student-activation-policy');
const unique=async(model,key)=>(await model.collection.indexes()).some(i=>i.unique===true&&!i.sparse&&!i.partialFilterExpression&&JSON.stringify(i.key)===JSON.stringify(key));
const projection='_id institutionId departmentId state revision emailVerifiedAt +email +challenge +review +activationReceipt';
// This bridge deliberately uses the exact existing legacy synthetic reviewer receipt;
// it does not pretend a canonical OwnerFixture is the same verified person.
function createCanonicalStudentActivationRepository({marker,mfaMaterial,clock=Date.now,passwords=bcrypt}={},scoped=createRepository(),departments=createStudentEnrollmentRepository(scoped)){
 const storeReady=createPendingProofStoreGuard(marker);
 async function ready(){
  await storeReady();
  if(!await staffLoginReady())throw Error('Synthetic enrollment authority indexes unavailable');
  for(const [model,key] of [[Account,{canonicalEmail:1}],[Credential,{identityId:1}],[Enrollment,{institutionId:1,identityId:1}],[Enrollment,{sourcePendingId:1}],[Owner,{institutionId:1}],[Membership,{institutionId:1,adminId:1}],[Unit,{institutionId:1,kind:1,code:1}]])
   if(!await unique(model,key))throw Error('Synthetic enrollment authority indexes unavailable');
 }
 const boundary=createCanonicalFixtureProofBoundary({marker,ready,scoped,mfaMaterial,clock,passwords});
 async function reviewer(org,r,recipient,s){
  const account=await Admin.findOneAndUpdate({_id:r.reviewerId,...managedFilter,mfaEnabled:true,disabled:{$ne:true},sessionVersion:r.reviewerSessionVersion},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id loginKey email').lean();
  if(!account||!syntheticKey(account.loginKey)||account.email!==account.loginKey||account.email===recipient.canonicalEmail||String(account._id)===String(recipient._id))fail('ENROLLMENT_UNAVAILABLE');
  const grant=await Owner.findOneAndUpdate({_id:r.authorityGrantId,institutionId:org,adminId:r.reviewerId,active:true,verifiedAt:r.authorityGrantVerifiedAt},{$inc:{fence:1}},{session:s,returnDocument:'after'}).select('_id').lean();
  if(!grant)fail('ENROLLMENT_UNAVAILABLE');
  const membership=await Membership.findOneAndUpdate({_id:r.reviewerMembershipId,institutionId:org,adminId:r.reviewerId,role:'InstitutionAdmin',active:true,verifiedAt:r.reviewerMembershipVerifiedAt},{$inc:{workflowFence:1}},{session:s,returnDocument:'after'}).select('_id').lean();
  if(!membership)fail('ENROLLMENT_UNAVAILABLE');
 }
 async function receiptMatches(enrollment,org,identity,s,now){
  const row=await Pending.findOne({_id:enrollment.sourcePendingId,institutionId:org,departmentId:enrollment.departmentId,state:'enrollment_activated'}).select(projection).session(s).lean();
  if(!row||!row.activationReceipt||!row.review||row.revision!==enrollment.approvedRevision+1||row.review.decision!=='approve'||
   String(row.activationReceipt.identityId)!==String(identity._id)||String(row.activationReceipt.enrollmentId)!==String(enrollment._id)||
   row.activationReceipt.approvedRevision!==enrollment.approvedRevision||row.activationReceipt.activatedAt?.valueOf()!==enrollment.verifiedAt?.valueOf()||
   String(row.review.reviewerId)!==String(enrollment.reviewerId)||String(row.review.authorityGrantId)!==String(enrollment.reviewAuthorityGrantId)||String(row.review.reviewerMembershipId)!==String(enrollment.reviewerMembershipId))return false;
  // The durable receipt remains valid after later canonical address changes; context
  // follows stable identity, never current email text. Validate persisted proof/approval
  // and terminal receipt using the existing redacted review policy.
  return reviewDTO(row,now,true)?.state==='enrollment_activated';
 }
 return {
  authenticate:boundary.authenticate,
  async activate(token,b){
   if(!validRequest(b))fail('INVALID_INPUT');const proof=boundary.take(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),recipient=await boundary.consumeProof(proof,s,now);
    const row=await Pending.findOne({_id:b.pendingId,institutionId:b.institutionId,departmentId:b.departmentId}).select(projection).session(s).lean();
    if(!eligibleActivation(row,recipient,b,now)||!await departments.institution(b.institutionId,s)||!await departments.fenceDepartment(b.institutionId,b.departmentId,s))fail('ENROLLMENT_UNAVAILABLE');
    const r=row.review,c=row.challenge;
    await reviewer(b.institutionId,r,recipient,s);
    let created;try{[created]=await Enrollment.create([{institutionId:b.institutionId,departmentId:b.departmentId,identityId:recipient._id,sourcePendingId:row._id,
     reviewerId:r.reviewerId,reviewAuthorityGrantId:r.authorityGrantId,reviewerMembershipId:r.reviewerMembershipId,approvedRevision:row.revision,verifiedAt:new Date(now),active:true}],{session:s});}
    catch(e){if(e?.code===11000)fail('ENROLLMENT_UNAVAILABLE');throw e;}
    const match={_id:row._id,institutionId:b.institutionId,departmentId:b.departmentId,email:row.email,state:'review_approved',revision:b.expectedRevision,emailVerifiedAt:row.emailVerifiedAt,activationReceipt:{$exists:false},
     'challenge.challengeId':c.challengeId,'challenge.issuedAt':c.issuedAt,'challenge.expiresAt':c.expiresAt,'challenge.attempts':c.attempts,'challenge.consumedAt':c.consumedAt,'challenge.digest':{$exists:false},
     'review.reviewerId':r.reviewerId,'review.authorityGrantId':r.authorityGrantId,'review.authorityGrantVerifiedAt':r.authorityGrantVerifiedAt,'review.reviewerMembershipId':r.reviewerMembershipId,'review.reviewerMembershipVerifiedAt':r.reviewerMembershipVerifiedAt,'review.reviewerSessionVersion':r.reviewerSessionVersion,
     'review.actorRole':'InstitutionAdmin','review.decision':'approve','review.reason':'enrollment_verified','review.reviewedRevision':r.reviewedRevision,'review.reviewedEmailVerifiedAt':r.reviewedEmailVerifiedAt,'review.decidedAt':r.decidedAt};
    const result=await Pending.updateOne(match,{$set:{state:'enrollment_activated',activationReceipt:{identityId:recipient._id,enrollmentId:created._id,approvedRevision:row.revision,activatedAt:new Date(now)}},$inc:{revision:1}},{session:s,runValidators:true});
    // Throw to roll back the unique enrollment insert and consumed authenticator if CAS fails.
    if(result.modifiedCount!==1)fail('ENROLLMENT_UNAVAILABLE');
    return {state:'enrollment_activated',revision:row.revision+1,enrollmentId:String(created._id),institutionId:b.institutionId,departmentId:b.departmentId};
   });
  },
  async context(token,b){
   if(!exact(b,['institutionId'])||!id(b.institutionId))fail('INVALID_INPUT');const proof=boundary.take(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),identity=await boundary.consumeProof(proof,s,now),org=b.institutionId;
    const row=await Enrollment.findOneAndUpdate({institutionId:org,identityId:identity._id,active:true,revokedAt:null},{$inc:{fence:1}},{session:s,returnDocument:'after'}).lean();
    const dto=studentContext(identity,row,org,now);
    if(!dto||!await departments.institution(org,s)||!await departments.fenceDepartment(org,dto.departmentId,s)||!await receiptMatches(row,org,identity,s,now))fail('ENROLLMENT_UNAVAILABLE');
    return dto;
   });
  }
 };
}
module.exports={createCanonicalStudentActivationRepository};
