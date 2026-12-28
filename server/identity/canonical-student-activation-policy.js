'use strict';
const {id,exact,syntheticKey}=require('./policy');
const {reviewDTO,ACTIVATION_WINDOW_MS}=require('./pending-student-review-policy');
const validMs=n=>Number.isSafeInteger(n)&&n>=0;
const validDate=t=>t instanceof Date&&validMs(t.valueOf());
const validRequest=b=>exact(b,['institutionId','departmentId','pendingId','expectedRevision'])&&id(b.institutionId)&&id(b.departmentId)&&id(b.pendingId)&&validMs(b.expectedRevision)&&b.expectedRevision>=1&&b.expectedRevision<Number.MAX_SAFE_INTEGER;
function eligibleActivation(row,identity,request,now){
 if(!validRequest(request)||!validMs(now)||!row||row.state!=='review_approved'||row.activationReceipt||String(row._id)!==request.pendingId||
  String(row.institutionId)!==request.institutionId||String(row.departmentId)!==request.departmentId||row.revision!==request.expectedRevision)return false;
 const reviewed=reviewDTO(row,now,true),r=row.review;
 if(!reviewed||reviewed.decision!=='approve'||reviewed.reason!=='enrollment_verified'||!validDate(reviewed.decidedAt)||now<reviewed.decidedAt.valueOf()||
  !validMs(reviewed.decidedAt.valueOf()+ACTIVATION_WINDOW_MS)||now>=reviewed.decidedAt.valueOf()+ACTIVATION_WINDOW_MS||
  !id(String(r.reviewerMembershipId))||!validMs(r.reviewerSessionVersion)||!validDate(r.authorityGrantVerifiedAt)||!validDate(r.reviewerMembershipVerifiedAt)||
  r.authorityGrantVerifiedAt.valueOf()>r.decidedAt.valueOf()||r.reviewerMembershipVerifiedAt.valueOf()>r.decidedAt.valueOf())return false;
 // The older synthetic pending proof has no canonical identity/revision binding.
 // Conservatively permit only pre-existing first-address fixture identities; real
 // activation must bind canonical ID and email revision during initial proof.
 return Boolean(identity&&id(String(identity._id))&&identity.disabled===false&&syntheticKey(identity.canonicalEmail)&&identity.canonicalEmail===row.email&&
  identity.emailRevision===0&&validMs(identity.sessionVersion)&&validDate(identity.emailVerifiedAt)&&identity.emailVerifiedAt.valueOf()<=row.emailVerifiedAt.valueOf());
}
function studentContext(identity,enrollment,org,now){
 if(!identity||!id(String(identity._id))||identity.disabled!==false||!syntheticKey(identity.canonicalEmail)||!validDate(identity.emailVerifiedAt)||identity.emailVerifiedAt.valueOf()>now||!validMs(identity.emailRevision)||!validMs(identity.sessionVersion)||!id(org)||!validMs(now)||!enrollment||!id(String(enrollment._id))||
  String(enrollment.identityId)!==String(identity._id)||String(enrollment.institutionId)!==org||!id(String(enrollment.departmentId))||
  !id(String(enrollment.sourcePendingId))||!id(String(enrollment.reviewerId))||!id(String(enrollment.reviewAuthorityGrantId))||!id(String(enrollment.reviewerMembershipId))||
  !validMs(enrollment.approvedRevision)||!validDate(enrollment.verifiedAt)||enrollment.verifiedAt.valueOf()>now||enrollment.active!==true||enrollment.revokedAt!==null||!validMs(enrollment.revision))return null;
 return {identityId:String(identity._id),institutionId:org,departmentId:String(enrollment.departmentId),enrollmentId:String(enrollment._id),enrollmentRevision:enrollment.revision,role:'Student'};
}
module.exports={validRequest,eligibleActivation,studentContext};
