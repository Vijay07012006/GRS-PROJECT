'use strict';
const {TTL_MS,MAX_ATTEMPTS}=require('./email-challenge');
const {id,exact,syntheticKey}=require('./policy');
const REVIEW_WINDOW_MS=24*60*60*1000,ACTIVATION_WINDOW_MS=24*60*60*1000;
const approvalReason='enrollment_verified';
const denyReasons=Object.freeze(['enrollment_unconfirmed','duplicate_application','ineligible']);
const reviewReasons=Object.freeze([approvalReason,...denyReasons]);
const validMs=t=>Number.isSafeInteger(t)&&t>=0;
const safeDate=d=>d instanceof Date&&validMs(d.valueOf());
const revision=v=>Number.isSafeInteger(v)&&v>=1&&v<Number.MAX_SAFE_INTEGER;
const validActor=a=>a?.role==='Admin'&&id(a.id)&&Number.isSafeInteger(a.sessionVersion)&&a.sessionVersion>=0;
const validPassword=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=72&&!v.includes('\u0000');
const decisionReason=(decision,reason)=>decision==='approve'&&reason===approvalReason||decision==='deny'&&denyReasons.includes(reason);
const validDecisionMetadata=b=>exact(b,['departmentId','expectedRevision','decision','reason'])&&id(b.departmentId)&&revision(b.expectedRevision)&&decisionReason(b.decision,b.reason);
const validDecision=b=>exact(b,['departmentId','expectedRevision','decision','reason','eligibilityConfirmed','currentPassword','authenticatorCode'])&&
 id(b.departmentId)&&revision(b.expectedRevision)&&validPassword(b.currentPassword)&&typeof b.authenticatorCode==='string'&&/^\d{6}$/.test(b.authenticatorCode)&&
 decisionReason(b.decision,b.reason)&&b.eligibilityConfirmed===(b.decision==='approve');
function proofReceipt(row,emailCheck=syntheticKey){
 const c=row?.challenge,t=row?.emailVerifiedAt;
 return row&&id(String(row._id))&&id(String(row.institutionId))&&id(String(row.departmentId))&&safeDate(t)&&emailCheck(row.email)&&c&&typeof c.challengeId==='string'&&/^[a-f0-9]{48}$/.test(c.challengeId)&&
  validMs(c.issuedAt)&&validMs(c.expiresAt)&&c.expiresAt-c.issuedAt===TTL_MS&&validMs(c.consumedAt)&&c.consumedAt===t.valueOf()&&c.consumedAt>=c.issuedAt&&c.consumedAt<c.expiresAt&&
  Number.isSafeInteger(c.attempts)&&c.attempts>=1&&c.attempts<=MAX_ATTEMPTS&&c.digest===undefined&&validMs(t.valueOf()+REVIEW_WINDOW_MS);
}
const reviewable=(row,now,emailCheck=syntheticKey)=>proofReceipt(row,emailCheck)&&row.state==='email_verified'&&!row.review&&!row.activationReceipt&&revision(row.revision)&&validMs(now)&&
 row.emailVerifiedAt.valueOf()<=now&&now<row.emailVerifiedAt.valueOf()+REVIEW_WINDOW_MS;
function sameDecisionSnapshot(a,b){
 return Boolean(a&&b&&String(a._id)===String(b._id)&&String(a.institutionId)===String(b.institutionId)&&String(a.departmentId)===String(b.departmentId)&&
  a.email===b.email&&a.state===b.state&&a.revision===b.revision&&a.emailVerifiedAt?.valueOf()===b.emailVerifiedAt?.valueOf()&&
  ['challengeId','issuedAt','expiresAt','attempts','consumedAt','digest'].every(k=>a.challenge?.[k]===b.challenge?.[k]));
}
function reviewDTO(row,now,departmentActive,emailCheck=syntheticKey){
 if(!proofReceipt(row,emailCheck)||!Number.isSafeInteger(row.revision)||row.revision<1||!['email_verified','review_approved','review_denied','enrollment_activated'].includes(row.state))return null;
 const activated=row.state==='enrollment_activated',closed=['review_approved','review_denied','enrollment_activated'].includes(row.state),r=row.review,a=row.activationReceipt;
 if(closed&&(!r||!id(String(r.reviewerId))||!id(String(r.authorityGrantId))||r.actorRole!=='InstitutionAdmin'||!decisionReason(r.decision,r.reason)||
  row.state!==(r.decision==='approve'?(activated?'enrollment_activated':'review_approved'):'review_denied')||!revision(r.reviewedRevision)||r.reviewedRevision+(activated?2:1)!==row.revision||
  !safeDate(r.reviewedEmailVerifiedAt)||r.reviewedEmailVerifiedAt.valueOf()!==row.emailVerifiedAt.valueOf()||
  !safeDate(r.decidedAt)||r.decidedAt.valueOf()<row.emailVerifiedAt.valueOf()||r.decidedAt.valueOf()>=row.emailVerifiedAt.valueOf()+REVIEW_WINDOW_MS))return null;
 if(!closed&&r)return null;
 if(activated&&(!a||!id(String(a.identityId))||!id(String(a.enrollmentId))||!revision(a.approvedRevision)||a.approvedRevision!==row.revision-1||
  !safeDate(a.activatedAt)||!validMs(now)||a.activatedAt.valueOf()>now||a.activatedAt.valueOf()<r.decidedAt.valueOf()||a.activatedAt.valueOf()>=r.decidedAt.valueOf()+ACTIVATION_WINDOW_MS))return null;
 if(!activated&&a)return null;
 return {pendingId:String(row._id),institutionId:String(row.institutionId),departmentId:String(row.departmentId),revision:row.revision,
  state:row.state,emailVerifiedAt:row.emailVerifiedAt,reviewDeadline:new Date(row.emailVerifiedAt.valueOf()+REVIEW_WINDOW_MS),
  reviewable:departmentActive===true&&reviewable(row,now,emailCheck),...(closed&&row.review?{decision:row.review.decision,reason:row.review.reason,decidedAt:row.review.decidedAt}:{}),...(activated?{activatedAt:a.activatedAt}:{})};
}
module.exports={REVIEW_WINDOW_MS,ACTIVATION_WINDOW_MS,reviewReasons,validActor,validDecision,validDecisionMetadata,reviewable,proofReceipt,sameDecisionSnapshot,reviewDTO};
