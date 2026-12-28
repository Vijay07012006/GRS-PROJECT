'use strict';
const bcrypt=require('bcrypt');
const {id,fail}=require('./policy');
const {decryptSecret,matchedStep}=require('./mfa-crypto');
const {validActor,validDecision,reviewable,reviewDTO}=require('./pending-student-review-policy');
// Explicit key for synthetic MFA-only test. No environment discovery, HTTP route,
// real mail, session issuance, or student-role/account activation.
function createPendingStudentReviewService(repo,{mfaMaterial,clock=Date.now,passwords=bcrypt}={}){
 if(!repo||!Buffer.isBuffer(mfaMaterial)||mfaMaterial.length!==32||typeof clock!=='function')throw Error('Pending review configuration unavailable');
 function authorize(a,org,pendingId){
  if(!validActor(a))fail('FORBIDDEN');
  if(!id(org)||!id(pendingId))fail('INVALID_ID');
 }
 async function status(a,org,pendingId){
  authorize(a,org,pendingId);
  const result=await repo.read(a,org,pendingId);
  const dto=reviewDTO(result?.row,clock(),result?.departmentActive);
  if(!dto)fail('REVIEW_UNAVAILABLE');
  return dto;
 }
 async function decide(a,org,pendingId,body){
  authorize(a,org,pendingId);
  if(!validDecision(body))fail('INVALID_INPUT');
  const snapshot=await repo.read(a,org,pendingId,true),now=clock(),row=snapshot?.row,proof=snapshot?.proof;
  if(!reviewable(row,now)||String(row.departmentId)!==body.departmentId||row.revision!==body.expectedRevision||snapshot.departmentActive!==true)fail('REVIEW_UNAVAILABLE');
  if(!proof||typeof proof.mfaCipher!=='string'||typeof proof.password!=='string'||!Number.isSafeInteger(proof.mfaLastStep)||proof.mfaLastStep< -1)fail('REVIEW_PROOF_FAILED');
  let secret,step;
  try{secret=decryptSecret(proof.mfaCipher,mfaMaterial,a.id);step=matchedStep(secret,body.authenticatorCode,now,proof.mfaLastStep);}catch{fail('REVIEW_PROOF_FAILED');}finally{secret?.fill(0);}
  if(step===null||!await passwords.compare(body.currentPassword,proof.password))fail('REVIEW_PROOF_FAILED');
  // Pass closed decision fields only, never an authenticator code or password.
  const decision={departmentId:body.departmentId,expectedRevision:body.expectedRevision,decision:body.decision,reason:body.reason};
  const result=await repo.decide(a,org,pendingId,snapshot,decision,step,clock);
  const dto=reviewDTO(result?.row,clock(),true);
  if(!dto||!['review_approved','review_denied'].includes(dto.state))fail('REVIEW_UNAVAILABLE');
  return dto;
 }
 return {status,decide};
}
module.exports={createPendingStudentReviewService};
