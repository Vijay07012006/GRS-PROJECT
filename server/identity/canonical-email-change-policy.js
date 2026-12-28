'use strict';
const {id,exact,syntheticKey}=require('./policy');
const {TTL_MS,MAX_ATTEMPTS}=require('./email-challenge');
const validMs=t=>Number.isSafeInteger(t)&&t>=0;
const validDate=d=>d instanceof Date&&validMs(d.valueOf());
const revision=v=>validMs(v)&&v<Number.MAX_SAFE_INTEGER;
const validStart=b=>exact(b,['newEmail'])&&syntheticKey(b.newEmail);
const validVerify=b=>exact(b,['requestId','side','code'])&&id(b.requestId)&&['old','new'].includes(b.side)&&typeof b.code==='string'&&/^\d{6}$/.test(b.code);
const validDecision=b=>exact(b,['requestId','expectedRevision'])&&id(b.requestId)&&revision(b.expectedRevision);
const purpose=side=>side==='old'?'canonical-email-change-old':side==='new'?'canonical-email-change-new':null;
const context=(identityId,requestId,side,email)=>({identityId,pendingId:requestId,purpose:purpose(side),email});
function sameCurrentIdentity(r,a){
 return Boolean(r&&a&&id(String(r.identityId))&&String(r.identityId)===String(a._id)&&a.disabled===false&&syntheticKey(r.oldEmail)&&syntheticKey(r.newEmail)&&r.oldEmail!==r.newEmail&&
  a.canonicalEmail===r.oldEmail&&revision(a.emailRevision)&&revision(a.sessionVersion)&&r.oldEmailRevision===a.emailRevision&&r.oldSessionVersion===a.sessionVersion&&
  validDate(r.oldEmailVerifiedAt)&&validDate(a.emailVerifiedAt)&&r.oldEmailVerifiedAt.valueOf()===a.emailVerifiedAt.valueOf());
}
function openRequest(r,now){
 return Boolean(r&&r.open===true&&r.consumedAt===null&&revision(r.revision)&&validMs(now)&&validDate(r.requestedAt)&&validDate(r.expiresAt)&&
  r.expiresAt.valueOf()-r.requestedAt.valueOf()===TTL_MS&&r.requestedAt.valueOf()<=now&&now<r.expiresAt.valueOf()&&r.oldProof&&r.newProof&&
  typeof r.oldProof.challengeId==='string'&&typeof r.newProof.challengeId==='string'&&r.oldProof.challengeId!==r.newProof.challengeId);
}
function proofShape(p,r){
 return Boolean(p&&typeof p.challengeId==='string'&&/^[a-f0-9]{48}$/.test(p.challengeId)&&validMs(p.issuedAt)&&validMs(p.expiresAt)&&
  validDate(r.requestedAt)&&validDate(r.expiresAt)&&p.issuedAt===r.requestedAt.valueOf()&&p.expiresAt===r.expiresAt.valueOf()&&p.expiresAt-p.issuedAt===TTL_MS);
}
function proofActive(p,r,now){
 return proofShape(p,r)&&p.issuedAt<=now&&now<p.expiresAt&&p.consumedAt===null&&validMs(p.attempts)&&p.attempts<MAX_ATTEMPTS&&typeof p.digest==='string'&&/^[a-f0-9]{64}$/.test(p.digest);
}
function proofVerified(p,verifiedAt,r){
 return proofShape(p,r)&&validDate(verifiedAt)&&validMs(p.consumedAt)&&p.consumedAt===verifiedAt.valueOf()&&p.consumedAt>=p.issuedAt&&p.consumedAt<p.expiresAt&&validMs(p.attempts)&&p.attempts>=1&&p.attempts<=MAX_ATTEMPTS&&p.digest===undefined;
}
function canCommit(r,a,expectedRevision,now){
 return sameCurrentIdentity(r,a)&&openRequest(r,now)&&r.state==='verified'&&r.revision===expectedRevision&&!r.changeReceipt&&
  proofVerified(r.oldProof,r.oldVerifiedAt,r)&&proofVerified(r.newProof,r.newVerifiedAt,r)&&r.oldProof.consumedAt<=now&&r.newProof.consumedAt<=now;
}
const dto=r=>({requestId:String(r._id),state:r.state,revision:r.revision,expiresAt:r.expiresAt,oldVerified:proofVerified(r.oldProof,r.oldVerifiedAt,r),newVerified:proofVerified(r.newProof,r.newVerifiedAt,r)});
module.exports={validStart,validVerify,validDecision,context,purpose,sameCurrentIdentity,openRequest,proofActive,proofVerified,canCommit,dto};
