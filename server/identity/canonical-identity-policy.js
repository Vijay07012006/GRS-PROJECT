'use strict';
const {id,exact,syntheticKey,fail}=require('./policy');
const {staffRoles}=require('../institution/membership-policy');
const INVITE_MAX_MS=24*60*60*1000;
const safeCounter=n=>Number.isSafeInteger(n)&&n>=0;
const validClock=t=>Number.isSafeInteger(t)&&t>=0;
const validDate=d=>d instanceof Date&&validClock(d.valueOf());
const currentDate=(d,now)=>validDate(d)&&validClock(now)&&d.valueOf()<=now;
const oidString=v=>v!=null&&id(String(v));
const validCanonicalAuth=a=>exact(a,['identityId','sessionVersion','mfaVerified'])&&id(a.identityId)&&safeCounter(a.sessionVersion)&&a.mfaVerified===true;
function isAuthenticatedIdentity(auth,row,now){
 return validCanonicalAuth(auth)&&row&&oidString(row._id)&&String(row._id)===auth.identityId&&
  row.disabled===false&&syntheticKey(row.canonicalEmail)&&currentDate(row.emailVerifiedAt,now)&&safeCounter(row.emailRevision)&&
  safeCounter(row.sessionVersion)&&row.sessionVersion===auth.sessionVersion;
}
function membershipContext(auth,identity,membership,institutionId,now){
 if(!id(institutionId)||!isAuthenticatedIdentity(auth,identity,now)||!membership||!oidString(membership._id)||
  !oidString(membership.identityId)||String(membership.identityId)!==auth.identityId||!oidString(membership.institutionId)||String(membership.institutionId)!==institutionId||
  !staffRoles.includes(membership.role)||membership.active!==true||membership.revokedAt!==null||!currentDate(membership.verifiedAt,now)||
  !oidString(membership.sourceInvitationId)||!oidString(membership.issuerGrantId)||!safeCounter(membership.issuerGrantRevision)||!oidString(membership.issuerMembershipId)||!safeCounter(membership.issuerMembershipRevision)||!safeCounter(membership.revision))return null;
 return {identityId:auth.identityId,institutionId,role:membership.role,membershipId:String(membership._id),membershipRevision:membership.revision};
}
// Pure internal contract for a FUTURE transactional canonical invitation acceptance.
// Caller must supply independently authenticated identity and current immutable,
// database-verified invitation + owner/membership authority snapshots. Never mount this
// as a route or grant membership merely because this function returns a plan.
function planStaffMembershipBinding({auth,identity,invitation:i,issuer:g,request:r,now}={}){
 const deny=()=>fail('INVITE_UNAVAILABLE');
 if(!isAuthenticatedIdentity(auth,identity,now)||!exact(r,['institutionId','invitationId','expectedRevision'])||!id(r.institutionId)||!id(r.invitationId)||!safeCounter(r.expectedRevision)||r.expectedRevision===Number.MAX_SAFE_INTEGER)return deny();
 if(!i||!oidString(i._id)||String(i._id)!==r.invitationId||!oidString(i.institutionId)||String(i.institutionId)!==r.institutionId||
  !syntheticKey(i.targetEmail)||i.targetEmail!==identity.canonicalEmail||!staffRoles.includes(i.role)||i.state!=='email_verified'||i.consumedAt!==null||i.revision!==r.expectedRevision||
  !validDate(i.issuedAt)||!validDate(i.expiresAt)||!validDate(i.emailVerifiedAt)||i.expiresAt.valueOf()<=i.issuedAt.valueOf()||i.expiresAt-i.issuedAt>INVITE_MAX_MS||
  i.issuedAt.valueOf()>now||now>=i.expiresAt.valueOf()||i.emailVerifiedAt<i.issuedAt||i.emailVerifiedAt.valueOf()>now||i.emailVerifiedAt<identity.emailVerifiedAt||
  typeof i.emailProofChallengeId!=='string'||!/^[a-f0-9]{48}$/.test(i.emailProofChallengeId)||i.emailProofPurpose!=='staff-invite-email-verification'||
  !validDate(i.emailProofConsumedAt)||i.emailProofConsumedAt.valueOf()!==i.emailVerifiedAt.valueOf()||
  !oidString(i.verifiedIdentityId)||String(i.verifiedIdentityId)!==auth.identityId||i.verifiedEmailRevision!==identity.emailRevision||i.verifiedSessionVersion!==identity.sessionVersion||
  !oidString(i.issuerIdentityId)||String(i.issuerIdentityId)===auth.identityId||!oidString(i.issuerGrantId)||!safeCounter(i.issuerGrantRevision)||!oidString(i.issuerMembershipId)||!safeCounter(i.issuerMembershipRevision))return deny();
 if(!g||!oidString(g.identityId)||String(g.identityId)!==String(i.issuerIdentityId)||!oidString(g.grantId)||String(g.grantId)!==String(i.issuerGrantId)||
  !oidString(g.institutionId)||String(g.institutionId)!==r.institutionId||g.grantRevision!==i.issuerGrantRevision||g.grantActive!==true||g.accountActive!==true||g.membershipActive!==true||
  !oidString(g.membershipId)||String(g.membershipId)!==String(i.issuerMembershipId)||g.membershipRevision!==i.issuerMembershipRevision||
  g.membershipRole!=='InstitutionAdmin'||!currentDate(g.grantVerifiedAt,now)||!currentDate(g.membershipVerifiedAt,now)||g.grantVerifiedAt>i.issuedAt||g.membershipVerifiedAt>i.issuedAt)return deny();
 const membership={institutionId:r.institutionId,identityId:auth.identityId,role:i.role,sourceInvitationId:r.invitationId,issuerGrantId:String(i.issuerGrantId),issuerGrantRevision:i.issuerGrantRevision,issuerMembershipId:String(i.issuerMembershipId),issuerMembershipRevision:i.issuerMembershipRevision,verifiedAt:new Date(now),active:true,revision:0};
 // Internal CAS plan; no bearer token or plaintext proof. Future transaction MUST
 // independently fence current account/session/email revision and issuer grant/membership,
 // match the entire invitation snapshot, consume it once and insert unique membership.
 const consume={invitationId:r.invitationId,institutionId:r.institutionId,expectedRevision:r.expectedRevision,state:'email_verified',targetEmail:i.targetEmail,role:i.role,
  verifiedIdentityId:auth.identityId,verifiedEmailRevision:identity.emailRevision,verifiedSessionVersion:identity.sessionVersion,expectedSessionVersion:identity.sessionVersion,
  emailProofChallengeId:i.emailProofChallengeId,emailProofPurpose:i.emailProofPurpose,emailProofConsumedAt:new Date(i.emailProofConsumedAt.valueOf()),
  issuerIdentityId:String(i.issuerIdentityId),issuerGrantId:String(i.issuerGrantId),issuerGrantRevision:i.issuerGrantRevision,issuerMembershipId:String(i.issuerMembershipId),issuerMembershipRevision:i.issuerMembershipRevision,
  issuedAt:new Date(i.issuedAt.valueOf()),expiresAt:new Date(i.expiresAt.valueOf()),emailVerifiedAt:new Date(i.emailVerifiedAt.valueOf()),consumedAt:null};
 return {membership,consume};
}
module.exports={INVITE_MAX_MS,validCanonicalAuth,isAuthenticatedIdentity,membershipContext,planStaffMembershipBinding};
