'use strict';
// Canonical pilot membership service. This module has no network, global DB,
// endpoint, real-recipient or authentication fallback. Only guarded auth core
// may supply its private session/credential/transaction capabilities.
const {createHash,verify}=require('node:crypto');
const {id,exact,syntheticKey,normalizeStaffEmail}=require('./policy');
const {staffRoles}=require('../institution/membership-policy');
const {createEmailChallenge,matchesEmailChallenge,TTL_MS,MAX_ATTEMPTS}=require('./email-challenge');
const {INVITE_MAX_MS}=require('./canonical-identity-policy');
const {reviewable,proofReceipt,reviewDTO,ACTIVATION_WINDOW_MS}=require('./pending-student-review-policy');
const CAPTURE=new WeakSet(),STAFF='staff-invite-email-verification',STUDENT='student-email-verification',ELIGIBILITY='student-eligibility-v1';
const FIELDS=['institutionId','departmentId','pendingId','identityId','email','emailRevision','sessionVersion','expectedRevision','decision','reason','issuedAt','expiresAt'];
const integer=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const codeOK=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const dateOK=(v,now)=>v instanceof Date&&integer(v.valueOf())&&v.valueOf()<=now;
const same=(a,b)=>a!=null&&b!=null&&String(a)===String(b);
const decisionOK=(d,r)=>d==='approve'&&r==='enrollment_verified'||d==='deny'&&['enrollment_unconfirmed','duplicate_application','ineligible'].includes(r);
const bad=()=>{throw Error('Membership proof refused');};
const realEmail=v=>typeof v==='string'&&normalizeStaffEmail(v)===v&&!syntheticKey(v);
function eligibilityBytes(p,emailCheck,namespace){
 if(!exact(p,FIELDS)||!['institutionId','departmentId','pendingId','identityId'].every(k=>id(p[k]))||!emailCheck(p.email)||
 !['emailRevision','sessionVersion','expectedRevision','issuedAt','expiresAt'].every(k=>integer(p[k]))||!decisionOK(p.decision,p.reason)||
 p.expiresAt-p.issuedAt!==ACTIVATION_WINDOW_MS)bad();
 return Buffer.from(JSON.stringify([namespace,...FIELDS.map(k=>p[k])]),'utf8');
}
// An independent records officer signer; must not be the mailbox or owner
// bootstrap key. The calling core validates key separation when wiring.
const eligibilityPayload=p=>eligibilityBytes(p,syntheticKey,ELIGIBILITY),privateEligibilityPayload=p=>eligibilityBytes(p,realEmail,'private-student-eligibility-v8');
function eligibilityVerifier(publicKey,privateMode=false){
 if(publicKey?.type!=='public'||publicKey.asymmetricKeyType!=='ed25519')bad();
 return (receipt,row,now,reviewRevision=row?.revision)=>{
  try{
   if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))return null;
   const p=receipt.payload,message=(privateMode?privateEligibilityPayload:eligibilityPayload)(p),sig=Buffer.from(receipt.signature,'base64url');
   if(sig.toString('base64url')!==receipt.signature||!integer(now)||p.issuedAt>now||now>=p.expiresAt||!dateOK(row.emailVerifiedAt,now)||p.issuedAt<row.emailVerifiedAt.valueOf()||
   !same(p.institutionId,row.institutionId)||!same(p.departmentId,row.departmentId)||!same(p.pendingId,row._id)||!same(p.identityId,row.identityId)||
   p.email!==row.email||p.emailRevision!==row.emailRevision||p.sessionVersion!==row.sessionVersion||p.expectedRevision!==reviewRevision||
   !verify(null,message,publicKey,sig))return null;
   return createHash('sha256').update(message).update(sig).digest('hex');
  }catch{return null;}
 };
}
// Only disposable test capture can receive a .invalid code, and only by
// explicitly injecting an in-process callback. No real delivery adapter.
function createMembershipCapture(capture){
 if(typeof capture!=='function')bad();
 const transport=Object.freeze({async send(message){
  if(!exact(message,['email','institutionId','purpose','otp','expiresAt','requestId'])||!id(message.institutionId)||!syntheticKey(message.email)||![STAFF,STUDENT].includes(message.purpose)||!codeOK(message.otp)||!integer(message.expiresAt)||typeof message.requestId!=='string'||! /^[a-f0-9]{48}$/.test(message.requestId))return {status:'rejected'};
  try{return {status:await capture(Object.freeze({...message}))===true?'accepted':'rejected'};}catch{return {status:'unknown'};}
 }});
 CAPTURE.add(transport);return transport;
}
const isMembershipCapture=transport=>CAPTURE.has(transport);
function buildMemberships({material,delivery,registry,collection,ready,time,txn,session,credentials,consumeCredential,audit,limit,currentAccount,deny,oid,objectId,password}={},privateScope=null){
 if(!Buffer.isBuffer(material)||material.length!==32||(!privateScope&&!isMembershipCapture(delivery))||[collection,ready,time,txn,session,credentials,consumeCredential,audit,limit,currentAccount,deny,oid,objectId,password].some(fn=>typeof fn!=='function'))bad();
 if(typeof registry?.school!=='function'||typeof registry?.department!=='function'||typeof registry?.signer!=='function')bad();
 const key=Buffer.from(material),c=collection;
 const fail=()=>deny('AUTH_UNAVAILABLE');
 const allowedEmail=v=>privateScope?v===privateScope.email&&realEmail(v):syntheticKey(v);
 const scopedRow=(row,field)=>{if(privateScope&&(!row||!allowedEmail(row[field])))fail();return row;};
 const toId=v=>{if(!id(v))fail();return objectId(v);};
 const meta=['currentPassword','authenticatorCode'];
 const validate=(body,keys)=>{if(!exact(body,[...keys,...meta])||!password(body.currentPassword)||!codeOK(body.authenticatorCode))fail();};
 const ctx=(row,purpose)=>({institutionId:String(row.institutionId),pendingId:String(row._id),email:purpose===STAFF?row.targetEmail:row.email,purpose});
 const stamp=now=>({createdAt:new Date(now),updatedAt:new Date(now)});
 const freshRelation=(institutionId,identityId,now)=>({institutionId,identityId,active:true,verifiedAt:new Date(now),revision:0,fence:0,...stamp(now)});
 async function approvedAccount(a,org,purpose,s){
  if(!privateScope)return;
  if(!allowedEmail(a.canonicalEmail))fail();
  const row=await c('account_provisioning').findOne({identityId:a._id,institutionId:org,email:a.canonicalEmail,purpose,state:'completed'},{session:s});
  if(!row||!row.signerId||!integer(row.signerRevision))fail();
  const signer=await c('school_signers').findOne({_id:row.signerId,institutionId:org,purpose:'provisioning',active:true,revision:row.signerRevision},{session:s});
  const opposite=purpose==='staff-account'?'enrollments':'memberships';
  if(!signer||!integer(signer.fence)||await c(opposite).findOne({institutionId:org,identityId:a._id,active:true},{session:s,projection:{_id:1}}))fail();
  const fenced=await c('school_signers').updateOne({_id:signer._id,institutionId:org,purpose:'provisioning',active:true,revision:signer.revision,fence:signer.fence},{$inc:{fence:1},$set:{updatedAt:new Date(time())}},{session:s});if(fenced.modifiedCount!==1)fail();
 }
 const publicInvite=i=>({invitationId:String(i._id),institutionId:String(i.institutionId),role:i.role,state:i.state,revision:i.revision,expiresAt:i.expiresAt});
 const pendingDTO=p=>({pendingId:String(p._id),institutionId:String(p.institutionId),departmentId:String(p.departmentId),state:p.state,revision:p.revision});
 const challengeAlive=(r,now)=>r&&integer(r.issuedAt)&&integer(r.expiresAt)&&r.expiresAt-r.issuedAt===TTL_MS&&r.issuedAt<=now&&r.expiresAt>now&&r.consumedAt===null&&integer(r.attempts)&&r.attempts<MAX_ATTEMPTS&&/^[a-f0-9]{64}$/.test(r.digest||'');
 const challengeMatch=r=>({'challenge.challengeId':r.challenge.challengeId,'challenge.digest':r.challenge.digest===undefined?{$exists:false}:r.challenge.digest,'challenge.attempts':r.challenge.attempts,'challenge.issuedAt':r.challenge.issuedAt,'challenge.expiresAt':r.challenge.expiresAt,'challenge.consumedAt':r.challenge.consumedAt});
 const inboxMatch=r=>({_id:r._id,institutionId:r.institutionId,state:r.state,revision:r.revision});
 const openInvite=(i,now)=>i&&i.open===true&&integer(i.revision)&&i.consumedAt===null&&dateOK(i.issuedAt,now)&&i.expiresAt instanceof Date&&i.expiresAt.valueOf()>now&&i.expiresAt-i.issuedAt===INVITE_MAX_MS&&staffRoles.includes(i.role);
 const currentPending=(p,a)=>p&&allowedEmail(p.email)&&same(p.identityId,a._id)&&p.email===a.canonicalEmail&&p.emailRevision===a.emailRevision&&p.sessionVersion===a.sessionVersion;
 // Fresh user proof from private core; bind to same session and account,
 // consume TOTP and CAS-write session inside the mutation transaction.
 async function withFresh(bearer,csrf,body,scope,max,operation){
  if(!tokenOK(bearer)||!tokenOK(csrf))fail();await ready();
  const snap=await txn(s=>session(s,bearer,csrf,time()));
  await limit(scope,String(snap.a._id),max,time());
  const proof=await credentials(snap.a.canonicalEmail,body.currentPassword,body.authenticatorCode);
  return txn(async s=>{
   const now=time(),current=await session(s,bearer,csrf,now);
   if(!same(current.row._id,snap.row._id)||!same(current.a._id,proof.a._id)||current.a.sessionVersion!==proof.a.sessionVersion||current.a.emailRevision!==proof.a.emailRevision||
   current.a.canonicalEmail!==proof.a.canonicalEmail||!(current.row.mfaVerifiedAt instanceof Date)||current.row.mfaVerifiedAt.valueOf()>=now)fail();
   const a=await consumeCredential(s,proof,now);
   const fenced=await c('sessions').updateOne({_id:current.row._id,identityId:a._id,tokenDigest:current.row.tokenDigest,csrfDigest:current.row.csrfDigest,sessionVersion:a.sessionVersion,revokedAt:null,expiresAt:{$eq:current.row.expiresAt,$gt:new Date(now)},mfaVerifiedAt:current.row.mfaVerifiedAt},{$set:{mfaVerifiedAt:new Date(now)}},{session:s});
   if(fenced.modifiedCount!==1)fail();return operation(s,a,now);
  });
 }
 async function fenceAccount(query,s,now){
  const a=await c('accounts').findOneAndUpdate({...query,disabled:false,fence:{$lt:Number.MAX_SAFE_INTEGER}},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s,returnDocument:'after'});
  if(!currentAccount(a,now)||!await c('credentials').findOne({identityId:a._id,active:true},{session:s,projection:{_id:1}}))fail();return a;
 }
 async function owner(org,identityId,s,now,expected,alreadyFenced=false){
  await registry.school(s,org,now);
  const a=alreadyFenced?await c('accounts').findOne({_id:identityId,disabled:false},{session:s}):await fenceAccount({_id:identityId},s,now);
  if(!currentAccount(a,now))fail();
  const base={institutionId:org,identityId:a._id,active:true,verifiedAt:{$lte:new Date(now)},revision:{$lt:Number.MAX_SAFE_INTEGER},fence:{$lt:Number.MAX_SAFE_INTEGER}};
  const update={$inc:{fence:1},$set:{updatedAt:new Date(now)}};
  const gm=expected?{_id:expected.issuerGrantId,revision:expected.issuerGrantRevision}:{};
  const am=expected?{_id:expected.issuerMembershipId,revision:expected.issuerMembershipRevision}:{};
  const grant=await c('owner_grants').findOneAndUpdate({...base,...gm},update,{session:s,returnDocument:'after'});
  const authority=await c('owner_authorities').findOneAndUpdate({...base,...am,role:'InstitutionAdmin'},update,{session:s,returnDocument:'after'});
  if(!grant||!authority||!dateOK(grant.verifiedAt,now)||!dateOK(authority.verifiedAt,now)||!integer(grant.revision)||!integer(authority.revision))fail();
  return {a,grant,authority};
 }
 const issuerFields=g=>({issuerIdentityId:g.a._id,issuerGrantId:g.grant._id,issuerGrantRevision:g.grant.revision,issuerMembershipId:g.authority._id,issuerMembershipRevision:g.authority.revision});
 async function settle(name,row,purpose,otp){
  // Exactly one attempted delivery after the unique prepared write; unknown,
  // rejected, expired or interrupted delivery never becomes proof.
  let status;await ready();
  // Reserve delivery quota only after authenticated, fresh-proof transaction.
  // A quota refusal is terminal for this prepared row and cannot send.
  try{
   const recipient=purpose===STAFF?row.targetEmail:row.email,prefix=purpose===STAFF?'member':'student';
   await limit(prefix+'-email-day',recipient,3,time(),86400000);await limit(prefix+'-global-day','global',30,time(),86400000);
   await txn(s=>purpose===STUDENT?registry.department(s,row.institutionId,row.departmentId,time(),false):registry.school(s,row.institutionId,time(),false));
   if(challengeAlive(row.challenge,time()))status=(await delivery.send({email:recipient,institutionId:String(row.institutionId),purpose,otp,expiresAt:row.challenge.expiresAt,requestId:row.challenge.challengeId}))?.status;
  }catch{}
  await ready();return txn(async s=>{
   const now=time(),accepted=status===(privateScope?'provider_accepted':'accepted')&&challengeAlive(row.challenge,now);
   if(purpose===STUDENT)await registry.department(s,row.institutionId,row.departmentId,now);else await registry.school(s,row.institutionId,now);
   const result=await c(name).findOneAndUpdate({...inboxMatch(row),...challengeMatch(row),...(purpose===STAFF?{open:true}:{})},{$set:{state:accepted?'awaiting_code':'delivery_failed',updatedAt:new Date(now),...(!accepted&&purpose===STAFF?{open:false,closedAt:new Date(now)}:{})},$inc:{revision:1},...(!accepted?{$unset:{'challenge.digest':''}}:{})},{session:s,returnDocument:'after'});
   if(!result)fail();return purpose===STAFF?publicInvite(result):pendingDTO(result);
  });
 }
 async function issue(bearer,csrf,b){
  validate(b,['institutionId','targetEmail','role']);if(!id(b.institutionId)||!allowedEmail(b.targetEmail)||!staffRoles.includes(b.role))fail();
  if(!tokenOK(bearer)||!tokenOK(csrf))fail();await ready();
  await txn(async s=>{const {a}=await session(s,bearer,csrf,time()),org=toId(b.institutionId);if(!await c('owner_grants').findOne({institutionId:org,identityId:a._id,active:true},{session:s,projection:{_id:1}})||!await c('owner_authorities').findOne({institutionId:org,identityId:a._id,active:true,role:'InstitutionAdmin'},{session:s,projection:{_id:1}}))fail();});
  const org=toId(b.institutionId),invId=oid(),at=time(),challenge=createEmailChallenge(key,{institutionId:b.institutionId,pendingId:String(invId),email:b.targetEmail,purpose:STAFF},at);
  const row=await withFresh(bearer,csrf,b,'staff-issue',8,async(s,a,now)=>{
   const g=await owner(org,a._id,s,now,null,true),target=await fenceAccount({canonicalEmail:b.targetEmail},s,now);
   await approvedAccount(target,org,'staff-account',s);
   if(same(a._id,target._id)||!challengeAlive(challenge.record,now)||await c('memberships').findOne({institutionId:org,identityId:target._id},{session:s,projection:{_id:1}})||
   await c('owner_grants').findOne({institutionId:org,identityId:target._id},{session:s,projection:{_id:1}}))fail();
   const i={_id:invId,institutionId:org,targetIdentityId:target._id,targetEmail:b.targetEmail,role:b.role,...issuerFields(g),issuedAt:new Date(at),expiresAt:new Date(at+INVITE_MAX_MS),state:'prepared',open:true,revision:0,challenge:challenge.record,emailVerifiedAt:null,consumedAt:null,closedAt:null,...stamp(now)};
   await c('invites').insertOne(i,{session:s});await audit(s,'staff_invite_issued','success',now,a._id,org,target._id);return i;
  });
  return settle('invites',row,STAFF,challenge.otp);
 }
 async function verifyInvite(bearer,csrf,b){
  validate(b,['institutionId','invitationId','code']);if(!id(b.institutionId)||!id(b.invitationId)||!codeOK(b.code))fail();
  const result=await withFresh(bearer,csrf,b,'staff-verify',10,async(s,a,now)=>{
   const org=toId(b.institutionId),i=await c('invites').findOne({_id:toId(b.invitationId),institutionId:org},{session:s});
   if(!scopedRow(i,'targetEmail')||!openInvite(i,now)||i.state!=='awaiting_code'||!challengeAlive(i.challenge,now)||!same(i.targetIdentityId,a._id)||i.targetEmail!==a.canonicalEmail)fail();
   await owner(org,i.issuerIdentityId,s,now,i);
   const correct=matchesEmailChallenge(key,ctx(i,STAFF),i.challenge,b.code,now),attempts=i.challenge.attempts+1,closed=!correct&&attempts>=MAX_ATTEMPTS;
   const set={'challenge.attempts':attempts,updatedAt:new Date(now),...(correct?{state:'email_verified',emailVerifiedAt:new Date(now),emailProofChallengeId:i.challenge.challengeId,emailProofPurpose:STAFF,emailProofConsumedAt:new Date(now),verifiedIdentityId:a._id,verifiedEmailRevision:a.emailRevision,verifiedSessionVersion:a.sessionVersion,'challenge.consumedAt':now}:closed?{state:'locked',open:false,closedAt:new Date(now)}:{})};
   const next=await c('invites').findOneAndUpdate({...inboxMatch(i),...challengeMatch(i),open:true,targetIdentityId:a._id,targetEmail:a.canonicalEmail},{$set:set,$inc:{revision:1},...(correct||closed?{$unset:{'challenge.digest':''}}:{})},{session:s,returnDocument:'after'});
   if(!next)fail();await audit(s,'staff_invite_verified',correct?'success':'denied',now,a._id,org,a._id);return correct?publicInvite(next):null;
  });
  if(!result)fail();return result;
 }
 async function accept(bearer,csrf,b){
  validate(b,['institutionId','invitationId','expectedRevision']);if(!id(b.institutionId)||!id(b.invitationId)||!integer(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'staff-accept',8,async(s,a,now)=>{
   const org=toId(b.institutionId),i=await c('invites').findOne({_id:toId(b.invitationId),institutionId:org},{session:s}),ch=i?.challenge;
   if(!scopedRow(i,'targetEmail')||!openInvite(i,now)||i.state!=='email_verified'||i.revision!==b.expectedRevision||!same(i.targetIdentityId,a._id)||!same(i.verifiedIdentityId,a._id)||i.targetEmail!==a.canonicalEmail||
   i.verifiedEmailRevision!==a.emailRevision||i.verifiedSessionVersion!==a.sessionVersion||!dateOK(i.emailVerifiedAt,now)||i.emailProofPurpose!==STAFF||ch?.digest!==undefined||
   !integer(ch?.issuedAt)||ch.expiresAt-ch.issuedAt!==TTL_MS||!integer(ch.consumedAt)||ch.consumedAt<ch.issuedAt||ch.consumedAt>=ch.expiresAt||
   ch.attempts<1||ch.attempts>MAX_ATTEMPTS||i.emailProofChallengeId!==ch.challengeId||i.emailProofConsumedAt?.valueOf()!==ch.consumedAt||i.emailVerifiedAt.valueOf()!==ch.consumedAt)fail();
   const g=await owner(org,i.issuerIdentityId,s,now,i);
   await approvedAccount(a,org,'staff-account',s);
   if(same(g.a._id,a._id))fail();
   const m={_id:oid(),...freshRelation(org,a._id,now),role:i.role,sourceInvitationId:i._id,issuerGrantId:i.issuerGrantId,issuerGrantRevision:i.issuerGrantRevision,issuerMembershipId:i.issuerMembershipId,issuerMembershipRevision:i.issuerMembershipRevision,revokedAt:null};
   await c('memberships').insertOne(m,{session:s});
   const next=await c('invites').findOneAndUpdate({...inboxMatch(i),open:true,targetIdentityId:a._id,targetEmail:a.canonicalEmail,verifiedIdentityId:a._id,verifiedEmailRevision:a.emailRevision,verifiedSessionVersion:a.sessionVersion,role:i.role,emailProofChallengeId:ch.challengeId,'challenge.consumedAt':ch.consumedAt,'challenge.digest':{$exists:false}},{$set:{state:'accepted',open:false,closedAt:new Date(now),consumedAt:new Date(now),updatedAt:new Date(now),acceptanceReceipt:{membershipId:m._id,identityId:a._id,acceptedAt:new Date(now),acceptedRevision:i.revision}},$inc:{revision:1}},{session:s,returnDocument:'after'});
   if(!next)fail();await audit(s,'staff_invite_accepted','success',now,a._id,org,a._id);return {...publicInvite(next),membershipId:String(m._id)};
  });
 }
 async function revokeInvite(bearer,csrf,b){
  validate(b,['institutionId','invitationId','expectedRevision']);if(!id(b.institutionId)||!id(b.invitationId)||!integer(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'staff-revoke-invite',8,async(s,a,now)=>{
   const org=toId(b.institutionId),i=await c('invites').findOne({_id:toId(b.invitationId),institutionId:org,open:true},{session:s});
   if(!scopedRow(i,'targetEmail')||i.revision!==b.expectedRevision||!integer(i.revision)||i.consumedAt!==null||!same(i.issuerIdentityId,a._id))fail();await owner(org,a._id,s,now,i,true);
   const next=await c('invites').findOneAndUpdate({...inboxMatch(i),open:true,issuerIdentityId:a._id,consumedAt:null},{$set:{state:'revoked',open:false,closedAt:new Date(now),updatedAt:new Date(now)},$inc:{revision:1},$unset:{'challenge.digest':''}},{session:s,returnDocument:'after'});
   if(!next)fail();await audit(s,'staff_invite_revoked','success',now,a._id,org,i.targetIdentityId);return publicInvite(next);
  });
 }
 async function beginStudent(bearer,csrf,b){
  validate(b,['institutionId','departmentId']);if(!id(b.institutionId)||!id(b.departmentId))fail();
  const org=toId(b.institutionId),department=toId(b.departmentId),pendingId=oid();await ready();
  const initial=await txn(s=>session(s,bearer,csrf,time()));
  let prepared;
  const row=await withFresh(bearer,csrf,b,'student-start',6,async(s,a,now)=>{
   await registry.department(s,org,department,now);
   await approvedAccount(a,org,'student-account',s);
   if(!allowedEmail(a.canonicalEmail)||!same(a._id,initial.a._id)||a.canonicalEmail!==initial.a.canonicalEmail||await c('enrollments').findOne({institutionId:org,identityId:a._id},{session:s,projection:{_id:1}}))fail();
   // School must have active canonical owner; candidate department remains
   // untrusted until the independent signed eligibility decision.
   const grant=await c('owner_grants').findOne({institutionId:org,active:true},{session:s});if(!grant||same(grant.identityId,a._id))fail();
   await owner(org,grant.identityId,s,now);
   prepared=createEmailChallenge(key,{institutionId:b.institutionId,pendingId:String(pendingId),email:a.canonicalEmail,purpose:STUDENT},now);
   const p={_id:pendingId,institutionId:org,departmentId:department,identityId:a._id,email:a.canonicalEmail,emailRevision:a.emailRevision,sessionVersion:a.sessionVersion,state:'prepared',challenge:prepared.record,revision:0,emailVerifiedAt:null,...stamp(now)};
   await c('pending').insertOne(p,{session:s});return p;
  });
  return settle('pending',row,STUDENT,prepared.otp);
 }
 async function verifyStudent(bearer,csrf,b){
  validate(b,['institutionId','departmentId','pendingId','code']);if(!id(b.institutionId)||!id(b.departmentId)||!id(b.pendingId)||!codeOK(b.code))fail();
  const result=await withFresh(bearer,csrf,b,'student-verify',10,async(s,a,now)=>{
   const p=await c('pending').findOne({_id:toId(b.pendingId),institutionId:toId(b.institutionId),departmentId:toId(b.departmentId)},{session:s});
   if(!p)fail();await registry.department(s,p.institutionId,p.departmentId,now);
   if(!currentPending(p,a)||p.state!=='awaiting_code'||!integer(p.revision)||!challengeAlive(p.challenge,now))fail();
   const correct=matchesEmailChallenge(key,ctx(p,STUDENT),p.challenge,b.code,now),attempts=p.challenge.attempts+1,closed=!correct&&attempts>=MAX_ATTEMPTS;
   const set={'challenge.attempts':attempts,updatedAt:new Date(now),...(correct?{state:'email_verified',emailVerifiedAt:new Date(now),'challenge.consumedAt':now}:closed?{state:'locked'}:{})};
   const next=await c('pending').findOneAndUpdate({...inboxMatch(p),...challengeMatch(p),identityId:a._id,email:a.canonicalEmail,emailRevision:a.emailRevision,sessionVersion:a.sessionVersion},{$set:set,$inc:{revision:1},...(correct||closed?{$unset:{'challenge.digest':''}}:{})},{session:s,returnDocument:'after'});
   if(!next)fail();return correct?pendingDTO(next):null;
  });if(!result)fail();return result;
 }
 async function reviewStudent(bearer,csrf,b){
  validate(b,['institutionId','departmentId','pendingId','expectedRevision','eligibility']);if(!id(b.institutionId)||!id(b.departmentId)||!id(b.pendingId)||!integer(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'student-review',10,async(s,a,now)=>{
   const org=toId(b.institutionId),p=await c('pending').findOne({_id:toId(b.pendingId),institutionId:org,departmentId:toId(b.departmentId)},{session:s});
   if(!p)fail();await registry.department(s,p.institutionId,p.departmentId,now);
   if(!scopedRow(p,'email')||!reviewable(p,now,allowedEmail)||p.revision!==b.expectedRevision||same(p.identityId,a._id)||p.email===a.canonicalEmail)fail();
   const g=await owner(org,a._id,s,now,null,true),recipient=await fenceAccount({_id:p.identityId},s,now);
   if(!currentPending(p,recipient))fail();await approvedAccount(recipient,org,'student-account',s);
   const signer=await registry.signer(s,org,'eligibility',now),evidence=eligibilityVerifier(signer.key,Boolean(privateScope))(b.eligibility,p,now),d=b.eligibility?.payload;
   if(!evidence||d.issuedAt<signer.row.createdAt.valueOf()||!decisionOK(d.decision,d.reason))fail();
   const review={reviewerId:a._id,authorityGrantId:g.grant._id,authorityGrantVerifiedAt:g.grant.verifiedAt,authorityGrantRevision:g.grant.revision,reviewerMembershipId:g.authority._id,reviewerMembershipVerifiedAt:g.authority.verifiedAt,reviewerMembershipRevision:g.authority.revision,reviewerSessionVersion:a.sessionVersion,actorRole:'InstitutionAdmin',decision:d.decision,reason:d.reason,reviewedRevision:p.revision,reviewedEmailVerifiedAt:p.emailVerifiedAt,decidedAt:new Date(now),eligibilityProofDigest:evidence,eligibilitySignerId:signer.row._id,eligibilitySignerRevision:signer.row.revision};
   const next=await c('pending').findOneAndUpdate({...inboxMatch(p),...challengeMatch(p),identityId:p.identityId,emailRevision:p.emailRevision,sessionVersion:p.sessionVersion,review:{$exists:false},activationReceipt:{$exists:false}},{$set:{state:d.decision==='approve'?'review_approved':'review_denied',review,updatedAt:new Date(now)},$inc:{revision:1}},{session:s,returnDocument:'after'});
   if(!next)fail();await audit(s,'student_reviewed',d.decision==='approve'?'success':'denied',now,a._id,org,p.identityId);return pendingDTO(next);
  });
 }
 async function activate(bearer,csrf,b){
  validate(b,['institutionId','departmentId','pendingId','expectedRevision','eligibility']);if(!id(b.institutionId)||!id(b.departmentId)||!id(b.pendingId)||!integer(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'student-activate',8,async(s,a,now)=>{
   const org=toId(b.institutionId),p=await c('pending').findOne({_id:toId(b.pendingId),institutionId:org,departmentId:toId(b.departmentId)},{session:s}),r=p?.review;
   if(!p)fail();await registry.department(s,p.institutionId,p.departmentId,now);
   if(!currentPending(p,a)||p.state!=='review_approved'||p.revision!==b.expectedRevision||p.activationReceipt||!proofReceipt(p,allowedEmail)||reviewDTO(p,now,true,allowedEmail)?.state!=='review_approved'||!dateOK(r?.decidedAt,now)||
   now>=r.decidedAt.valueOf()+ACTIVATION_WINDOW_MS||same(r.reviewerId,a._id)||r.decision!=='approve'||r.reason!=='enrollment_verified')fail();
   const signer=await registry.signer(s,org,'eligibility',now,true,{signerId:r.eligibilitySignerId,signerRevision:r.eligibilitySignerRevision}),digest=eligibilityVerifier(signer.key,Boolean(privateScope))(b.eligibility,p,now,r.reviewedRevision);
   if(!digest||digest!==r.eligibilityProofDigest||b.eligibility.payload.decision!=='approve')fail();
   const g=await owner(org,r.reviewerId,s,now);
   if(g.a.sessionVersion!==r.reviewerSessionVersion||!same(g.grant._id,r.authorityGrantId)||!same(g.authority._id,r.reviewerMembershipId)||g.grant.verifiedAt.valueOf()!==r.authorityGrantVerifiedAt.valueOf()||
   g.authority.verifiedAt.valueOf()!==r.reviewerMembershipVerifiedAt.valueOf()||g.grant.revision!==r.authorityGrantRevision||g.authority.revision!==r.reviewerMembershipRevision||g.a.canonicalEmail===a.canonicalEmail)fail();
   await approvedAccount(a,org,'student-account',s);
   const e={_id:oid(),...freshRelation(org,a._id,now),departmentId:p.departmentId,sourcePendingId:p._id,reviewerId:r.reviewerId,reviewAuthorityGrantId:r.authorityGrantId,reviewerMembershipId:r.reviewerMembershipId,approvedRevision:p.revision,revokedAt:null};
   await c('enrollments').insertOne(e,{session:s});
   const next=await c('pending').findOneAndUpdate({...inboxMatch(p),identityId:a._id,email:a.canonicalEmail,emailRevision:a.emailRevision,sessionVersion:a.sessionVersion,'review.eligibilityProofDigest':digest,activationReceipt:{$exists:false}},{$set:{state:'enrollment_activated',activationReceipt:{identityId:a._id,enrollmentId:e._id,approvedRevision:p.revision,activatedAt:new Date(now)},updatedAt:new Date(now)},$inc:{revision:1}},{session:s,returnDocument:'after'});
   if(!next)fail();await audit(s,'student_activated','success',now,a._id,org,a._id);return {...pendingDTO(next),enrollmentId:String(e._id)};
  });
 }
 async function roleContext(bearer,b){
  if(!exact(b,['institutionId','kind'])||!id(b.institutionId)||!['staff','student'].includes(b.kind)||!tokenOK(bearer))fail();await ready();
  return txn(async s=>{
   const now=time(),{a}=await session(s,bearer,undefined,now),org=toId(b.institutionId),staff=b.kind==='staff';
   await registry.school(s,org,now,false);
   const relation=await c(staff?'memberships':'enrollments').findOne({institutionId:org,identityId:a._id,active:true,revokedAt:null},{session:s});
   if(!relation||!dateOK(relation.verifiedAt,now)||!integer(relation.revision))fail();
   const row=staff?await c('invites').findOne({_id:relation.sourceInvitationId,institutionId:org,state:'accepted',targetIdentityId:a._id},{session:s}):await c('pending').findOne({_id:relation.sourcePendingId,institutionId:org,state:'enrollment_activated',departmentId:relation.departmentId,identityId:a._id},{session:s});
   if(!row)fail();
   if(staff){
    const r=row.acceptanceReceipt;
    if(row.open!==false||!staffRoles.includes(relation.role)||row.role!==relation.role||!r||!same(r.membershipId,relation._id)||!same(r.identityId,a._id)||r.acceptedAt?.valueOf()!==relation.verifiedAt.valueOf()||
    row.revision!==r.acceptedRevision+1||!same(row.issuerGrantId,relation.issuerGrantId)||!same(row.issuerMembershipId,relation.issuerMembershipId)||row.issuerGrantRevision!==relation.issuerGrantRevision||row.issuerMembershipRevision!==relation.issuerMembershipRevision)fail();
    return {institutionId:b.institutionId,identityId:String(a._id),role:relation.role,membershipId:String(relation._id),revision:relation.revision};
   }
   await registry.department(s,org,relation.departmentId,now,false);
   const r=row.activationReceipt;
   if(!r||!same(r.enrollmentId,relation._id)||!same(r.identityId,a._id)||r.approvedRevision!==relation.approvedRevision||row.revision!==r.approvedRevision+1||r.activatedAt?.valueOf()!==relation.verifiedAt.valueOf()||
   reviewDTO(row,now,true,allowedEmail)?.state!=='enrollment_activated'||!same(row.review.reviewerId,relation.reviewerId)||!same(row.review.authorityGrantId,relation.reviewAuthorityGrantId)||!same(row.review.reviewerMembershipId,relation.reviewerMembershipId))fail();
   return {institutionId:b.institutionId,identityId:String(a._id),role:'Student',departmentId:String(relation.departmentId),enrollmentId:String(relation._id),revision:relation.revision};
  });
 }
 async function revokeMembership(bearer,csrf,b){
  validate(b,['institutionId','kind','relationId','expectedRevision']);if(!id(b.institutionId)||!id(b.relationId)||!['staff','student'].includes(b.kind)||!integer(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'member-revoke',10,async(s,a,now)=>{
   const org=toId(b.institutionId),name=b.kind==='staff'?'memberships':'enrollments';await owner(org,a._id,s,now,null,true);
   const row=await c(name).findOne({_id:toId(b.relationId),institutionId:org,active:true,revokedAt:null,revision:b.expectedRevision},{session:s});
   if(!row||same(row.identityId,a._id))fail();if(b.kind==='student')await registry.department(s,org,row.departmentId,now);const target=await fenceAccount({_id:row.identityId},s,now);if(privateScope&&!allowedEmail(target.canonicalEmail))fail();
   const result=await c(name).updateOne({_id:row._id,institutionId:org,active:true,revokedAt:null,revision:b.expectedRevision},{$set:{active:false,revokedAt:new Date(now),updatedAt:new Date(now)},$inc:{revision:1,fence:1}},{session:s});
   if(result.modifiedCount!==1)fail();await audit(s,'membership_revoked','success',now,a._id,org,row.identityId);
   return {status:'revoked',institutionId:b.institutionId,relationId:b.relationId,revision:b.expectedRevision+1};
  });
 }
 async function status(bearer,b,staff){
  if(!exact(b,staff?['institutionId','invitationId']:['institutionId','departmentId','pendingId'])||!id(b.institutionId)||!id(staff?b.invitationId:b.pendingId)||!staff&&!id(b.departmentId))fail();
  await ready();return txn(async s=>{
   const now=time(),{a}=await session(s,bearer,undefined,now),org=toId(b.institutionId);
   const r=await c(staff?'invites':'pending').findOne({_id:toId(staff?b.invitationId:b.pendingId),institutionId:org,...(staff?{}:{departmentId:toId(b.departmentId)})},{session:s});
   if(!scopedRow(r,staff?'targetEmail':'email'))fail();
   if(staff)await registry.school(s,org,now,false);else await registry.department(s,org,r.departmentId,now,false);
   const recipient=staff?same(r.targetIdentityId,a._id)&&r.targetEmail===a.canonicalEmail&&(!r.verifiedIdentityId||same(r.verifiedIdentityId,a._id)&&r.verifiedEmailRevision===a.emailRevision&&r.verifiedSessionVersion===a.sessionVersion):currentPending(r,a);
   if(!recipient){
    const grant=await c('owner_grants').findOne({institutionId:org,identityId:a._id,active:true},{session:s});
    const authority=await c('owner_authorities').findOne({institutionId:org,identityId:a._id,active:true,role:'InstitutionAdmin'},{session:s});
    if(!grant||!authority||!dateOK(grant.verifiedAt,now)||!dateOK(authority.verifiedAt,now))fail();
   }
   if(!staff)return pendingDTO(r);
   // Status only: two independent deadlines, computed from the server clock.
   // Never return code, attempt count, digest, recipient email or authority.
   const expires=r.challenge?.expiresAt;
   const mailboxExpiresAt=Number.isSafeInteger(expires)&&expires>=0&&Number.isFinite(new Date(expires).valueOf())?new Date(expires):null;
   return {...publicInvite(r),mailboxExpiresAt,mailboxCodeUsable:r.state==='awaiting_code'&&Boolean(openInvite(r,now)&&challengeAlive(r.challenge,now)),invitationExpired:!(r.expiresAt instanceof Date)||!Number.isFinite(r.expiresAt.valueOf())||r.expiresAt.valueOf()<=now};
  });
 }
 const methods={issue,verifyInvite,accept,revokeInvite,beginStudent,verifyStudent,reviewStudent,activate,roleContext,pendingStatus:(bearer,body)=>status(bearer,body,false),inviteStatus:(bearer,body)=>status(bearer,body,true),revokeMembership};
 const allowed=privateScope?new Set(privateScope.purpose===STAFF?(privateScope.member?['verifyInvite','accept','inviteStatus']:['issue','revokeInvite','inviteStatus','revokeMembership']):(privateScope.member?['beginStudent','verifyStudent','activate','pendingStatus']:['reviewStudent','pendingStatus','revokeMembership'])):null;
 const safe=(name,fn)=>async(...args)=>{try{
  if(privateScope){const body=args.at(-1);if(!allowed.has(name)||body?.institutionId!==privateScope.institutionId||name==='revokeMembership'&&body.kind!==(privateScope.purpose===STAFF?'staff':'student'))fail();}
  return await fn(...args);
 }catch(e){if(e?.code==='THROTTLED')throw e;fail();}};
 return Object.freeze({...Object.fromEntries(Object.entries(methods).map(([name,fn])=>[name,safe(name,fn)])),dispose:()=>key.fill(0)});
}
const createPilotMemberships=options=>buildMemberships(options);
async function createPrivateMemberships({sessionCore,delivery,material}={}){
 // Both capabilities must be minted by the signed runtime; no caller-supplied
 // collection, clock, role, password verifier or scope bypass.
 const scope=require('../notifications/canonical-brevo-live').assertCanonicalMembershipDelivery(delivery);
 if(!Buffer.isBuffer(material)||material.length!==32)bad();const stable=Buffer.from(material);
 try{
  const {capabilities,member}=await require('./private-owner-session').privateMembershipCapabilities(sessionCore,delivery,stable);
  const core=buildMemberships({...capabilities,delivery,material:stable},{...scope,member});
  return Object.freeze({...core,dispose(){core.dispose();stable.fill(0);}});
 }catch(e){stable.fill(0);throw e;}
}
module.exports={createPilotMemberships,createPrivateMemberships,createMembershipCapture,isMembershipCapture,eligibilityPayload,privateEligibilityPayload,eligibilityVerifier};
