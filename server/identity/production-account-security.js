'use strict';
const {exact,id,syntheticKey,strongPassword}=require('./policy');
const {createEmailChallenge,matchesEmailChallenge,TTL_MS,MAX_ATTEMPTS}=require('./email-challenge');
const policy=require('./canonical-email-change-policy');
const CAPTURE=new WeakSet();
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const revision=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const same=(a,b)=>a!=null&&b!=null&&String(a)===String(b);
const refuse=()=>{throw Error('Account security unavailable');};
const terminal=(state,now)=>({$set:{state,open:false,closedAt:new Date(now),updatedAt:new Date(now)},$unset:{'oldProof.digest':'','newProof.digest':''},$inc:{revision:1}});
function createAccountSecurityCapture(capture){
 if(typeof capture!=='function')refuse();
 const delivery=Object.freeze({async send(m){
  if(!syntheticKey(m?.email)||!['canonical-email-change-old','canonical-email-change-new'].includes(m?.purpose)||!code(m?.otp)||!revision(m?.expiresAt)||!id(m?.requestId))return {status:'rejected'};
  try{return {status:await capture(Object.freeze({...m}))===true?'accepted':'rejected'};}catch{return {status:'unknown'};}
 }});
 CAPTURE.add(delivery);return delivery;
}
const isAccountSecurityCapture=d=>CAPTURE.has(d);
// Existing accepted/activated provenance remains immutable; only unresolved
// proofs and sessions are closed. No role grant or membership deletion.
async function invalidateIdentityProofs(collection,s,identityId,now,{exceptRequestId}={}){
 const date=new Date(now);
 await collection('sessions').updateMany({identityId,revokedAt:null},{$set:{revokedAt:date}},{session:s});
 await collection('passkey_challenges').updateMany({identityId,consumedAt:null},{$set:{consumedAt:date}},{session:s});
 await collection('email_changes').updateMany({identityId,open:true,...(exceptRequestId?{_id:{$ne:exceptRequestId}}:{})},terminal('revoked',now),{session:s});
 await collection('invites').updateMany({open:true,$or:[{targetIdentityId:identityId},{issuerIdentityId:identityId}]},{$set:{state:'revoked',open:false,closedAt:date,updatedAt:date},$unset:{'challenge.digest':''},$inc:{revision:1}},{session:s});
 await collection('pending').updateMany({identityId,state:{$in:['prepared','awaiting_code','email_verified','review_approved']}},{$set:{state:'revoked',updatedAt:date},$unset:{'challenge.digest':''},$inc:{revision:1}},{session:s});
}
function createPilotAccountSecurity({material,delivery,collection,ready,time,txn,session,credentials,consumeCredential,audit,limit,deny,oid,objectId,password,hashPassword,comparePassword}){
 const enabled=material!==undefined||delivery!==undefined;
 if(enabled&&(!Buffer.isBuffer(material)||material.length!==32||!isAccountSecurityCapture(delivery)))refuse();
 const key=enabled?Buffer.from(material):null,c=collection,fail=()=>deny('AUTH_UNAVAILABLE');
 const emailReady=()=>{if(!enabled)fail();};
 const proofBody=b=>password(b.currentPassword)&&code(b.authenticatorCode);
 const sameSession=(r,snap)=>same(r.sessionId,snap.row._id)&&policy.sameCurrentIdentity(r,snap.a);
 const challengeCtx=(r,side)=>policy.context(String(r.identityId),String(r._id),side,side==='old'?r.oldEmail:r.newEmail);
 async function fenceSession(s,snap,now){
  const r=snap.row,a=snap.a;
  const x=await c('sessions').updateOne({_id:r._id,identityId:a._id,sessionVersion:a.sessionVersion,revokedAt:null,expiresAt:{$gt:new Date(now)}},{$inc:{workflowFence:1}},{session:s});if(x.modifiedCount!==1)fail();
 }
 async function fenceAccount(s,a,now){
  const q=await c('accounts').updateOne({_id:a._id,disabled:false,canonicalEmail:a.canonicalEmail,emailRevision:a.emailRevision,sessionVersion:a.sessionVersion,emailVerifiedAt:a.emailVerifiedAt},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});if(q.modifiedCount!==1)fail();
 }
 async function withFresh(bearer,csrf,b,scope,operation){
  if(!token(csrf)||!proofBody(b))fail();await ready();const at=time(),snap=await txn(s=>session(s,bearer,csrf,at));
  await limit(scope,String(snap.a._id),8,at);
  const proof=await credentials(snap.a.canonicalEmail,b.currentPassword,b.authenticatorCode);
  return txn(async s=>{const now=time(),cur=await session(s,bearer,csrf,now);
   if(!same(cur.row._id,snap.row._id)||!same(cur.a._id,proof.a._id)||cur.a.sessionVersion!==proof.a.sessionVersion||cur.a.emailRevision!==proof.a.emailRevision)fail();
   await fenceSession(s,cur,now);await consumeCredential(s,proof,now);return operation(s,cur,now,proof);
  });
 }
 async function requestRow(s,cur,requestId,now,states){
  const r=await c('email_changes').findOne({_id:objectId(requestId),identityId:cur.a._id,sessionId:cur.row._id,state:{$in:states},open:true},{session:s});
  if(!sameSession(r||{},cur)||!policy.openRequest(r,now))fail();return r;
 }
 async function start(bearer,csrf,b){
  emailReady();if(!exact(b,['newEmail','currentPassword','authenticatorCode'])||!syntheticKey(b.newEmail))fail();
  let challenges;
  const r=await withFresh(bearer,csrf,b,'account-email-start',async(s,cur,now)=>{
   const a=cur.a;if(b.newEmail===a.canonicalEmail||await c('accounts').findOne({canonicalEmail:b.newEmail},{session:s,projection:{_id:1}}))fail();
   // Close only expired or no-longer-current requests; live pending requests
   // in a current session cannot be silently overwritten.
   const existing=await c('email_changes').findOne({identityId:a._id,open:true},{session:s});
   if(existing){
    const activeSession=await c('sessions').findOne({_id:existing.sessionId,identityId:a._id,sessionVersion:a.sessionVersion,revokedAt:null,expiresAt:{$gt:new Date(now)}},{session:s});
    if(policy.sameCurrentIdentity(existing,a)&&existing.expiresAt.valueOf()>now&&activeSession)fail();
    const x=await c('email_changes').updateOne({_id:existing._id,open:true,revision:existing.revision},terminal(existing.expiresAt.valueOf()<=now?'expired':'revoked',now),{session:s});if(x.modifiedCount!==1)fail();
   }
   const date=new Date(now),row={_id:oid(),identityId:a._id,sessionId:cur.row._id,oldEmail:a.canonicalEmail,newEmail:b.newEmail,oldEmailRevision:a.emailRevision,oldSessionVersion:a.sessionVersion,oldEmailVerifiedAt:a.emailVerifiedAt,requestedAt:date,expiresAt:new Date(now+TTL_MS),oldVerifiedAt:null,newVerifiedAt:null,state:'prepared',open:true,revision:0,consumedAt:null,closedAt:null,createdAt:date,updatedAt:date};
   challenges={old:createEmailChallenge(key,challengeCtx(row,'old'),now),new:createEmailChallenge(key,challengeCtx(row,'new'),now)};
   while(challenges.new.otp===challenges.old.otp)challenges.new=createEmailChallenge(key,challengeCtx(row,'new'),now);
   row.oldProof=challenges.old.record;row.newProof=challenges.new.record;
   await c('email_changes').insertOne(row,{session:s});await audit(s,'email_change_started','success',now,a._id,null,a._id);return row;
  });
  let accepted=false;
  try{
   await limit('email-change-global-day','global',30,time(),86400000);
   await limit('email-change-mailbox-day',r.oldEmail,4,time(),86400000);await limit('email-change-mailbox-day',r.newEmail,4,time(),86400000);
   // A current session is mandatory immediately before capture attempts.
   await txn(async s=>{const now=time(),cur=await session(s,bearer,csrf,now);await requestRow(s,cur,String(r._id),now,['prepared']);});
   const results=await Promise.all(['old','new'].map(side=>delivery.send({email:side==='old'?r.oldEmail:r.newEmail,purpose:policy.purpose(side),otp:challenges[side].otp,expiresAt:r.expiresAt.valueOf(),requestId:String(r._id)})));
   accepted=results.every(x=>x?.status==='accepted')&&time()<r.expiresAt.valueOf();
  }catch{}
  const next=await txn(async s=>{
   const now=time(),cur=await session(s,bearer,csrf,now),row=await requestRow(s,cur,String(r._id),now,['prepared']);
   await fenceSession(s,cur,now);await fenceAccount(s,cur.a,now);
   const x=await c('email_changes').findOneAndUpdate({_id:row._id,state:'prepared',open:true,revision:row.revision},accepted?{$set:{state:'awaiting_codes',updatedAt:new Date(now)},$inc:{revision:1}}:terminal('delivery_failed',now),{returnDocument:'after',session:s});if(!x)fail();return x;
  });
  if(!accepted)fail();return policy.dto(next);
 }
 async function verify(bearer,csrf,b){
  emailReady();if(!policy.validVerify(b)||!token(csrf))fail();await ready();
  return txn(async s=>{
   const now=time(),cur=await session(s,bearer,csrf,now),r=await requestRow(s,cur,b.requestId,now,['awaiting_codes']);
   await fenceSession(s,cur,now);await fenceAccount(s,cur.a,now);
   const field=b.side+'Proof',verifiedField=b.side+'VerifiedAt',p=r[field],other=b.side==='old'?'new':'old';
   if(!policy.proofActive(p,r,now))fail();
   const correct=matchesEmailChallenge(key,challengeCtx(r,b.side),p,b.code,now),attempts=p.attempts+1,closed=!correct&&attempts>=MAX_ATTEMPTS,date=new Date(now);
   const set={[field+'.attempts']:attempts,updatedAt:date,...(correct?{[field+'.consumedAt']:now,[verifiedField]:date,state:policy.proofVerified(r[other+'Proof'],r[other+'VerifiedAt'],r)?'verified':'awaiting_codes'}:{})};
   const update=closed?terminal('locked',now):{$set:set,$inc:{revision:1},...(correct?{$unset:{[field+'.digest']:''}}:{})};if(closed)update.$set[field+'.attempts']=attempts;
   const next=await c('email_changes').findOneAndUpdate({_id:r._id,state:r.state,open:true,revision:r.revision,[field+'.digest']:p.digest,[field+'.attempts']:p.attempts,[field+'.consumedAt']:null},update,{session:s,returnDocument:'after'});if(!next)fail();return policy.dto(next);
  });
 }
 async function commit(bearer,csrf,b){
  emailReady();if(!exact(b,['requestId','expectedRevision','currentPassword','authenticatorCode'])||!id(b.requestId)||!revision(b.expectedRevision))fail();
  return withFresh(bearer,csrf,b,'account-email-commit',async(s,cur,now)=>{
   const a=cur.a,r=await requestRow(s,cur,b.requestId,now,['verified']);
   if(!policy.canCommit(r,a,b.expectedRevision,now)||!revision(a.sessionVersion)||!revision(a.emailRevision)||await c('accounts').findOne({canonicalEmail:r.newEmail},{session:s,projection:{_id:1}}))fail();
   const date=new Date(now),receipt={identityId:a._id,previousEmailRevision:a.emailRevision,newEmailRevision:a.emailRevision+1,previousSessionVersion:a.sessionVersion,newSessionVersion:a.sessionVersion+1,requestRevision:r.revision,changedAt:date};
   const u=await c('accounts').updateOne({_id:a._id,canonicalEmail:r.oldEmail,disabled:false,emailRevision:r.oldEmailRevision,sessionVersion:r.oldSessionVersion,emailVerifiedAt:r.oldEmailVerifiedAt},{$set:{canonicalEmail:r.newEmail,emailVerifiedAt:r.newVerifiedAt,updatedAt:date},$inc:{emailRevision:1,sessionVersion:1}},{session:s});if(u.modifiedCount!==1)fail();
   const changed=await c('email_changes').findOneAndUpdate({_id:r._id,state:'verified',open:true,revision:r.revision},{$set:{state:'changed',open:false,closedAt:date,consumedAt:date,updatedAt:date,changeReceipt:receipt},$inc:{revision:1}},{session:s,returnDocument:'after'});if(!changed)fail();
   await invalidateIdentityProofs(c,s,a._id,now,{exceptRequestId:r._id});await audit(s,'email_change_completed','success',now,a._id,null,a._id);
   return {status:'changed',requestId:String(r._id),revision:changed.revision};
  });
 }
 async function revoke(bearer,csrf,b){
  emailReady();if(!policy.validDecision(b)||!token(csrf))fail();await ready();
  return txn(async s=>{const now=time(),cur=await session(s,bearer,csrf,now),r=await requestRow(s,cur,b.requestId,now,['prepared','awaiting_codes','verified']);if(r.revision!==b.expectedRevision)fail();await fenceSession(s,cur,now);await fenceAccount(s,cur.a,now);
   const next=await c('email_changes').findOneAndUpdate({_id:r._id,open:true,revision:r.revision},terminal('revoked',now),{session:s,returnDocument:'after'});if(!next)fail();await audit(s,'email_change_revoked','success',now,cur.a._id,null,cur.a._id);return policy.dto(next);
  });
 }
 async function status(bearer,b){
  emailReady();if(!exact(b,['requestId'])||!id(b.requestId))fail();await ready();return txn(async s=>{const now=time(),cur=await session(s,bearer,undefined,now);const r=await c('email_changes').findOne({_id:objectId(b.requestId),identityId:cur.a._id,sessionId:cur.row._id},{session:s});if(!r||!sameSession(r,cur))fail();const dto=policy.dto(r);return r.open&&r.expiresAt.valueOf()<=now?{...dto,state:'expired'}:dto;});
 }
 async function changePassword(bearer,csrf,b){
  if(!exact(b,['currentPassword','newPassword','authenticatorCode'])||!strongPassword(b.newPassword)||b.currentPassword===b.newPassword)fail();
  // Authentication proof is always checked before computing the new hash.
  return withFresh(bearer,csrf,b,'account-password-change',async(s,cur,now,proof)=>{
   const a=cur.a;if(!revision(a.sessionVersion)||await comparePassword(b.newPassword,proof.c.passwordHash))fail();
   const hash=await hashPassword(b.newPassword),date=new Date(now);
   const u=await c('credentials').updateOne({_id:proof.c._id,identityId:a._id,active:true,passwordHash:proof.c.passwordHash,lastStep:proof.step},{$set:{passwordHash:hash,passwordChangedAt:date,updatedAt:date}},{session:s});if(u.modifiedCount!==1)fail();
   const x=await c('accounts').updateOne({_id:a._id,disabled:false,sessionVersion:a.sessionVersion,emailRevision:a.emailRevision},{$inc:{sessionVersion:1},$set:{updatedAt:date}},{session:s});if(x.modifiedCount!==1)fail();
   await invalidateIdentityProofs(c,s,a._id,now);await audit(s,'password_changed','success',now,a._id,null,a._id);return {status:'changed'};
  });
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch(e){if(e?.code==='THROTTLED')throw e;fail();}};
 // A global account can span schools; no local owner is an account recovery
 // authority. No account-specific lookup or recovery mutation is implemented.
 const recoveryPolicy=()=>Object.freeze({status:'manual_review_required',automaticRecovery:false,reason:'INDEPENDENT_IDENTITY_AND_SECURITY_REVIEW_REQUIRED'});
 return Object.freeze({emailEnabled:enabled,start:safe(start),verify:safe(verify),commit:safe(commit),revoke:safe(revoke),status:safe(status),changePassword:safe(changePassword),recoveryPolicy,dispose:()=>key?.fill(0)});
}
module.exports={createPilotAccountSecurity,createAccountSecurityCapture,isAccountSecurityCapture,invalidateIdentityProofs};
