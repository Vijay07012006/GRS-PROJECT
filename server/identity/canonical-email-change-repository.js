'use strict';
const {randomBytes,timingSafeEqual}=require('node:crypto'),bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Credential=require('../model/CanonicalCredentialFixture'),Change=require('../model/CanonicalEmailChangeRequest'),Invite=require('../model/CanonicalStaffInvitation');
const {createRepository}=require('../workflow/repository');
const {createDisposableIdentityGuard}=require('./disposable-identity-guard');
const {createCanonicalFixtureProofBoundary,accountProjection}=require('./canonical-fixture-proof-boundary');
const {createEmailChallenge,matchesEmailChallenge,TTL_MS,MAX_ATTEMPTS}=require('./email-challenge');
const {fail}=require('./policy');
const {validStart,validVerify,validDecision,context,purpose,sameCurrentIdentity,openRequest,proofActive,proofVerified,canCommit,dto}=require('./canonical-email-change-policy');
const projection='_id identityId oldEmailRevision oldSessionVersion oldEmailVerifiedAt requestedAt expiresAt oldVerifiedAt newVerifiedAt state open revision consumedAt closedAt +oldEmail +newEmail +oldProof +newProof +changeReceipt';
const exactIndex=async(model,key,{unique=true,partial=null}={})=>(await model.collection.indexes()).some(i=>(i.unique===true)===unique&&!i.sparse&&JSON.stringify(i.key)===JSON.stringify(key)&&JSON.stringify(i.partialFilterExpression??null)===JSON.stringify(partial));
const clearDigests={'oldProof.digest':1,'newProof.digest':1};
function proofMatch(side,p){
 const prefix=side+'Proof.';
 return {[prefix+'challengeId']:p.challengeId,[prefix+'issuedAt']:p.issuedAt,[prefix+'expiresAt']:p.expiresAt,[prefix+'attempts']:p.attempts,[prefix+'consumedAt']:p.consumedAt,
  [prefix+'digest']:p.digest===undefined?{$exists:false}:p.digest};
}
function matchRequest(r){
 return {_id:r._id,identityId:r.identityId,oldEmail:r.oldEmail,newEmail:r.newEmail,oldEmailRevision:r.oldEmailRevision,oldSessionVersion:r.oldSessionVersion,oldEmailVerifiedAt:r.oldEmailVerifiedAt,
  requestedAt:r.requestedAt,expiresAt:r.expiresAt,state:r.state,open:true,revision:r.revision,consumedAt:null,oldVerifiedAt:r.oldVerifiedAt,newVerifiedAt:r.newVerifiedAt,
  changeReceipt:{$exists:false},...proofMatch('old',r.oldProof),...proofMatch('new',r.newProof)};
}
function createCanonicalEmailChangeRepository({marker,emailKey,mfaMaterial,clock=Date.now,passwords=bcrypt}={},scoped=createRepository()){
 const disposableReady=createDisposableIdentityGuard(marker,'Canonical identity');
 if(!Buffer.isBuffer(emailKey)||emailKey.length!==32||!Buffer.isBuffer(mfaMaterial)||mfaMaterial.length!==32||timingSafeEqual(emailKey,mfaMaterial)||typeof clock!=='function')throw Error('Synthetic email change configuration unavailable');
 const deliveries=new WeakMap();
 async function ready(){
  await disposableReady();
  if(!await exactIndex(Account,{canonicalEmail:1})||!await exactIndex(Credential,{identityId:1})||!await exactIndex(Change,{identityId:1},{partial:{open:true}})||
   !await exactIndex(Invite,{institutionId:1,targetEmail:1},{partial:{open:true}})||!await exactIndex(Invite,{targetIdentityId:1,open:1},{unique:false}))throw Error('Synthetic email change indexes unavailable');
 }
 const boundary=createCanonicalFixtureProofBoundary({marker,ready,scoped,mfaMaterial,clock,passwords});
 const load=(requestId,identityId,s)=>Change.findOne({_id:requestId,identityId}).select(projection).session(s).lean();
 const update=(match,changes,s)=>Change.findOneAndUpdate(match,changes,{session:s,returnDocument:'after',runValidators:true}).select(projection).lean();
 // Close only stale/expired open requests for the same authenticated identity; never
 // release or alter another person's address reservation or school role.
 async function closeStale(a,s,now){
  const base={identityId:a._id,open:true,revision:{$lt:Number.MAX_SAFE_INTEGER}};
  await Change.updateMany({...base,expiresAt:{$lte:new Date(now)}},{$set:{state:'expired',open:false,closedAt:new Date(now)},$unset:clearDigests,$inc:{revision:1}},{session:s,runValidators:true});
  await Change.updateMany({...base,$or:[{oldEmailRevision:{$ne:a.emailRevision}},{oldSessionVersion:{$ne:a.sessionVersion}},{oldEmail:{$ne:a.canonicalEmail}},{oldEmailVerifiedAt:{$ne:a.emailVerifiedAt}}]},{$set:{state:'revoked',open:false,closedAt:new Date(now)},$unset:clearDigests,$inc:{revision:1}},{session:s,runValidators:true});
 }
 return {
  authenticate:boundary.authenticate,
  async start(token,b){
   if(!validStart(b))fail('INVALID_INPUT');const proof=boundary.take(token),requestId=randomBytes(12).toString('hex');await ready();
   // Random challenge creation inside this retryable callback has no external effect;
   // the only delivered pair is the exact committed request returned below.
   const prepared=await scoped.transaction(async s=>{
    const now=clock(),a=await boundary.consumeProof(proof,s,now),identityId=String(a._id);
    if(b.newEmail===a.canonicalEmail||a.emailRevision>=Number.MAX_SAFE_INTEGER||a.sessionVersion>=Number.MAX_SAFE_INTEGER)fail('EMAIL_CHANGE_UNAVAILABLE');
    await closeStale(a,s,now);
    const old=createEmailChallenge(emailKey,context(identityId,requestId,'old',a.canonicalEmail),now);
    let next;for(let i=0;i<4;i++){next=createEmailChallenge(emailKey,context(identityId,requestId,'new',b.newEmail),now);if(next.otp!==old.otp&&next.record.challengeId!==old.record.challengeId)break;}
    // Even a rare random equal code must not allow possession of one mailbox to
    // satisfy both sides. Fail closed without inserting an ambiguous pair.
    if(!next||next.otp===old.otp||next.record.challengeId===old.record.challengeId)fail('EMAIL_CHANGE_UNAVAILABLE');
    try{
     await Change.create([{_id:requestId,identityId:a._id,oldEmail:a.canonicalEmail,newEmail:b.newEmail,oldEmailRevision:a.emailRevision,oldSessionVersion:a.sessionVersion,oldEmailVerifiedAt:a.emailVerifiedAt,
      requestedAt:new Date(now),expiresAt:new Date(now+TTL_MS),oldProof:old.record,newProof:next.record,state:'prepared',open:true}],{session:s});
    }catch(e){if(e?.code===11000)fail('EMAIL_CHANGE_UNAVAILABLE');throw e;}
    return {identityId,oldChallengeId:old.record.challengeId,newChallengeId:next.record.challengeId,deliveries:[
     {side:'old',email:a.canonicalEmail,purpose:purpose('old'),otp:old.otp,expiresAt:old.record.expiresAt},
     {side:'new',email:b.newEmail,purpose:purpose('new'),otp:next.otp,expiresAt:next.record.expiresAt}]};
   });
   const transportToken=Object.freeze({});
   deliveries.set(transportToken,{requestId,identityId:prepared.identityId,oldChallengeId:prepared.oldChallengeId,newChallengeId:prepared.newChallengeId});
   return {transportToken,deliveries:prepared.deliveries};
  },
  async settle(token,outcome){
   if(!['accepted','failed'].includes(outcome))fail('INVALID_INPUT');
   const scope=token&&typeof token==='object'?deliveries.get(token):undefined;if(!scope)fail('EMAIL_CHANGE_UNAVAILABLE');deliveries.delete(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),r=await load(scope.requestId,scope.identityId,s);
    if(!openRequest(r,now)||r.state!=='prepared'||r.oldProof.challengeId!==scope.oldChallengeId||r.newProof.challengeId!==scope.newChallengeId||
     !proofActive(r.oldProof,r,now)||!proofActive(r.newProof,r,now))fail('EMAIL_CHANGE_UNAVAILABLE');
    const a=await Account.findOneAndUpdate({_id:r.identityId,disabled:false,canonicalEmail:r.oldEmail,emailRevision:r.oldEmailRevision,sessionVersion:r.oldSessionVersion,emailVerifiedAt:r.oldEmailVerifiedAt},{$inc:{fence:1}},{session:s,returnDocument:'after'}).select(accountProjection).lean();
    if(!sameCurrentIdentity(r,a))fail('EMAIL_CHANGE_UNAVAILABLE');
    const failed=outcome==='failed',result=await update(matchRequest(r),{$set:{state:failed?'delivery_failed':'awaiting_codes',...(failed?{open:false,closedAt:new Date(now)}:{})},$inc:{revision:1},...(failed?{$unset:clearDigests}:{})},s);
    if(!result)fail('EMAIL_CHANGE_UNAVAILABLE');return dto(result);
   });
  },
  async verify(token,b){
   if(!validVerify(b))fail('INVALID_INPUT');const proof=boundary.take(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),a=await boundary.consumeProof(proof,s,now),r=await load(b.requestId,a._id,s);
    if(!sameCurrentIdentity(r,a)||!openRequest(r,now)||r.state!=='awaiting_codes')fail('EMAIL_CHANGE_UNAVAILABLE');
    const side=b.side,other=side==='old'?'new':'old',p=r[side+'Proof'],q=r[other+'Proof'],otherVerifiedAt=r[other+'VerifiedAt'];
    if(r[side+'VerifiedAt']!==null||!proofActive(p,r,now))fail('EMAIL_CHANGE_UNAVAILABLE');
    const otherVerified=proofVerified(q,otherVerifiedAt,r);
    if(!otherVerified&&(otherVerifiedAt!==null||!proofActive(q,r,now)))fail('EMAIL_CHANGE_UNAVAILABLE');
    const correct=matchesEmailChallenge(emailKey,context(String(a._id),b.requestId,side,r[side+'Email']),p,b.code,now);
    const prefix=side+'Proof.',attempts=p.attempts+1,set={[prefix+'attempts']:attempts};let unset;
    if(correct){set[prefix+'consumedAt']=now;set[side+'VerifiedAt']=new Date(now);set.state=otherVerified?'verified':'awaiting_codes';unset={[prefix+'digest']:1};}
    else if(attempts>=MAX_ATTEMPTS){set.state='locked';set.open=false;set.closedAt=new Date(now);unset=clearDigests;}
    const result=await update(matchRequest(r),{$set:set,$inc:{revision:1},...(unset?{$unset:unset}:{})},s);
    if(!result)fail('EMAIL_CHANGE_UNAVAILABLE');return correct?dto(result):false;
   });
  },
  async commit(token,b){
   if(!validDecision(b))fail('INVALID_INPUT');const proof=boundary.take(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),a=await boundary.consumeProof(proof,s,now),r=await load(b.requestId,a._id,s);
    if(!canCommit(r,a,b.expectedRevision,now))fail('EMAIL_CHANGE_UNAVAILABLE');
    // Global canonical email uniqueness is enforced by the existing account index;
    // do not expose a conflicting identity or permit partial request consumption.
    try{
     const account=await Account.updateOne({_id:a._id,disabled:false,canonicalEmail:r.oldEmail,emailRevision:r.oldEmailRevision,sessionVersion:r.oldSessionVersion,emailVerifiedAt:r.oldEmailVerifiedAt},
      {$set:{canonicalEmail:r.newEmail,emailVerifiedAt:r.newVerifiedAt},$inc:{emailRevision:1,sessionVersion:1,fence:1}},{session:s,runValidators:true});
     if(account.modifiedCount!==1)fail('EMAIL_CHANGE_UNAVAILABLE');
    }catch(e){if(e?.code===11000)fail('EMAIL_CHANGE_UNAVAILABLE');throw e;}
    const result=await update(matchRequest(r),{$set:{state:'changed',open:false,closedAt:new Date(now),consumedAt:new Date(now),changeReceipt:{identityId:a._id,previousEmailRevision:a.emailRevision,newEmailRevision:a.emailRevision+1,previousSessionVersion:a.sessionVersion,newSessionVersion:a.sessionVersion+1,requestRevision:r.revision,changedAt:new Date(now)}},$inc:{revision:1}},s);
    if(!result)fail('EMAIL_CHANGE_UNAVAILABLE');
    // Every open invitation addressed to this stable recipient was bound to the
    // previous address/session epoch. Close only those targeted open invitations,
    // never accepted memberships or unrelated schools/users.
    const revoked=await Invite.updateMany({targetIdentityId:a._id,open:true,consumedAt:null,state:{$in:['prepared','awaiting_code','email_verified']},revision:{$lt:Number.MAX_SAFE_INTEGER}},
     {$set:{state:'revoked',open:false,closedAt:new Date(now)},$unset:{'challenge.digest':1},$inc:{revision:1}},{session:s,runValidators:true});
    if(await Invite.exists({targetIdentityId:a._id,open:true}).session(s))fail('EMAIL_CHANGE_UNAVAILABLE');
    return {...dto(result),identityId:String(a._id),emailRevision:a.emailRevision+1,sessionVersion:a.sessionVersion+1,reauthenticate:true,closedInvitations:revoked.modifiedCount};
   });
  },
  async revoke(token,b){
   if(!validDecision(b))fail('INVALID_INPUT');const proof=boundary.take(token);await ready();
   return scoped.transaction(async s=>{
    const now=clock(),a=await boundary.consumeProof(proof,s,now),r=await load(b.requestId,a._id,s);
    if(!sameCurrentIdentity(r,a)||r.open!==true||r.consumedAt!==null||r.revision!==b.expectedRevision||!r.oldProof||!r.newProof)fail('EMAIL_CHANGE_UNAVAILABLE');
    const result=await update(matchRequest(r),{$set:{state:'revoked',open:false,closedAt:new Date(now)},$unset:clearDigests,$inc:{revision:1}},s);
    if(!result)fail('EMAIL_CHANGE_UNAVAILABLE');return dto(result);
   });
  }
 };
}
module.exports={createCanonicalEmailChangeRepository};
