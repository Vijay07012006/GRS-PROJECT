'use strict';
const {randomBytes,timingSafeEqual}=require('node:crypto'),bcrypt=require('bcrypt');
const {validCredentialBody,verifyFixtureCredential}=require('./canonical-invite-proof');
const Account=require('../model/CanonicalAccount'),Membership=require('../model/CanonicalStaffMembership'),Invite=require('../model/CanonicalStaffInvitation'),Credential=require('../model/CanonicalCredentialFixture'),College=require('../model/collage');
const {OwnerGrantFixture:Grant,OwnerAuthorityFixture:Authority}=require('../model/CanonicalOwnerFixture');
const {createRepository}=require('../workflow/repository');
const {createDisposableIdentityGuard}=require('./disposable-identity-guard');
const {isAuthenticatedIdentity,validCanonicalAuth,planStaffMembershipBinding,INVITE_MAX_MS}=require('./canonical-identity-policy');
const {MAX_ATTEMPTS,TTL_MS,createEmailChallenge,matchesEmailChallenge}=require('./email-challenge');
const {id,exact,syntheticKey,fail}=require('./policy');
const {staffRoles}=require('../institution/membership-policy');
const validMs=v=>Number.isSafeInteger(v)&&v>=0,revision=v=>validMs(v)&&v<Number.MAX_SAFE_INTEGER;
const dateOK=(v,now)=>v instanceof Date&&validMs(v.valueOf())&&v.valueOf()<=now;
const activeAccount=(a,now)=>a&&a.disabled===false&&syntheticKey(a.canonicalEmail)&&dateOK(a.emailVerifiedAt,now)&&validMs(a.emailRevision)&&validMs(a.sessionVersion);
const activeChallenge=(c,now)=>c&&validMs(now)&&validMs(c.issuedAt)&&validMs(c.expiresAt)&&c.expiresAt-c.issuedAt===TTL_MS&&c.issuedAt<=now&&now<c.expiresAt&&c.consumedAt===null&&validMs(c.attempts)&&c.attempts<MAX_ATTEMPTS&&/^[a-f0-9]{48}$/.test(c.challengeId)&&typeof c.digest==='string'&&/^[a-f0-9]{64}$/.test(c.digest);
const openInvite=(i,now)=>i?.open===true&&revision(i.revision)&&i.consumedAt===null&&dateOK(i.issuedAt,now)&&i.expiresAt instanceof Date&&i.expiresAt.valueOf()>now&&i.expiresAt-i.issuedAt<=INVITE_MAX_MS;
const privateProjection='_id institutionId targetIdentityId role issuerIdentityId issuerGrantId issuerGrantRevision issuerMembershipId issuerMembershipRevision issuedAt expiresAt state open revision emailVerifiedAt emailProofConsumedAt consumedAt closedAt +targetEmail +challenge +emailProofChallengeId +emailProofPurpose +verifiedIdentityId +verifiedEmailRevision +verifiedSessionVersion +acceptanceReceipt';
const accountProjection='_id disabled emailRevision sessionVersion emailVerifiedAt +canonicalEmail';
const credentialProjection='_id identityId active lastStep +passwordHash +mfaCipher';
const credentialFields=Object.freeze(['passwordHash','mfaCipher','lastStep']);
const sameCredential=(a,b)=>Boolean(a&&b&&String(a._id)===String(b._id)&&String(a.identityId)===String(b.identityId)&&a.active===true&&b.active===true&&credentialFields.every(k=>a[k]===b[k]));
const sameAccount=(a,b)=>Boolean(a&&b&&String(a._id)===String(b._id)&&a.canonicalEmail===b.canonicalEmail&&a.emailRevision===b.emailRevision&&a.sessionVersion===b.sessionVersion&&a.emailVerifiedAt?.valueOf()===b.emailVerifiedAt?.valueOf());
const PURPOSE='staff-invite-email-verification';
const context=(org,invitationId,email)=>({institutionId:org,pendingId:invitationId,email,purpose:PURPOSE});
const validRequest=b=>exact(b,['institutionId','invitationId','expectedRevision'])&&id(b.institutionId)&&id(b.invitationId)&&revision(b.expectedRevision);
const dto=i=>({invitationId:String(i._id),institutionId:String(i.institutionId),role:i.role,state:i.state,revision:i.revision,expiresAt:i.expiresAt});
const exactUnique=async(model,key,partial=null)=>(await model.collection.indexes()).some(i=>i.unique===true&&!i.sparse&&JSON.stringify(i.key)===JSON.stringify(key)&&JSON.stringify(i.partialFilterExpression??null)===JSON.stringify(partial));
function createCanonicalStaffInviteRepository({marker,emailKey,mfaMaterial,clock=Date.now,passwords=bcrypt}={},scoped=createRepository()){
 const disposableReady=createDisposableIdentityGuard(marker,'Canonical identity');
 if(!Buffer.isBuffer(emailKey)||emailKey.length!==32||!Buffer.isBuffer(mfaMaterial)||mfaMaterial.length!==32||timingSafeEqual(emailKey,mfaMaterial)||typeof clock!=='function')throw Error('Synthetic invite configuration unavailable');
 const proofs=new WeakMap(),transports=new WeakMap();
 function mint(map,value){const token=Object.freeze({});map.set(token,value);return token;}
 function take(map,token,code){const value=token&&typeof token==='object'?map.get(token):undefined;if(!value)fail(code);map.delete(token);return value;}

 async function ready(){
  await disposableReady();
  for(const [model,key,partial] of [[Account,{canonicalEmail:1}],[Membership,{institutionId:1,identityId:1}],[Membership,{sourceInvitationId:1}],[Credential,{identityId:1}],[Grant,{institutionId:1}],[Authority,{institutionId:1,identityId:1}],[Invite,{institutionId:1,targetEmail:1},{open:true}]])
   if(!await exactUnique(model,key,partial))throw Error('Synthetic invitation indexes unavailable');
 }
 const loadInvite=(org,id,s)=>Invite.findOne({_id:id,institutionId:org}).select(privateProjection).session(s).lean();
 async function fenceAccount(filter,s,now){
  const row=await Account.findOneAndUpdate({...filter,disabled:false},{$inc:{fence:1}},{session:s,returnDocument:'after'}).select(accountProjection).lean();
  if(!activeAccount(row,now))fail('INVITE_UNAVAILABLE');return row;
 }
 async function consumeProof(p,s,now){
  const a=p?.auth,snapshot=p?.snapshot,step=p?.step;
  if(!validCanonicalAuth(a)||!snapshot||!validMs(now)||!validMs(step)||Math.abs(step-Math.floor(now/30000))>1)fail('AUTH_PROOF_FAILED');
  const row=await Account.findOneAndUpdate({_id:a.identityId,disabled:false,sessionVersion:a.sessionVersion},{$inc:{fence:1}},{session:s,returnDocument:'after'}).select(accountProjection).lean();
  if(!isAuthenticatedIdentity(a,row,now)||!sameAccount(row,snapshot.account))fail('AUTH_PROOF_FAILED');
  const c=await Credential.findOne({identityId:a.identityId,active:true}).select(credentialProjection).session(s).lean();
  if(!sameCredential(c,snapshot.credential)||!Number.isSafeInteger(c.lastStep)||step<=c.lastStep)fail('AUTH_PROOF_FAILED');
  const match=Object.fromEntries(credentialFields.map(k=>[k,c[k]]));
  if((await Credential.updateOne({_id:c._id,identityId:a.identityId,active:true,...match},{$set:{lastStep:step}},{session:s,runValidators:true})).modifiedCount!==1)fail('AUTH_PROOF_FAILED');
  return row;
 }
 async function owner(org,identityId,s,now,expected=null){
  if(!await College.exists({_id:org}).session(s))fail('INVITE_UNAVAILABLE');
  const account=await fenceAccount({_id:identityId},s,now);
  const gf={institutionId:org,identityId,active:true,verifiedAt:{$type:'date',$lte:new Date(now)},...(expected?{_id:expected.issuerGrantId,revision:expected.issuerGrantRevision}:{})};
  const mf={institutionId:org,identityId,active:true,role:'InstitutionAdmin',verifiedAt:{$type:'date',$lte:new Date(now)},...(expected?{_id:expected.issuerMembershipId,revision:expected.issuerMembershipRevision}:{})};
  const g=await Grant.findOneAndUpdate(gf,{$inc:{fence:1}},{session:s,returnDocument:'after'}).lean(),m=await Authority.findOneAndUpdate(mf,{$inc:{fence:1}},{session:s,returnDocument:'after'}).lean();
  if(!g||!m||!revision(g.revision)||!revision(m.revision))fail('INVITE_UNAVAILABLE');
  return {identityId:String(account._id),institutionId:org,grantId:String(g._id),grantRevision:g.revision,grantActive:true,accountActive:true,membershipId:String(m._id),membershipRevision:m.revision,membershipActive:true,membershipRole:m.role,grantVerifiedAt:g.verifiedAt,membershipVerifiedAt:m.verifiedAt};
 }
 const challengeMatch=(i,now)=>({_id:i._id,institutionId:i.institutionId,targetIdentityId:i.targetIdentityId,targetEmail:i.targetEmail,open:true,state:i.state,revision:i.revision,consumedAt:null,'challenge.challengeId':i.challenge.challengeId,'challenge.digest':i.challenge.digest,'challenge.attempts':i.challenge.attempts,'challenge.consumedAt':null,'challenge.issuedAt':i.challenge.issuedAt,'challenge.expiresAt':{$eq:i.challenge.expiresAt,$gt:now}});
 async function update(filter,patch,s){
  return Invite.findOneAndUpdate(filter,patch,{session:s,runValidators:true,returnDocument:'after'}).select(privateProjection).lean();
 }
 return {
  async authenticate(credentialBody){
   if(!validCredentialBody(credentialBody))fail('AUTH_PROOF_FAILED');await ready();
   const subject={identityId:credentialBody.identityId,sessionVersion:credentialBody.sessionVersion};
   const snapshot=await scoped.transaction(async s=>{
    const account=await Account.findOne({_id:subject.identityId,disabled:false,sessionVersion:subject.sessionVersion}).select(accountProjection).session(s).lean();
    const credential=await Credential.findOne({identityId:subject.identityId,active:true}).select(credentialProjection).session(s).lean();
    if(!account||!credential)fail('AUTH_PROOF_FAILED');return {account,credential};
   });
   return mint(proofs,await verifyFixtureCredential(credentialBody,snapshot,{mfaMaterial,clock,passwords}));
  },
  async issue(token,b){
   if(!exact(b,['institutionId','targetEmail','role'])||!id(b.institutionId)||!syntheticKey(b.targetEmail)||!staffRoles.includes(b.role))fail('INVALID_INPUT');
   const proof=take(proofs,token,'AUTH_PROOF_FAILED'),invitationId=randomBytes(12).toString('hex');
   const {otp,record}=createEmailChallenge(emailKey,context(b.institutionId,invitationId,b.targetEmail),clock());
   await ready();
   await scoped.transaction(async s=>{
    const now=clock(),actor=await consumeProof(proof,s,now),g=await owner(b.institutionId,String(actor._id),s,now);
    if(!activeChallenge(record,now)||record.issuedAt>now||g.grantVerifiedAt.valueOf()>record.issuedAt||g.membershipVerifiedAt.valueOf()>record.issuedAt||!validMs(record.issuedAt+INVITE_MAX_MS))fail('INVITE_UNAVAILABLE');
    const target=await fenceAccount({canonicalEmail:b.targetEmail},s,now);
    if(String(target._id)===String(actor._id)||await Membership.exists({institutionId:b.institutionId,identityId:target._id}).session(s))fail('INVITE_UNAVAILABLE');
    try{
     await Invite.create([{_id:invitationId,institutionId:b.institutionId,targetIdentityId:target._id,targetEmail:b.targetEmail,role:b.role,
      issuerIdentityId:g.identityId,issuerGrantId:g.grantId,issuerGrantRevision:g.grantRevision,issuerMembershipId:g.membershipId,issuerMembershipRevision:g.membershipRevision,
      issuedAt:new Date(record.issuedAt),expiresAt:new Date(record.issuedAt+INVITE_MAX_MS),state:'prepared',open:true,challenge:record}],{session:s});
    }catch(e){if(e?.code===11000)fail('INVITE_UNAVAILABLE');throw e;}
   });
   return {transportToken:mint(transports,{org:b.institutionId,invitationId,cid:record.challengeId}),delivery:{email:b.targetEmail,otp,purpose:PURPOSE,expiresAt:record.expiresAt}};
  },
  async settle(token,outcome){
   if(!['accepted','failed'].includes(outcome))fail('INVALID_INPUT');
   const {org,invitationId,cid}=take(transports,token,'INVITE_UNAVAILABLE');await ready();
   return scoped.transaction(async s=>{
    const now=clock(),i=await loadInvite(org,invitationId,s);
    if(!openInvite(i,now)||i.state!=='prepared'||i.challenge?.challengeId!==cid||!activeChallenge(i.challenge,now))fail('INVITE_UNAVAILABLE');
    const result=await update(challengeMatch(i,now),{$set:{state:outcome==='accepted'?'awaiting_code':'delivery_failed',...(outcome==='failed'?{open:false,closedAt:new Date(now)}:{})},$inc:{revision:1},...(outcome==='failed'?{$unset:{'challenge.digest':1}}:{})},s);
    if(!result)fail('INVITE_UNAVAILABLE');return dto(result);
   });
  },
  async verify(token,b){
   if(!exact(b,['institutionId','invitationId','code'])||!id(b.institutionId)||!id(b.invitationId)||typeof b.code!=='string'||!/^\d{6}$/.test(b.code))fail('INVALID_INPUT');
   const proof=take(proofs,token,'AUTH_PROOF_FAILED');await ready();
   return scoped.transaction(async s=>{
    const now=clock(),recipient=await consumeProof(proof,s,now),i=await loadInvite(b.institutionId,b.invitationId,s);
    if(!openInvite(i,now)||i.state!=='awaiting_code'||!activeChallenge(i.challenge,now)||String(i.targetIdentityId)!==String(recipient._id)||i.targetEmail!==recipient.canonicalEmail)fail('INVITE_UNAVAILABLE');
    await owner(b.institutionId,String(i.issuerIdentityId),s,now,i);
    const correct=matchesEmailChallenge(emailKey,context(b.institutionId,b.invitationId,i.targetEmail),i.challenge,b.code,now),next=i.challenge.attempts+1,set={'challenge.attempts':next};let unset;
    if(correct){Object.assign(set,{state:'email_verified',emailVerifiedAt:new Date(now),emailProofChallengeId:i.challenge.challengeId,emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:new Date(now),verifiedIdentityId:recipient._id,verifiedEmailRevision:recipient.emailRevision,verifiedSessionVersion:recipient.sessionVersion,'challenge.consumedAt':now});unset={'challenge.digest':1};}
    else if(next>=MAX_ATTEMPTS){Object.assign(set,{state:'locked',open:false,closedAt:new Date(now)});unset={'challenge.digest':1};}
    const result=await update(challengeMatch(i,now),{$set:set,$inc:{revision:1},...(unset?{$unset:unset}:{})},s);
    if(!result)fail('INVITE_UNAVAILABLE');return correct?dto(result):false;
   });
  },
  async accept(token,b){
   if(!validRequest(b))fail('INVALID_INPUT');const proof=take(proofs,token,'AUTH_PROOF_FAILED');await ready();
   return scoped.transaction(async s=>{
    const now=clock(),recipient=await consumeProof(proof,s,now),i=await loadInvite(b.institutionId,b.invitationId,s),c=i?.challenge;
    if(!openInvite(i,now)||i.state!=='email_verified'||String(i.targetIdentityId)!==String(recipient._id)||!c||c.digest!==undefined||
     !validMs(c.issuedAt)||!validMs(c.expiresAt)||c.expiresAt-c.issuedAt!==TTL_MS||!validMs(c.consumedAt)||c.consumedAt<c.issuedAt||c.consumedAt>=c.expiresAt||
     !validMs(c.attempts)||c.attempts<1||c.attempts>MAX_ATTEMPTS||c.challengeId!==i.emailProofChallengeId||i.emailProofConsumedAt?.valueOf()!==c.consumedAt)fail('INVITE_UNAVAILABLE');
    const issuer=await owner(b.institutionId,String(i.issuerIdentityId),s,now,i);
    const {membership,consume}=planStaffMembershipBinding({auth:proof.auth,identity:recipient,invitation:i,issuer,request:b,now});
    let created;try{[created]=await Membership.create([membership],{session:s});}catch(e){if(e?.code===11000)fail('INVITE_UNAVAILABLE');throw e;}
    const match={_id:consume.invitationId,institutionId:consume.institutionId,targetIdentityId:recipient._id,open:true,revision:consume.expectedRevision,state:consume.state,targetEmail:consume.targetEmail,role:consume.role,
     verifiedIdentityId:consume.verifiedIdentityId,verifiedEmailRevision:consume.verifiedEmailRevision,verifiedSessionVersion:consume.verifiedSessionVersion,emailProofChallengeId:consume.emailProofChallengeId,emailProofPurpose:consume.emailProofPurpose,emailProofConsumedAt:consume.emailProofConsumedAt,
     issuerIdentityId:consume.issuerIdentityId,issuerGrantId:consume.issuerGrantId,issuerGrantRevision:consume.issuerGrantRevision,issuerMembershipId:consume.issuerMembershipId,issuerMembershipRevision:consume.issuerMembershipRevision,
     issuedAt:consume.issuedAt,expiresAt:{$eq:consume.expiresAt,$gt:new Date(now)},emailVerifiedAt:consume.emailVerifiedAt,consumedAt:null,'challenge.challengeId':c.challengeId,'challenge.consumedAt':c.consumedAt,'challenge.digest':{$exists:false}};
    const result=await update(match,{$set:{state:'accepted',open:false,closedAt:new Date(now),consumedAt:new Date(now),acceptanceReceipt:{membershipId:created._id,identityId:recipient._id,acceptedAt:new Date(now),acceptedRevision:i.revision}},$inc:{revision:1}},s);
    // Throw to roll back membership insertion and credential step if CAS fails.
    if(!result)fail('INVITE_UNAVAILABLE');return {...dto(result),membershipId:String(created._id)};
   });
  },
  async revoke(token,b){
   if(!validRequest(b))fail('INVALID_INPUT');const proof=take(proofs,token,'AUTH_PROOF_FAILED');await ready();
   return scoped.transaction(async s=>{
    const now=clock(),actor=await consumeProof(proof,s,now),i=await loadInvite(b.institutionId,b.invitationId,s);
    if(!i||i.open!==true||i.consumedAt!==null||i.revision!==b.expectedRevision||!revision(i.revision)||String(i.issuerIdentityId)!==String(actor._id))fail('INVITE_UNAVAILABLE');
    await owner(b.institutionId,String(actor._id),s,now,i);
    const result=await update({_id:i._id,institutionId:b.institutionId,open:true,state:i.state,revision:i.revision,consumedAt:null},{$set:{state:'revoked',open:false,closedAt:new Date(now)},$unset:{'challenge.digest':1},$inc:{revision:1}},s);
    if(!result)fail('INVITE_UNAVAILABLE');return dto(result);
   });
  }
 };
}
module.exports={createCanonicalStaffInviteRepository,sameCredential,sameAccount};
