'use strict';
const {randomBytes}=require('node:crypto');
const Account=require('../model/CanonicalAccount'),Membership=require('../model/CanonicalStaffMembership'),College=require('../model/collage');
const {createRepository}=require('../workflow/repository');
const {createDisposableIdentityGuard}=require('./disposable-identity-guard');
const {exact,id,syntheticKey,fail}=require('./policy');
const {validCanonicalAuth,isAuthenticatedIdentity,membershipContext}=require('./canonical-identity-policy');
const unique=async(model,key)=>(await model.collection.indexes()).some(i=>i.unique===true&&!i.sparse&&!i.partialFilterExpression&&JSON.stringify(i.key)===JSON.stringify(key));
// No production mounting, verified-email mutation, credential creation, authentication,
// membership grants or enrollment. Local disposable fixture creation only; context methods
// are read-only previews, not an authorization decision for a future privileged write.
function createCanonicalIdentityFixtureRepository({marker,clock=Date.now}={},scoped=createRepository()){
 const disposableReady=createDisposableIdentityGuard(marker,'Canonical identity');
 if(typeof clock!=='function')throw Error('Canonical identity fixture clock unavailable');
 async function ready(){
  await disposableReady();
  if(!await unique(Account,{canonicalEmail:1})||!await unique(Membership,{institutionId:1,identityId:1})||!await unique(Membership,{sourceInvitationId:1}))throw Error('Canonical identity unique indexes unavailable');
 }
 async function authenticated(auth,s,now){
  if(!validCanonicalAuth(auth))fail('FORBIDDEN');
  const row=await Account.findOne({_id:auth.identityId,disabled:false,sessionVersion:auth.sessionVersion}).select('_id disabled sessionVersion emailRevision emailVerifiedAt +canonicalEmail').session(s).lean();
  if(!isAuthenticatedIdentity(auth,row,now))fail('FORBIDDEN');
  return row;
 }
 return {
  // This marks only a synthetic fixture as verified, never proves a real mailbox.
  async provisionSyntheticFixture(input){
   if(!exact(input,['canonicalEmail'])||!syntheticKey(input.canonicalEmail))fail('INVALID_INPUT');
   const now=clock();if(!Number.isSafeInteger(now)||now<0||!Number.isFinite(new Date(now).valueOf()))fail('INVALID_INPUT');
   await ready();
   try{
    const identityId=randomBytes(12).toString('hex');
    await scoped.transaction(s=>Account.create([{_id:identityId,canonicalEmail:input.canonicalEmail,emailVerifiedAt:new Date(now)}],{session:s}));
    return {identityId,state:'synthetic_fixture_created'};
   }catch(e){if(e?.code===11000)fail('IDENTITY_UNAVAILABLE');throw e;}
  },
  async context(auth,org){
   if(!validCanonicalAuth(auth)||!id(org))fail('FORBIDDEN');
   await ready();
   return scoped.transaction(async s=>{
    const now=clock(),identity=await authenticated(auth,s,now);
    if(!await College.exists({_id:org}).session(s))fail('FORBIDDEN');
    const row=await Membership.findOne({identityId:auth.identityId,institutionId:org,active:true}).session(s).lean();
    const context=membershipContext(auth,identity,row,org,now);
    if(!context)fail('FORBIDDEN');
    return context;
   });
  },
  async contexts(auth){
   if(!validCanonicalAuth(auth))fail('FORBIDDEN');
   await ready();
   return scoped.transaction(async s=>{
    const now=clock(),identity=await authenticated(auth,s,now);
    const rows=await Membership.find({identityId:auth.identityId,active:true}).sort({institutionId:1}).limit(25).maxTimeMS(2500).session(s).lean();
    const usable=rows.map(r=>membershipContext(auth,identity,r,String(r.institutionId),now)).filter(Boolean);
    const schools=await College.find({_id:{$in:usable.map(r=>r.institutionId)}}).select('_id').session(s).lean(),schoolIds=new Set(schools.map(school=>String(school._id)));
    return usable.filter(r=>schoolIds.has(r.institutionId));
   });
  }
 };
}
module.exports={createCanonicalIdentityFixtureRepository};
