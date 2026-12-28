'use strict';
const bcrypt=require('bcrypt');
const Account=require('../model/CanonicalAccount'),Credential=require('../model/CanonicalCredentialFixture');
const {validCredentialBody,verifyFixtureCredential}=require('./canonical-invite-proof');
const {isAuthenticatedIdentity,validCanonicalAuth}=require('./canonical-identity-policy');
const {fail}=require('./policy');
const {createDisposableIdentityGuard}=require('./disposable-identity-guard');
const validMs=v=>Number.isSafeInteger(v)&&v>=0;
const accountProjection='_id disabled emailRevision sessionVersion emailVerifiedAt +canonicalEmail';
const credentialProjection='_id identityId active lastStep +passwordHash +mfaCipher';
const credentialFields=Object.freeze(['passwordHash','mfaCipher','lastStep']);
const sameCredential=(a,b)=>Boolean(a&&b&&String(a._id)===String(b._id)&&String(a.identityId)===String(b.identityId)&&a.active===true&&b.active===true&&credentialFields.every(k=>a[k]===b[k]));
const sameAccount=(a,b)=>Boolean(a&&b&&String(a._id)===String(b._id)&&a.canonicalEmail===b.canonicalEmail&&a.emailRevision===b.emailRevision&&a.sessionVersion===b.sessionVersion&&a.emailVerifiedAt?.valueOf()===b.emailVerifiedAt?.valueOf());
// Shared private boundary for guarded disposable fixture repositories only.
// Each instance owns a WeakMap; no raw proof object or token from another instance can authorize a mutation.
function createCanonicalFixtureProofBoundary({marker,ready,scoped,mfaMaterial,clock=Date.now,passwords=bcrypt}={}){
 const disposableReady=createDisposableIdentityGuard(marker,'Canonical identity');
 if(typeof ready!=='function'||!scoped||!Buffer.isBuffer(mfaMaterial)||mfaMaterial.length!==32||typeof clock!=='function')throw Error('Synthetic fixture proof configuration unavailable');
 const proofs=new WeakMap(),taken=new WeakMap();
 function take(token){
  const p=token&&typeof token==='object'?proofs.get(token):undefined;if(!p)fail('AUTH_PROOF_FAILED');proofs.delete(token);
  const handle=Object.freeze({auth:Object.freeze({...p.auth})});taken.set(handle,p);return handle;
 }
 async function consumeProof(handle,s,now){
  const p=handle&&typeof handle==='object'?taken.get(handle):undefined;
  if(!p)fail('AUTH_PROOF_FAILED');
  await disposableReady();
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
 return {take,consumeProof,
  async authenticate(credentialBody){
   if(!validCredentialBody(credentialBody))fail('AUTH_PROOF_FAILED');await disposableReady();await ready();
   const subject={identityId:credentialBody.identityId,sessionVersion:credentialBody.sessionVersion};
   const snapshot=await scoped.transaction(async s=>{
    const account=await Account.findOne({_id:subject.identityId,disabled:false,sessionVersion:subject.sessionVersion}).select(accountProjection).session(s).lean();
    const credential=await Credential.findOne({identityId:subject.identityId,active:true}).select(credentialProjection).session(s).lean();
    if(!account||!credential)fail('AUTH_PROOF_FAILED');return {account,credential};
   });
   const proof=await verifyFixtureCredential(credentialBody,snapshot,{mfaMaterial,clock,passwords}),token=Object.freeze({});proofs.set(token,proof);return token;
  },
 };
}
module.exports={createCanonicalFixtureProofBoundary,sameCredential,sameAccount,accountProjection};
