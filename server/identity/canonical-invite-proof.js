'use strict';
const bcrypt=require('bcrypt');
const {id,exact,fail}=require('./policy');
const {decryptSecret,matchedStep}=require('./mfa-crypto');
const {isAuthenticatedIdentity}=require('./canonical-identity-policy');
const validCredentialBody=b=>exact(b,['identityId','sessionVersion','currentPassword','authenticatorCode'])&&id(b.identityId)&&Number.isSafeInteger(b.sessionVersion)&&b.sessionVersion>=0&&typeof b.currentPassword==='string'&&b.currentPassword.length>0&&Buffer.byteLength(b.currentPassword,'utf8')<=72&&!b.currentPassword.includes('\u0000')&&typeof b.authenticatorCode==='string'&&/^\d{6}$/.test(b.authenticatorCode);
// Pure private verifier: no session creation or database writes. Its result
// becomes an opaque repository-owned in-process capability, not an HTTP claim.
async function verifyFixtureCredential(b,snapshot,{mfaMaterial,clock=Date.now,passwords=bcrypt}={}){
 if(!validCredentialBody(b)||!Buffer.isBuffer(mfaMaterial)||mfaMaterial.length!==32)fail('AUTH_PROOF_FAILED');
 const c=snapshot?.credential,now=clock();
 if(!snapshot?.account||!c||!id(String(c._id))||String(c.identityId)!==b.identityId||c.active!==true||typeof c.passwordHash!=='string'||typeof c.mfaCipher!=='string'||!Number.isSafeInteger(c.lastStep))fail('AUTH_PROOF_FAILED');
 let secret,step;
 try{secret=decryptSecret(c.mfaCipher,mfaMaterial,b.identityId);step=matchedStep(secret,b.authenticatorCode,now,c.lastStep);}catch{fail('AUTH_PROOF_FAILED');}finally{secret?.fill(0);}
 let matched=false;try{matched=step!==null&&await passwords.compare(b.currentPassword,c.passwordHash);}catch{fail('AUTH_PROOF_FAILED');}
 if(!matched)fail('AUTH_PROOF_FAILED');
 const auth={identityId:b.identityId,sessionVersion:b.sessionVersion,mfaVerified:true};
 if(!isAuthenticatedIdentity(auth,snapshot.account,now))fail('AUTH_PROOF_FAILED');
 return {auth,snapshot,step};
}
module.exports={validCredentialBody,verifyFixtureCredential};
