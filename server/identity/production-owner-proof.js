'use strict';
const {verify}=require('node:crypto');
const {exact,id,syntheticKey}=require('./policy');
const PROOF_TTL=5*60*1000;
const purposes=['institution-owner-approval','mailbox-owner-possession'];
const nonce=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const millis=v=>Number.isSafeInteger(v)&&v>=0;
function proofPayload(p){
 if(!exact(p,['purpose','institutionId','email','ceremonyId','issuedAt','expiresAt'])||!purposes.includes(p.purpose)||!id(p.institutionId)||!syntheticKey(p.email)||!nonce(p.ceremonyId)||!millis(p.issuedAt)||!millis(p.expiresAt)||p.expiresAt-p.issuedAt!==PROOF_TTL)throw Error('Owner proof unavailable');
 return Buffer.from(JSON.stringify(['grs:pilot-owner-proof:v1',p.purpose,p.institutionId,p.email,p.ceremonyId,p.issuedAt,p.expiresAt]),'utf8');
}
function pub(v){
 const key=v;
 if(key?.asymmetricKeyType!=='ed25519'||key.type!=='public')throw Error('Owner proof unavailable');
 return key;
}
function createOwnerProofVerifier({institutionPublicKey,mailboxPublicKey}){
 const school=pub(institutionPublicKey),mail=pub(mailboxPublicKey);
 if(school.export({type:'spki',format:'der'}).equals(mail.export({type:'spki',format:'der'})))throw Error('Independent owner proof required');
 return (approval,possession,expected,now)=>{
  try{
   if(!millis(now))return false;
   return [[approval,school,purposes[0]],[possession,mail,purposes[1]]].every(([receipt,key,purpose])=>{
    if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))return false;
    const {payload:p}=receipt;const signature=Buffer.from(receipt.signature,'base64url');
    return signature.toString('base64url')===receipt.signature&&p.purpose===purpose&&p.institutionId===expected.institutionId&&p.email===expected.email&&p.ceremonyId===expected.ceremonyId&&p.issuedAt>=expected.createdAt&&p.issuedAt<=now&&now<p.expiresAt&&verify(null,proofPayload(p),key,signature);
   });
  }catch{return false;}
 };
}
module.exports={createOwnerProofVerifier,proofPayload,PROOF_TTL};
