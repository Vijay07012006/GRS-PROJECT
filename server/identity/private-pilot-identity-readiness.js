'use strict';
const {createHash,verify}=require('node:crypto');
const {catalogDigest,VERSION,SCOPE}=require('./private-pilot-catalog');
const IDENTITY_SCOPE='private-identity-pilot-v8',TTL=7*86400000;
const PURPOSES=Object.freeze({
 registry:{purpose:'school-registry-verified',claim:'registered-institution-and-records-officer',digest:'registryDigest'},
 provider:{purpose:'provider-live-delivery-reviewed',claim:'verified-live-sender-and-delivery-policy',digest:'providerDigest'},
 security:{purpose:'privacy-security-approved',claim:'independent-security-privacy-approval',digest:'privacyDigest'}
});
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const time=v=>Number.isSafeInteger(v)&&v>=0;
const refuse=()=>{throw Error('Private identity readiness refused');};
const PROPOSAL_FIELDS=['scope','schemaVersion','catalogDigest','bindingDigest','origin','approvalId','registryDigest','providerDigest','privacyDigest','issuedAt','expiresAt'];
function proposalBytes(p){
 if(!exact(p,PROPOSAL_FIELDS)||p.scope!==IDENTITY_SCOPE||p.schemaVersion!==VERSION||p.catalogDigest!==catalogDigest()||
 ![p.bindingDigest,p.registryDigest,p.providerDigest,p.privacyDigest].every(hex)||typeof p.origin!=='string'||!/^https:\/\/grs-pilot(?:-[a-z0-9]+)*\.onrender\.com$/.test(p.origin)||
 typeof p.approvalId!=='string'||!/^[A-Z0-9][A-Z0-9-]{7,63}$/.test(p.approvalId)||!time(p.issuedAt)||!time(p.expiresAt)||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>TTL)refuse();
 return Buffer.from(JSON.stringify(['grs:private-identity-proposal:v8',...PROPOSAL_FIELDS.map(k=>p[k])]),'utf8');
}
const proposalDigest=p=>createHash('sha256').update(proposalBytes(p)).digest('hex');
function evidenceBytes(p){
 if(!exact(p,['purpose','claim','proposalDigest','recordDigest','issuedAt','expiresAt'])||
 !Object.values(PURPOSES).some(r=>r.purpose===p.purpose&&r.claim===p.claim)||!hex(p.proposalDigest)||!hex(p.recordDigest)||
 !time(p.issuedAt)||!time(p.expiresAt)||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>TTL)refuse();
 return Buffer.from(JSON.stringify(['grs:private-identity-evidence:v8',p.purpose,p.claim,p.proposalDigest,p.recordDigest,p.issuedAt,p.expiresAt]),'utf8');
}
// Evidence verifier only, never an activation capability. A signed review
// receipt is not an actual registry/provider check or real-runtime mount.
// The health-only marker is a binding anchor, not identity permission.
function verifyIdentityReadiness({anchor,proposal,receipts,keys,now}={}){
 try{
  const digest=proposalDigest(proposal);
  if(!time(now)||proposal.issuedAt>now||now>=proposal.expiresAt||!anchor||anchor.scope!==SCOPE||anchor.state!=='ready'||anchor.syntheticOnly!==false||
   anchor.schemaVersion!==VERSION||anchor.catalogDigest!==proposal.catalogDigest||anchor.bindingDigest!==proposal.bindingDigest||anchor.origin!==proposal.origin||anchor.approvalId!==proposal.approvalId||
   !exact(receipts,Object.keys(PURPOSES))||!exact(keys,Object.keys(PURPOSES)))refuse();
  const pub=Object.values(keys);if(pub.some(k=>k?.type!=='public'||k.asymmetricKeyType!=='ed25519')||new Set(pub.map(k=>k.export({type:'spki',format:'der'}).toString('hex'))).size!==3)refuse();
  for(const [kind,contract] of Object.entries(PURPOSES)){
   const r=receipts[kind];if(!exact(r,['payload','signature'])||typeof r.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(r.signature))refuse();
   const p=r.payload,sig=Buffer.from(r.signature,'base64url'),bytes=evidenceBytes(p);
   if(sig.toString('base64url')!==r.signature||p.purpose!==contract.purpose||p.claim!==contract.claim||p.proposalDigest!==digest||p.recordDigest!==proposal[contract.digest]||
   p.issuedAt<proposal.issuedAt||p.issuedAt>now||p.expiresAt>proposal.expiresAt||now>=p.expiresAt||!verify(null,bytes,keys[kind],sig))refuse();
  }
  return Object.freeze({status:'review-evidence-verified',scope:IDENTITY_SCOPE,activationApproved:false,
   blockers:Object.freeze(['ACTUAL_SCHOOL_REGISTRY_ADAPTER_NOT_MOUNTED','ACTUAL_LIVE_PROVIDER_NOT_ENABLED','REAL_IDENTITY_AUTH_AND_RECOVERY_NOT_APPROVED','SEPARATE_IDENTITY_RUNTIME_NOT_MOUNTED'])});
 }catch{refuse();}
}
module.exports={IDENTITY_SCOPE,PURPOSES,proposalDigest,evidenceBytes,verifyIdentityReadiness};
