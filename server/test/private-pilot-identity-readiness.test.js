'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {catalogDigest,VERSION,SCOPE}=require('../identity/private-pilot-catalog');
const {IDENTITY_SCOPE,PURPOSES,proposalDigest,evidenceBytes,verifyIdentityReadiness}=require('../identity/private-pilot-identity-readiness');
const {readPrivatePilotConfig}=require('../config/private-pilot-config');
const hex=()=>randomBytes(32).toString('hex');
test('identity-ready signed review evidence cannot activate health-only runtime or stand in for live provider/registry',()=>{
 const now=Date.now(),origin='https://grs-pilot-fixture.onrender.com',proposal={scope:IDENTITY_SCOPE,schemaVersion:VERSION,catalogDigest:catalogDigest(),bindingDigest:hex(),origin,approvalId:'FIXTURE-REVIEW',registryDigest:hex(),providerDigest:hex(),privacyDigest:hex(),issuedAt:now,expiresAt:now+60000};
 const anchor={scope:SCOPE,state:'ready',syntheticOnly:false,schemaVersion:VERSION,catalogDigest:proposal.catalogDigest,bindingDigest:proposal.bindingDigest,origin,approvalId:proposal.approvalId};
 const keyPairs=Object.fromEntries(Object.keys(PURPOSES).map(k=>[k,generateKeyPairSync('ed25519')]));
 const keys=Object.fromEntries(Object.entries(keyPairs).map(([k,v])=>[k,v.publicKey]));
 const receipts=Object.fromEntries(Object.entries(PURPOSES).map(([k,v])=>{const payload={purpose:v.purpose,claim:v.claim,proposalDigest:proposalDigest(proposal),recordDigest:proposal[v.digest],issuedAt:now,expiresAt:now+60000};return [k,{payload,signature:sign(null,evidenceBytes(payload),keyPairs[k].privateKey).toString('base64url')}];}));
 const input={anchor,proposal,receipts,keys,now},out=verifyIdentityReadiness(input);assert.equal(out.status,'review-evidence-verified');assert.equal(out.activationApproved,false);assert(out.blockers.length>=4);assert(!JSON.stringify(out).includes(proposal.bindingDigest));
 for(const changes of [{anchor:{...anchor,bindingDigest:hex()}},{anchor:{...anchor,syntheticOnly:true}},{proposal:{...proposal,scope:SCOPE}},{now:now+60000},{keys:{...keys,provider:keys.registry}},{receipts:{...receipts,provider:receipts.registry}},{receipts:{...receipts,provider:{...receipts.provider,payload:{...receipts.provider.payload,claim:'sandbox_validated'}}}}])assert.throws(()=>verifyIdentityReadiness({...input,...changes}),/refused/);
 assert.throws(()=>readPrivatePilotConfig({GRS_CANONICAL_PILOT_MODE:'private-identity-ready'},'runtime'),/refused/);
});
