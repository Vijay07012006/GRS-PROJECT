'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync}=require('node:crypto');
const {createCanonicalPilotAuth,isEdgeCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createPilotPasskeys,passkeyOrigin}=require('../identity/production-passkeys');
const {isEdgePreviewContext,assertEdgePreviewContext}=require('../identity/edge-preview-context');
const external='https://review.example.workers.dev',render='https://grs-canonical-edge-preview.onrender.com';
function config(){let touched=false;const connection={get db(){touched=true;throw Error('No DB access');},getClient(){touched=true;throw Error('No DB access');},startSession(){touched=true;throw Error('No DB access');}};const school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');return {input:{connection,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:school.publicKey,mailboxPublicKey:mail.publicKey},touched:()=>touched};}
test('edge core rejects fake capability before DB and never falls back to marker or hosted mode',async()=>{
 const {input,touched}=config(),fake=Object.freeze({origin:external,connection:input.connection,syntheticOnly:true});
 for(const edgeContext of [null,{},fake,Object.create(fake),Object.freeze({assertEdgePreviewContext:()=>external})]){
  assert.equal(isEdgePreviewContext(edgeContext,input.connection,external),false);
  await assert.rejects(assertEdgePreviewContext(edgeContext,input.connection,external));
  await assert.rejects(createCanonicalPilotAuth({...input,edgeContext,passkeyOrigin:external}),/AUTH_UNAVAILABLE/);
  await assert.rejects(createCanonicalPilotAuth({...input,edgeContext,marker:randomBytes(16).toString('hex')}),/AUTH_UNAVAILABLE/);
  await assert.rejects(createCanonicalPilotAuth({...input,edgeContext,previewContext:{}}),/AUTH_UNAVAILABLE/);
 }
 assert.equal(touched(),false);
 assert.equal(isEdgeCanonicalPilotAuth(Object.freeze({passkeyOrigin:external}),fake,input.connection,external),false);
});
test('edge passkeys reject unbranded or mixed contexts and no origin-only enable flag',()=>{
 const {input,touched}=config(),fake=Object.freeze({origin:external,connection:input.connection});
 const base={connection:input.connection,material:randomBytes(32)};
 for(const origin of [external,render,'http://localhost:31337','https://workers.dev','https://example.workers.dev','https://nested.review.example.workers.dev',external+'/',external+':443','http://review.example.workers.dev','https://review.example.workers.dev.attacker.invalid']){
  assert.throws(()=>createPilotPasskeys({...base,origin,edgeContext:fake,edgeOrigin:origin}),/refused/);
 }
 assert.throws(()=>createPilotPasskeys({...base,origin:external,edgeOrigin:external}),/refused/);
 assert.throws(()=>createPilotPasskeys({...base,origin:external,edgeContext:fake,edgeOrigin:external,previewContext:{}}),/refused/);
 assert.throws(()=>createPilotPasskeys({...base,origin:external,edgeContext:fake,edgeOrigin:external,hostedOrigin:external}),/refused/);
 assert.throws(()=>createPilotPasskeys({...base,origin:external,previewContext:fake,hostedOrigin:external}),/refused/);
 assert.throws(()=>passkeyOrigin(external),/refused/);
 assert.deepEqual(passkeyOrigin('http://localhost:31337'),{origin:'http://localhost:31337',rpID:'localhost'});
 assert.equal(touched(),false);
});
