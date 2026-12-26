'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync}=require('node:crypto');
const {createCanonicalPilotAuth,isEdgeCanonicalPilotAuth}=require('../identity/production-auth-core');
const {openDisposableEdgePreviewContext,assertEdgePreviewContext}=require('../identity/edge-preview-context');
function config(connection,edgeContext,passkeyOrigin){
 const school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519');
 return {connection,edgeContext,passkeyOrigin,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:school.publicKey,mailboxPublicKey:mail.publicKey};
}
test('actual independent edge context pins passkey challenge to full external RP and revokes readiness',async()=>{
 let opened,secondary,core,other;
 try{
  opened=await openDisposableEdgePreviewContext();
  const {connection,context}=opened,origin=await assertEdgePreviewContext(context,connection);
  const rpID=new URL(origin).hostname,settings=config(connection,context,origin);
  await assert.rejects(createCanonicalPilotAuth({...settings,passkeyOrigin:opened.config.backendOrigin}),/AUTH_UNAVAILABLE/);
  await assert.rejects(createCanonicalPilotAuth({...settings,marker:randomBytes(16).toString('hex')}),/AUTH_UNAVAILABLE/);
  await assert.rejects(createCanonicalPilotAuth({...settings,previewContext:{}}),/AUTH_UNAVAILABLE/);
  secondary=await opened.reopen();
  await assert.rejects(createCanonicalPilotAuth({...settings,connection:secondary.connection}),/AUTH_UNAVAILABLE/);
  core=await createCanonicalPilotAuth(settings);
  assert(isEdgeCanonicalPilotAuth(core,context,connection,origin));assert(isEdgeCanonicalPilotAuth(core));assert(!isEdgeCanonicalPilotAuth(core,context));
  assert(!isEdgeCanonicalPilotAuth(core,secondary.context,secondary.connection,origin));
  assert(!isEdgeCanonicalPilotAuth({...core},context,connection,origin));
  assert(!isEdgeCanonicalPilotAuth(core,context,connection,opened.config.backendOrigin));
  const receipt=await core.passkeys.loginOptions({email:'unregistered@example.invalid'});
  assert.equal(receipt.options.rpId,rpID);
  assert.equal(receipt.options.userVerification,'required');assert.deepEqual(receipt.options.allowCredentials,[]);
  const stored=await connection.db.collection('pilot_passkey_challenges').findOne({purpose:'login'});
  assert.equal(stored.origin,origin);assert.equal(stored.rpID,rpID);assert.equal(stored.identityId,null);assert.equal(stored.consumedAt,null);assert(!Object.hasOwn(stored,'challenge'));
  other=await createCanonicalPilotAuth(config(secondary.connection,secondary.context,origin));assert(isEdgeCanonicalPilotAuth(other,secondary.context,secondary.connection,origin));const secondaryContext=secondary.context,secondaryConnection=secondary.connection;await secondary.close();secondary=null;
  assert(!isEdgeCanonicalPilotAuth(other,secondaryContext,secondaryConnection,origin));assert(isEdgeCanonicalPilotAuth(other));
  await assert.rejects(other.passkeys.loginOptions({email:'unregistered@example.invalid'}),/AUTH_UNAVAILABLE/);
  assert.equal(await connection.db.collection('pilot_passkey_challenges').countDocuments(),1);
  core.dispose();assert(!isEdgeCanonicalPilotAuth(core,context,connection,origin));assert(isEdgeCanonicalPilotAuth(core));core=null;
 }finally{other?.dispose();core?.dispose();await secondary?.close();await opened?.close({drop:true});}
});
