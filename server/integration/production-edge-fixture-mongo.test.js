'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {openDisposableEdgePreviewContext}=require('../identity/edge-preview-context');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createEdgeFixtureMaterial,ensureEdgeFixtureSchool}=require('../identity/edge-preview-fixture');
test('owned CI edge fixture creates exact synthetic governance and refuses foreign core/fixture',async()=>{
 let opened,secondary,fixture,other,core;
 try{
  opened=await openDisposableEdgePreviewContext();const {context,connection,config}=opened;
  fixture=await createEdgeFixtureMaterial(context,connection);
  assert(fixture.emails.every(x=>x.endsWith('@grs-edge-preview.invalid')));
  const sessionKey=fixture.derive('session'),mfaKey=fixture.derive('mfa'),ceremonyKey=fixture.derive('ceremony'),rateKey=fixture.derive('rate');
  assert(!sessionKey.equals(mfaKey));assert.throws(()=>fixture.derive('unreviewed'),/REFUSED/);
  try{core=await createCanonicalPilotAuth({connection,edgeContext:context,passkeyOrigin:config.externalOrigin,sessionKey,mfaKey,ceremonyKey,rateKey,platformGovernancePublicKey:fixture.keys.platform.publicKey,mailboxPublicKey:fixture.keys.mailbox.publicKey});}finally{for(const v of [sessionKey,mfaKey,ceremonyKey,rateKey])v.fill(0);}
  const result=await ensureEdgeFixtureSchool(core,context,connection,fixture);assert.deepEqual(result,{syntheticOnly:true,institutionId:fixture.institutionId,departmentId:fixture.departmentId,emails:fixture.emails});
  assert.deepEqual(await ensureEdgeFixtureSchool(core,context,connection,fixture),result);
  for(const [n,count] of [['pilot_institutions',1],['pilot_departments',1],['pilot_school_signers',3],['pilot_accounts',0]])assert.equal(await connection.db.collection(n).countDocuments(),count);
  secondary=await opened.reopen();other=await createEdgeFixtureMaterial(secondary.context,secondary.connection);assert.equal(other.institutionId,fixture.institutionId);
  await assert.rejects(ensureEdgeFixtureSchool(core,secondary.context,secondary.connection,other),/REFUSED/);
  await assert.rejects(ensureEdgeFixtureSchool(core,context,connection,other),/REFUSED/);
  fixture.dispose();await assert.rejects(ensureEdgeFixtureSchool(core,context,connection,fixture),/REFUSED/);assert.throws(()=>fixture.derive('session'),/REFUSED/);fixture=null;
 }finally{fixture?.dispose();other?.dispose();core?.dispose();await secondary?.close();await opened?.close({drop:true});}
});
