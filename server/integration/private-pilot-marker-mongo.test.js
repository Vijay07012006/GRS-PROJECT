'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {MARKER,MARKER_ID,SCOPE,VERSION,plannedValidator,catalogDigest,bindingDigest,payloadBytes,assertMarker}=require('../identity/private-pilot-catalog');
const {activationDigest}=require('../config/private-pilot-config');
test('actual BSON private marker validator distinct from synthetic marker, certificate state enforced',async()=>{
 const f=await openDisposable();
 try{
  const now=Date.now(),keys=generateKeyPairSync('ed25519');
  const config={kind:'runtime',host:'fixture.example.mongodb.net',origin:'https://grs-pilot-fixture.onrender.com',approvalId:'FIXTURE-APPROVAL',marker:randomBytes(32).toString('hex'),activationKey:randomBytes(32).toString('hex'),releasePublicKey:keys.publicKey};
  const marker={_id:MARKER_ID,schemaVersion:VERSION,syntheticOnly:false,state:'initializing',scope:SCOPE,approvalId:config.approvalId,atlasHost:config.host,replicaSet:'fixture-rs',origin:config.origin,bindingDigest:bindingDigest(config,'fixture-rs'),catalogDigest:catalogDigest(),createdAt:new Date(now),provisionedAt:null,readyAt:null};
  // Only the marker validator is rehearsed in an owned disposable namespace.
  // No actual private production connection or real account is created.
  await f.db.createCollection(MARKER,{validator:plannedValidator(MARKER),validationLevel:'strict',validationAction:'error'});
  const collection=f.db.collection(MARKER);
  await assert.rejects(collection.insertOne({...marker,syntheticOnly:true}),e=>e.code===121);
  await assert.rejects(collection.insertOne({...marker,_id:'canonical-pilot-v5'}),e=>e.code===121);
  await collection.insertOne(marker);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now)}}),e=>e.code===121);
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'provisioned',provisionedAt:new Date(now)}});
  const payload={purpose:'grs-private-pilot-release-v5',scope:SCOPE,approvalId:config.approvalId,schemaVersion:VERSION,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,origin:config.origin,activationDigest:activationDigest(config.activationKey),issuedAt:now,expiresAt:now+86400000};
  const certificate={payload,signature:sign(null,payloadBytes(payload),keys.privateKey).toString('base64url')};
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now),certificate}});
  const observed=await collection.findOne({_id:MARKER_ID});assert.doesNotThrow(()=>assertMarker(observed,config,'fixture-rs','ready',now));
  assert.throws(()=>assertMarker(observed,{...config,activationKey:randomBytes(32).toString('hex')},'fixture-rs','ready',now),/refused/);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$unset:{certificate:''}}),e=>e.code===121);
 }finally{await closeDisposable(f,{drop:true});}
});
