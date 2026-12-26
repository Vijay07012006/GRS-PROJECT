'use strict';
// Only GitHub-hosted exact mongo-replica-set job; no local or hosted DB.
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,createHash}=require('node:crypto');
const api=require('./edge-preview-context'),{MARKER,MARKER_ID,NONCE,QUOTA,quotaPlan,NONCE_TTL_MS}=require('./edge-preview-catalog');
const denied=/EDGE_PREVIEW_CONTEXT_REFUSED/;
test('CI-only actual edge context migration, quota all-or-none and durable nonce race',async()=>{
 const f=await api.openDisposableEdgePreviewContext();let other;
 try{
  const {context,connection,config}=f,db=connection.db,s=api.edgePreviewAdmissionStores(context,connection);
  assert.equal(await f.assertExistingMigrationRefused(),true);assert.equal(createHash('sha256').update(f.fixtureAccessAudience,'utf8').digest('hex'),config.accessAudienceDigestHex);
  assert(api.isEdgePreviewContext(context,connection,config.externalOrigin));assert.equal(await api.assertEdgePreviewContext(context,connection),config.externalOrigin);
  assert(!api.isEdgePreviewContext(context,connection,config.backendOrigin));assert(!api.isEdgePreviewContext({...context},connection));assert.throws(()=>api.edgePreviewContextMaterial(context,connection,'uri'),denied);
  other=await f.reopen();assert(!api.isEdgePreviewContext(context,other.connection));
  const t=api.edgePreviewAdmissionStores(other.context,other.connection),policy=api.edgePreviewPolicy(context,connection).policy,now=Date.now(),nonce={keyId:policy.keyIdHex,nonceDigest:randomBytes(32).toString('hex'),receivedAt:new Date(now),expiresAt:new Date(now+NONCE_TTL_MS)};
  assert.equal((await Promise.all([s.reserveNonce(nonce),t.reserveNonce(nonce),s.reserveNonce(nonce)])).filter(Boolean).length,1);
  assert.equal(await db.collection(NONCE).countDocuments({}),1);await other.close();other=await f.reopen();
  assert.equal(await api.edgePreviewAdmissionStores(other.context,other.connection).reserveNonce(nonce),false);
  assert.equal(await s.reserveNonce({...nonce,keyId:randomBytes(32).toString('hex')}),false);
  const q=()=>({subjectAlias:config.opaqueSubjectAliasHex,method:'POST',asset:false,now:Date.now()});
  assert.equal(await s.reserveQuota({...q(),subjectAlias:randomBytes(32).toString('hex')}),false);
  assert.equal(await s.reserveQuota({...q(),asset:true}),false);
  const fixed=q();assert.equal(await s.reserveQuota(fixed),true);
  const table=db.collection(QUOTA);assert.equal(await table.countDocuments({}),4);
  // Distinct valid general/asset admissions in the SAME context, including
  // independently obtained store closures, share one local serial queue.
  // This is ordinary parallel browser loading, not a retry or fake storage.
  const sameContext=api.edgePreviewAdmissionStores(context,connection);
  assert.deepEqual(await Promise.all([s.reserveQuota({...fixed,method:'GET'}),sameContext.reserveQuota({...fixed,method:'GET',asset:true})]),[true,true]);
  assert.equal(await table.countDocuments({}),6);
  const beforeRace=await table.find({period:'day'}).toArray();assert.equal(beforeRace.length,2);assert(beforeRace.every(r=>r.hits===3));

  // Pin current bucket to cap just before admission; actual Mongo validator
  // accepts only bounded count. Reuse the bounded admitted timestamp within five seconds, so
  // a wall-clock minute rollover cannot reset the selected bucket.
  const fresh=fixed,plan=quotaPlan(config,'general',fresh.now);
  for(const {maxHits,...row} of plan)await table.updateOne({bucketDigest:row.bucketDigest,windowStart:row.windowStart},{$setOnInsert:row,$set:{hits:row.scope==='subject'&&row.period==='minute'?maxHits-1:1}},{upsert:true});
  assert.equal((await Promise.all([s.reserveQuota(fresh),api.edgePreviewAdmissionStores(other.context,other.connection).reserveQuota(fresh)])).filter(Boolean).length,1);
  const snapshot=await table.find({}).sort({_id:1}).toArray();
  assert.equal(await s.reserveQuota(fresh),false);
  assert.deepEqual(await table.find({}).sort({_id:1}).toArray(),snapshot);
  assert.equal(await s.reserveQuota({...fresh,method:'GET',asset:true}),true);
  const rows=await table.find({period:'day'}).toArray();assert.equal(rows.length,2);assert(rows.every(r=>r.hits===3));
  // Invalid cap/TTL rejected by actual schema; no tamper or key contents logged.
  const row=await table.findOne({scope:'subject',lane:'general',windowStart:plan[0].windowStart});
  await assert.rejects(table.updateOne({_id:row._id},{$set:{hits:21}}));
  const marker=db.collection(MARKER),old=await marker.findOne({_id:MARKER_ID});
  try{await marker.updateOne({_id:MARKER_ID},{$set:{bindingDigest:randomBytes(32).toString('hex')}});await assert.rejects(api.assertEdgePreviewContext(context,connection),denied);const at=Date.now();assert.equal(await s.reserveNonce({...nonce,nonceDigest:randomBytes(32).toString('hex'),receivedAt:new Date(at),expiresAt:new Date(at+NONCE_TTL_MS)}),false);assert.equal(await s.reserveQuota(q()),false);}
  finally{await marker.updateOne({_id:MARKER_ID},{$set:{bindingDigest:old.bindingDigest}});}
  assert.equal(await api.assertEdgePreviewContext(context,connection),config.externalOrigin);
 }finally{await other?.close();await f.close({drop:true});}
 assert(!api.isEdgePreviewContext(f.context,f.connection));
});
