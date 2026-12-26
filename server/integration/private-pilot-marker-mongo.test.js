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
  await assert.rejects(collection.insertOne({...marker,_id:'canonical-pilot-v7'}),e=>e.code===121);
  await collection.insertOne(marker);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now)}}),e=>e.code===121);
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'provisioned',provisionedAt:new Date(now)}});
  const payload={purpose:'grs-private-pilot-release-v7',scope:SCOPE,approvalId:config.approvalId,schemaVersion:VERSION,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,origin:config.origin,activationDigest:activationDigest(config.activationKey),issuedAt:now,expiresAt:now+86400000};
  const certificate={payload,signature:sign(null,payloadBytes(payload),keys.privateKey).toString('base64url')};
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now),certificate}});
  const observed=await collection.findOne({_id:MARKER_ID});assert.doesNotThrow(()=>assertMarker(observed,config,'fixture-rs','ready',now));
  assert.throws(()=>assertMarker(observed,{...config,activationKey:randomBytes(32).toString('hex')},'fixture-rs','ready',now),/refused/);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$unset:{certificate:''}}),e=>e.code===121);
 }finally{await closeDisposable(f,{drop:true});}
});

test('actual disposable Mongo reservation survives concurrent attempts and adapter recreation; bounded daily quota',async()=>{
 const {reserveDeliveryAttempt}=require('../notifications/canonical-brevo-live'),{CATALOG}=require('../config/production-preflight');
 const f=await openDisposable();
 try{
  const name='pilot_rate_limits';await f.db.createCollection(name,{validator:plannedValidator(name),validationLevel:'strict',validationAction:'error'});
  const collection=f.db.collection(name);for(const index of CATALOG[name]){const {key,unique,...options}=index;await collection.createIndex(key,{...(unique?{unique:true}:{}),...options});}
  const now=Date.now(),key=randomBytes(32),policyDigest=randomBytes(32).toString('hex'),requestId=randomBytes(24).toString('hex'),params={key,policyDigest,requestId,now,limit:3};
  const replay=await Promise.all(Array.from({length:8},()=>reserveDeliveryAttempt(collection,params)));assert.equal(replay.filter(Boolean).length,1);
  // New collection handle models process recreation using same persisted rows.
  assert.equal(await reserveDeliveryAttempt(f.db.collection(name),params),false);
  const concurrent=await Promise.all(Array.from({length:8},()=>reserveDeliveryAttempt(f.db.collection(name),{...params,requestId:randomBytes(24).toString('hex')})));assert.equal(concurrent.filter(Boolean).length,2);
  const rows=await collection.find({}).toArray();assert.equal(rows.filter(r=>r.windowStart.valueOf()===0).length,9);assert.equal(rows.filter(r=>r.windowStart.valueOf()!==0).length,1);assert.equal(rows.find(r=>r.windowStart.valueOf()!==0).hits,3);
  assert(!JSON.stringify(rows).includes(requestId));assert(!JSON.stringify(rows).includes(key.toString('hex')));
 }finally{await closeDisposable(f,{drop:true});}
});
