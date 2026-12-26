'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto'),mongoose=require('mongoose'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate,observed}=require('../identity/production-identity-migration');
const {validatorFor,ROLE_NAMES}=require('../identity/production-identity-schema');
const {CATALOG}=require('../config/production-preflight');
const oid=()=>new mongoose.Types.ObjectId(),hex=()=>randomBytes(32).toString('hex');
test('migration creates strict observed disposable catalog, rejects partial, foreign ownership, corruption and invalid records',async()=>{
 const f=await openDisposable();
 try{
  const {db,connection,marker}=f;
  await assert.rejects(migrate(connection,randomBytes(16).toString('hex')),/refused/);
  const sentinel=await db.collection('grs_test_owner').findOne({marker});
  await db.collection('grs_test_owner').deleteOne({_id:sentinel._id});
  try{await assert.rejects(migrate(connection,marker),/refused/);}finally{await db.collection('grs_test_owner').insertOne(sentinel);}
  await assert.rejects(migrate({...connection,readyState:1,host:'127.0.0.1',port:27017,name:connection.name},marker),/refused/);
  assert.equal((await db.listCollections().toArray()).length,1);
  const result=await migrate(connection,marker);
  assert.deepEqual(result,{status:'observed',collections:Object.keys(CATALOG).length,roles:2,syntheticOnly:true,releaseApproved:false});
  await assert.rejects(migrate(connection,marker),/refused/);
  const account={_id:oid(),canonicalEmail:'reviewer@example.invalid',emailVerifiedAt:new Date(),emailRevision:0,sessionVersion:0,disabled:false,fence:0,createdAt:new Date(),updatedAt:new Date()};
  const accounts=db.collection('pilot_accounts');
  for(const bad of [{canonicalEmail:'UPPER@example.invalid'},{canonicalEmail:'bad..address@example.invalid'},{canonicalEmail:'bad.@example.invalid'},{role:'InstitutionAdmin'},{sessionVersion:0.5},{emailVerifiedAt:'not-date'},{passwordHash:hex()}])await assert.rejects(accounts.insertOne({...account,...bad}),e=>e.code===121);
  await accounts.insertOne(account);
  await assert.rejects(accounts.insertOne({...account,_id:oid()}),e=>e.code===11000);
  const audit={_id:oid(),institutionId:null,actorId:account._id,subjectId:null,event:'login',outcome:'success',createdAt:new Date()};
  await db.collection('pilot_audit').insertOne(audit);
  await assert.rejects(db.collection('pilot_audit').insertOne({...audit,_id:oid(),rawOtp:'000000'}),e=>e.code===121);
  assert.equal((await observed(connection,marker)).status,'observed');
  const opts=validatorFor('pilot_accounts');
  await db.command({collMod:'pilot_accounts',validator:opts,validationAction:'warn'});
  await assert.rejects(observed(connection,marker),/refused/);
  await db.command({collMod:'pilot_accounts',validator:opts,validationAction:'error',validationLevel:'strict'});
  await db.collection('pilot_accounts').dropIndex('canonicalEmail_1');
  await assert.rejects(observed(connection,marker),/refused/);
  await db.collection('pilot_accounts').createIndex({canonicalEmail:1},{unique:true});
  await db.command({grantPrivilegesToRole:ROLE_NAMES.runtime,privileges:[{resource:{db:db.databaseName,collection:'pilot_migration_marker'},actions:['update']}]});
  await assert.rejects(observed(connection,marker),/refused/);
 }finally{await closeDisposable(f,{drop:true});}
});
test('partial marker/foreign document refuses; executable fixed loopback command works',async()=>{
 const f=await openDisposable();
 try{
  await f.db.createCollection('foreign_fixture');
  await assert.rejects(migrate(f.connection,f.marker),/refused/);
  assert.equal((await f.db.listCollections().toArray()).length,2);
  await f.db.collection('foreign_fixture').drop();
  // Existing v3 namespace is rejected, never upgraded in place.
  await f.db.createCollection('pilot_migration_marker');
  await f.db.collection('pilot_migration_marker').insertOne({_id:'canonical-pilot-v3',schemaVersion:3});
  await assert.rejects(migrate(f.connection,f.marker),/refused/);
  assert.equal((await f.db.listCollections().toArray()).length,2);
  await f.db.collection('pilot_migration_marker').drop();
  const result=await Promise.allSettled([migrate(f.connection,f.marker),migrate(f.connection,f.marker)]);
  assert.equal(result.filter(v=>v.status==='fulfilled').length,1);
  assert.equal(result.filter(v=>v.status==='rejected').length,1);
  assert.equal((await observed(f.connection,f.marker)).status,'observed');
 }finally{await closeDisposable(f,{drop:true});}
 const cli=path.resolve(__dirname,'../production-identity-migration-rehearsal.js');
 const p=spawnSync(process.execPath,[cli,'--disposable-rehearsal'],{env:{},encoding:'utf8',timeout:60000});
 assert.equal(p.status,0);assert.equal(p.stderr,'');assert.deepEqual(JSON.parse(p.stdout),{status:'observed',collections:Object.keys(CATALOG).length,roles:2,syntheticOnly:true,releaseApproved:false});
});
