'use strict';
const {createHash}=require('node:crypto');
const {CATALOG}=require('../config/production-preflight');
const {validatorFor,schemaDigest,roleContract,ROLE_NAMES,equivalent}=require('./production-identity-schema');
const OWNER='grs_test_owner',MARKER='pilot_migration_marker',MARKER_ID='canonical-pilot-v5';
const refused=()=>{throw Error('Pilot disposable migration refused');};
function markerDigest(marker){return createHash('sha256').update('grs:pilot:disposable-migration:v5:'+marker).digest('hex');}
async function target(connection,marker){
 if(typeof marker!=='string'||!/^[a-f0-9]{32}$/.test(marker)||connection?.readyState!==1||connection.host!=='127.0.0.1'||connection.port!==27029||!/^grs_test_[a-f0-9]{24}$/.test(connection.name))refused();
 const opts=connection.getClient()?.options;
 if(opts?.directConnection!==true||opts?.replicaSet!=='grsrs'||opts?.hosts?.length!==1||String(opts.hosts[0])!=='127.0.0.1:27029')refused();
 const hello=await connection.db.admin().command({hello:1});
 if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true)refused();
 const own=connection.db.collection(OWNER);
 if(await own.countDocuments({},{limit:2})!==1||await own.countDocuments({marker},{limit:2})!==1)refused();
 return connection.db;
}
const markerMatches=(row,owner,state)=>row?._id===MARKER_ID&&row.schemaVersion===5&&row.schemaDigest===schemaDigest()&&row.ownershipDigest===markerDigest(owner)&&row.replicaSet==='grsrs'&&row.syntheticOnly===true&&row.state===state&&row.createdAt instanceof Date&&(state==='ready'?row.readyAt instanceof Date:row.readyAt===null);
function matchIndex(actual,expected){
 if(!actual||JSON.stringify(actual.key)!==JSON.stringify(expected.key)||Boolean(actual.unique)!==expected.unique)return false;
 const allowed=new Set(['v','key','name','unique',...Object.keys(expected).filter(k=>!['key','unique'].includes(k))]);
 if(Object.keys(actual).some(k=>!allowed.has(k)))return false;
 for(const k of ['partialFilterExpression','expireAfterSeconds'])if(Object.hasOwn(expected,k)!==Object.hasOwn(actual,k)||Object.hasOwn(expected,k)&&!equivalent(actual[k],expected[k]))return false;
 return true;
}
function normalizePrivilege(p){return {resource:p.resource,actions:[...p.actions].sort()};}
async function assertRoles(db){
 for(const kind of Object.keys(ROLE_NAMES)){
  const contract=roleContract(db.databaseName,kind);
  const result=await db.command({rolesInfo:{role:contract.role,db:db.databaseName},showPrivileges:true});
  const actual=result.roles?.[0];
  if(result.roles?.length!==1||actual.role!==contract.role||actual.db!==db.databaseName||actual.isBuiltin!==false||actual.roles?.length!==0||!Array.isArray(actual.privileges))refused();
  const normalize=list=>list.map(normalizePrivilege).sort((a,b)=>a.resource.collection.localeCompare(b.resource.collection));
  if(!equivalent(normalize(actual.privileges),normalize(contract.privileges)))refused();
 }
}
async function observed(connection,marker,{state='ready',empty=false}={}){
 const db=await target(connection,marker);
 const rows=await db.listCollections({},{nameOnly:false}).toArray();
 const required=[OWNER,...Object.keys(CATALOG)];
 if(rows.length!==required.length||required.some(n=>rows.filter(r=>r.name===n).length!==1))refused();
 const actualMarker=await db.collection(MARKER).findOne({_id:MARKER_ID});
 if(!markerMatches(actualMarker,marker,state)||await db.collection(MARKER).countDocuments({},{limit:2})!==1)refused();
 for(const [name,expected] of Object.entries(CATALOG)){
  const row=rows.find(r=>r.name===name);
  if(row.type!=='collection'||row.options.validationLevel!=='strict'||row.options.validationAction!=='error'||!equivalent(row.options.validator,validatorFor(name)))refused();
  const indexes=await db.collection(name).indexes();
  if(indexes.length!==expected.length+1||indexes.filter(i=>i.name==='_id_'&&JSON.stringify(i.key)==='{"_id":1}'&&Object.keys(i).every(k=>['v','key','name'].includes(k))).length!==1||
   expected.some(idx=>indexes.filter(i=>i.name!=='_id_'&&matchIndex(i,idx)).length!==1))refused();
  if(empty&&name!==MARKER&&await db.collection(name).countDocuments({},{limit:1})!==0)refused();
 }
 await assertRoles(db);
 return {status:'observed',collections:Object.keys(CATALOG).length,roles:2,syntheticOnly:true,releaseApproved:false};
}
async function migrate(connection,marker){
 const db=await target(connection,marker);
 const names=await db.listCollections({},{nameOnly:true}).toArray();
 if(names.length!==1||names[0].name!==OWNER)refused();
 const existing=await db.command({rolesInfo:1});
 if(existing.roles?.length!==0)refused();
 // Exclusive DDL reservation: create marker first. Concurrent creation or
 // partial migration refuses; never drop/recover automatically.
 await db.createCollection(MARKER,{validator:validatorFor(MARKER),validationLevel:'strict',validationAction:'error'});
 await db.collection(MARKER).insertOne({_id:MARKER_ID,schemaVersion:5,schemaDigest:schemaDigest(),ownershipDigest:markerDigest(marker),replicaSet:'grsrs',state:'initializing',syntheticOnly:true,createdAt:new Date(),readyAt:null});
 for(const [name,indexes] of Object.entries(CATALOG)){
  if(name===MARKER)continue;
  await db.createCollection(name,{validator:validatorFor(name),validationLevel:'strict',validationAction:'error'});
  for(const index of indexes){
   const {key,unique,...options}=index;
   await db.collection(name).createIndex(key,{...(unique?{unique:true}:{}),...options});
  }
 }
 for(const kind of Object.keys(ROLE_NAMES)){
  const role=roleContract(db.databaseName,kind);
  await db.command({createRole:role.role,privileges:role.privileges,roles:role.roles});
 }
 await observed(connection,marker,{state:'initializing',empty:true});
 const changed=await db.collection(MARKER).updateOne({_id:MARKER_ID,state:'initializing',ownershipDigest:markerDigest(marker),schemaDigest:schemaDigest(),syntheticOnly:true},{$set:{state:'ready',readyAt:new Date()}});
 if(changed.modifiedCount!==1)refused();
 return observed(connection,marker,{empty:true});
}
async function assertReadyTarget(connection,marker){
 const db=await target(connection,marker);
 const row=await db.collection(MARKER).findOne({_id:MARKER_ID});
 if(!markerMatches(row,marker,'ready')||await db.collection(MARKER).countDocuments({},{limit:2})!==1)refused();
 return db;
}
module.exports={migrate,observed,assertReadyTarget};
