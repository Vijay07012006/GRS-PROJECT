'use strict';
// Explicit offline/operator capability for the real tenant registry. Nothing
// mounts this on an HTTP listener. Every write is a short-lived signed command
// bound to the independently certified database marker.
const {Types:{ObjectId}}=require('mongoose');
const {readPrivatePilotConfig}=require('../config/private-pilot-config');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {assertAuthenticatedPilotPrincipal}=require('../config/production-principal-verification');
const {MARKER,MARKER_ID,assertMarker}=require('./private-pilot-catalog');
const {createPilotRegistry,privateGovernanceBytes}=require('./production-registry');
const fail=()=>{throw Error('Private registry unavailable');};
async function openPrivateRegistryAdmin(env,{connect,clock=Date.now}={}){
 if(env?.GRS_CANONICAL_PILOT_MODE!=='private-registry-candidate'||env.GRS_PILOT_RUNTIME_CONFIRMATION!=='PRIVATE_REGISTRY_COMMANDS_V8'||typeof clock!=='function')fail();
 const config=readPrivatePilotConfig({...env,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8'},'runtime');
 const observed=await connectVerifiedPilot(config,'runtime',connect?{connect}:{});let closed=false,at=0,binding;
 const {connection,replicaSet}=observed,c=name=>connection.db.collection('pilot_'+name),oid=()=>new ObjectId();
 async function ready(){
  if(closed)fail();const now=clock();if(!Number.isSafeInteger(now)||now<at)fail();
  await assertAuthenticatedPilotPrincipal(connection,{host:config.host,kind:'runtime',expectedReplicaSet:replicaSet});
  const anchor=await connection.db.collection(MARKER).findOne({_id:MARKER_ID});
  if(await connection.db.collection(MARKER).countDocuments({},{limit:2})!==1)fail();
  assertMarker(anchor,config,replicaSet,'ready',now);
  if(binding&&anchor.bindingDigest!==binding)fail();binding=anchor.bindingDigest;at=now;
 }
 async function txn(fn){const s=await connection.startSession();try{return await s.withTransaction(async()=>{await ready();return fn(s);},{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}finally{await s.endSession();}}
 try{
  await ready();
  const registry=createPilotRegistry({platformPublicKey:config.releasePublicKey,bindingDigest:binding,collection:c,ready,time:()=>at,txn,audit:(s,event,outcome,now,actorId,institutionId,subjectId)=>c('audit').insertOne({_id:oid(),institutionId,actorId,subjectId,event,outcome,createdAt:new Date(now)},{session:s}),oid,objectId:v=>new ObjectId(v),deny:fail});
  return Object.freeze({bindingDigest:binding,apply:registry.governed.apply,close:async()=>{closed=true;await observed.close();}});
 }catch{closed=true;await observed.close().catch(()=>{});fail();}
}
module.exports={openPrivateRegistryAdmin,privateGovernanceBytes};
