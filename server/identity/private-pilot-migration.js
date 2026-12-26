'use strict';
const {CATALOG}=require('../config/production-preflight');
const {readPrivatePilotConfig}=require('../config/private-pilot-config');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {MARKER,MARKER_ID,SCOPE,VERSION,plannedValidator,catalogDigest,bindingDigest,decodeCertificate,assertCertificate,assertMarker,inspectEmptyCatalog}=require('./private-pilot-catalog');
const refuse=()=>{throw Error('Private pilot migration refused');};
function report(marker){
 return {status:marker.state,scope:SCOPE,schemaVersion:VERSION,approvalId:marker.approvalId,origin:marker.origin,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,provisionedAt:marker.provisionedAt,releaseApproved:false};
}
async function runPrivateMigration(env,operation,{connect,clock=Date.now}={}){
 const config=readPrivatePilotConfig(env,'migration',operation),verified=await connectVerifiedPilot(config,'migration',connect?{connect}:{});
 const {connection,replicaSet}=verified,db=connection.db,now=()=>{const t=clock();if(!Number.isSafeInteger(t)||t<0)refuse();return t;};
 try{
  if(operation==='init'){
   if((await db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();
   const marker={_id:MARKER_ID,schemaVersion:VERSION,syntheticOnly:false,state:'initializing',scope:SCOPE,approvalId:config.approvalId,atlasHost:config.host,replicaSet,origin:config.origin,bindingDigest:bindingDigest(config,replicaSet),catalogDigest:catalogDigest(),createdAt:new Date(now()),provisionedAt:null,readyAt:null};
   // First collection is exclusive reservation. Partial or existing v1-v5
   // namespace refuses on rerun; this utility never deletes or upgrades.
   await db.createCollection(MARKER,{validator:plannedValidator(MARKER),validationLevel:'strict',validationAction:'error'});
   await db.collection(MARKER).insertOne(marker);
   for(const [name,indexes] of Object.entries(CATALOG)){
    if(name===MARKER)continue;
    await db.createCollection(name,{validator:plannedValidator(name),validationLevel:'strict',validationAction:'error'});
    for(const index of indexes){const {key,unique,...options}=index;await db.collection(name).createIndex(key,{...(unique?{unique:true}:{}),...options});}
   }
   await inspectEmptyCatalog(db);
   const at=new Date(now()),changed=await db.collection(MARKER).updateOne({_id:MARKER_ID,state:'initializing',bindingDigest:marker.bindingDigest,catalogDigest:marker.catalogDigest,syntheticOnly:false},{$set:{state:'provisioned',provisionedAt:at}});
   if(changed.modifiedCount!==1)refuse();
   const observed=await db.collection(MARKER).findOne({_id:MARKER_ID});assertMarker(observed,config,replicaSet,'provisioned',now());
   return report(observed);
  }
  const marker=await db.collection(MARKER).findOne({_id:MARKER_ID});
  if(await db.collection(MARKER).countDocuments({},{limit:2})!==1)refuse();
  assertMarker(marker,config,replicaSet,'provisioned',now());
  await inspectEmptyCatalog(db);
  if(operation==='inspect')return report(marker);
  const receipt=decodeCertificate(config.certificate),at=now();
  assertCertificate(receipt,config,marker,at);
  const changed=await db.collection(MARKER).updateOne({_id:MARKER_ID,state:'provisioned',bindingDigest:marker.bindingDigest,catalogDigest:marker.catalogDigest,provisionedAt:marker.provisionedAt,syntheticOnly:false},{$set:{state:'ready',readyAt:new Date(at),certificate:receipt}});
  if(changed.modifiedCount!==1)refuse();
  const ready=await db.collection(MARKER).findOne({_id:MARKER_ID});assertMarker(ready,config,replicaSet,'ready',now());
  return report(ready);
 }catch{refuse();}finally{await verified.close().catch(()=>{});}
}
module.exports={runPrivateMigration};
