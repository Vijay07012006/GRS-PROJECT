'use strict';
const {createHash,createHmac,verify}=require('node:crypto');
const {CATALOG}=require('../config/production-preflight');
const {plannedProductionPrivileges}=require('../config/production-principal-verification');
const {validatorFor,equivalent}=require('./production-identity-schema');
const {activationDigest}=require('../config/private-pilot-config');
const MARKER='pilot_migration_marker',MARKER_ID='canonical-private-pilot-v5',SCOPE='private-health-only',VERSION=5;
const refuse=()=>{throw Error('Private pilot catalog refused');};
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const str={bsonType:'string',minLength:1,maxLength:255},date={bsonType:'date'},hash={bsonType:'string',pattern:'^[a-f0-9]{64}$'},version={bsonType:'int',enum:[VERSION]};
const nullableDate={anyOf:[date,{bsonType:'null'}]};
const certificatePayload={bsonType:'object',additionalProperties:false,required:['purpose','scope','approvalId','schemaVersion','catalogDigest','bindingDigest','origin','activationDigest','issuedAt','expiresAt'],properties:{purpose:{enum:['grs-private-pilot-release-v5']},scope:{enum:[SCOPE]},approvalId:str,schemaVersion:version,catalogDigest:hash,bindingDigest:hash,origin:str,activationDigest:hash,issuedAt:{bsonType:['int','long','double']},expiresAt:{bsonType:['int','long','double']}}};
function realMarkerValidator(){
 return {$jsonSchema:{bsonType:'object',additionalProperties:false,required:['_id','schemaVersion','syntheticOnly','state','scope','approvalId','atlasHost','replicaSet','origin','bindingDigest','catalogDigest','createdAt','provisionedAt','readyAt'],properties:{_id:{enum:[MARKER_ID]},schemaVersion:version,syntheticOnly:{enum:[false]},state:{enum:['initializing','provisioned','ready']},scope:{enum:[SCOPE]},approvalId:str,atlasHost:str,replicaSet:str,origin:str,bindingDigest:hash,catalogDigest:hash,createdAt:date,provisionedAt:nullableDate,readyAt:nullableDate,certificate:{bsonType:'object',additionalProperties:false,required:['payload','signature'],properties:{payload:certificatePayload,signature:{bsonType:'string',pattern:'^[A-Za-z0-9_-]{86}$'}}}}},
 $or:[{state:'initializing',provisionedAt:null,readyAt:null,certificate:{$exists:false}},{state:'provisioned',provisionedAt:{$type:'date'},readyAt:null,certificate:{$exists:false}},{state:'ready',provisionedAt:{$type:'date'},readyAt:{$type:'date'},certificate:{$exists:true}}]};
}
const plannedValidator=name=>name===MARKER?realMarkerValidator():validatorFor(name);
function stable(v){if(Array.isArray(v))return v.map(stable);if(v&&typeof v==='object')return Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])]));return v;}
function catalogDigest(){
 return createHash('sha256').update(JSON.stringify(stable({scope:SCOPE,validators:Object.keys(CATALOG).map(n=>[n,plannedValidator(n)]),indexes:Object.entries(CATALOG).map(([n,indexes])=>[n,indexes.map(i=>({...i,key:Object.entries(i.key)}))]),roles:['runtime','migration'].map(plannedProductionPrivileges)}))).digest('hex');
}
function bindingDigest(config,replicaSet){return createHmac('sha256',Buffer.from(config.marker,'hex')).update(JSON.stringify(['grs:private-pilot-marker:v5',config.host,replicaSet,config.origin,config.approvalId,catalogDigest()])).digest('hex');}
function payloadBytes(p){
 if(!exact(p,['purpose','scope','approvalId','schemaVersion','catalogDigest','bindingDigest','origin','activationDigest','issuedAt','expiresAt'])||p.purpose!=='grs-private-pilot-release-v5'||p.scope!==SCOPE||p.schemaVersion!==VERSION||
 typeof p.approvalId!=='string'||typeof p.origin!=='string'||![p.catalogDigest,p.bindingDigest,p.activationDigest].every(hex)||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>7*86400000)refuse();
 return Buffer.from(JSON.stringify([p.purpose,p.scope,p.approvalId,p.schemaVersion,p.catalogDigest,p.bindingDigest,p.origin,p.activationDigest,p.issuedAt,p.expiresAt]),'utf8');
}
function decodeCertificate(value){
 if(typeof value!=='string'||value.length>8192||! /^[A-Za-z0-9_-]+$/.test(value))refuse();
 try{const b=Buffer.from(value,'base64url');if(b.toString('base64url')!==value)refuse();return JSON.parse(b.toString('utf8'));}catch{refuse();}
}
function assertCertificate(receipt,config,marker,now){
 try{
  if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(receipt.signature)||!Number.isSafeInteger(now))refuse();
  const p=receipt.payload,signature=Buffer.from(receipt.signature,'base64url'),bytes=payloadBytes(p);
  if(signature.toString('base64url')!==receipt.signature||p.approvalId!==config.approvalId||p.origin!==config.origin||p.catalogDigest!==marker.catalogDigest||p.bindingDigest!==marker.bindingDigest||
   p.issuedAt<marker.provisionedAt.valueOf()||p.issuedAt>now||p.expiresAt<=now||config.kind==='runtime'&&p.activationDigest!==activationDigest(config.activationKey)||!verify(null,bytes,config.releasePublicKey,signature))refuse();
 }catch{refuse();}
}
function assertMarker(marker,config,replicaSet,state,now){
 if(!exact(marker,['_id','schemaVersion','syntheticOnly','state','scope','approvalId','atlasHost','replicaSet','origin','bindingDigest','catalogDigest','createdAt','provisionedAt','readyAt',...(state==='ready'?['certificate']:[])])||marker._id!==MARKER_ID||marker.schemaVersion!==VERSION||marker.syntheticOnly!==false||marker.scope!==SCOPE||marker.state!==state||marker.approvalId!==config.approvalId||
 marker.atlasHost!==config.host||marker.replicaSet!==replicaSet||marker.origin!==config.origin||marker.catalogDigest!==catalogDigest()||marker.bindingDigest!==bindingDigest(config,replicaSet)||
 !(marker.createdAt instanceof Date)||!Number.isFinite(marker.createdAt.valueOf())||marker.createdAt.valueOf()>now)refuse();
 if(state==='initializing'&&(marker.provisionedAt!==null||marker.readyAt!==null))refuse();
 if(state!=='initializing'&&(!(marker.provisionedAt instanceof Date)||!Number.isFinite(marker.provisionedAt.valueOf())||marker.provisionedAt<marker.createdAt||marker.provisionedAt.valueOf()>now))refuse();
 if(state==='provisioned'&&marker.readyAt!==null)refuse();
 if(state==='ready'){if(!(marker.readyAt instanceof Date)||!Number.isFinite(marker.readyAt.valueOf())||marker.readyAt<marker.provisionedAt||marker.readyAt.valueOf()>now)refuse();assertCertificate(marker.certificate,config,marker,now);if(marker.readyAt.valueOf()<marker.certificate.payload.issuedAt)refuse();}
}
function matchIndex(actual,expected){
 if(!actual||JSON.stringify(actual.key)!==JSON.stringify(expected.key)||Boolean(actual.unique)!==expected.unique)return false;
 const allowed=new Set(['v','key','name','unique',...Object.keys(expected).filter(k=>!['key','unique'].includes(k))]);
 if(Object.keys(actual).some(k=>!allowed.has(k)))return false;
 return ['partialFilterExpression','expireAfterSeconds'].every(k=>Object.hasOwn(expected,k)===Object.hasOwn(actual,k)&&(!Object.hasOwn(expected,k)||equivalent(actual[k],expected[k])));
}
async function inspectEmptyCatalog(db){
 const rows=await db.listCollections({},{nameOnly:false}).toArray(),names=Object.keys(CATALOG);
 if(rows.length!==names.length||names.some(n=>rows.filter(r=>r.name===n).length!==1))refuse();
 for(const [name,indexes] of Object.entries(CATALOG)){
  const row=rows.find(r=>r.name===name);
  if(row.type!=='collection'||row.options.validationLevel!=='strict'||row.options.validationAction!=='error'||!equivalent(row.options.validator,plannedValidator(name)))refuse();
  const actual=await db.collection(name).indexes();
  if(actual.length!==indexes.length+1||actual.filter(i=>i.name==='_id_'&&JSON.stringify(i.key)==='{"_id":1}'&&Object.keys(i).every(k=>['v','key','name'].includes(k))).length!==1||
     indexes.some(i=>actual.filter(a=>a.name!=='_id_'&&matchIndex(a,i)).length!==1))refuse();
  if(name!==MARKER&&await db.collection(name).countDocuments({},{limit:1})!==0)refuse();
 }
 return {status:'observed-empty',collections:names.length,catalogDigest:catalogDigest()};
}
module.exports={MARKER,MARKER_ID,SCOPE,VERSION,plannedValidator,catalogDigest,bindingDigest,payloadBytes,decodeCertificate,assertCertificate,assertMarker,inspectEmptyCatalog};
