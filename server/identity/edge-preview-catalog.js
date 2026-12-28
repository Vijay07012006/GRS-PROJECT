'use strict';
// Pure contract and observed-metadata checker only. No database/network call.
const {createHash,createHmac,timingSafeEqual}=require('node:crypto');
const {CATALOG,runtimeActions}=require('../config/production-preflight');
const {validatorFor,schemaDigest,equivalent}=require('./production-identity-schema');
const {DATABASE,APP_USER,MIGRATION_USER,ROLES,isEdgePreviewConfig,edgePreviewMaterial}=require('../config/edge-preview-config');
const BASE='72b89876bfea33599bf126654b6330a624a7171a2e47e685823a8a7ad7c07c07';
const MARKER='pilot_migration_marker',MARKER_ID='canonical-edge-preview-v1',NONCE='pilot_edge_nonces',QUOTA='pilot_edge_quotas',SCOPE='private-synthetic-edge-preview',VERSION=1,NONCE_TTL_MS=600000;
const DAY=86400000,MINUTE=60000,GRACE=600000;
const refuse=()=>{throw Error('EDGE_PREVIEW_CATALOG_REFUSED');};
if(schemaDigest()!==BASE)refuse();
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const stable=v=>Array.isArray(v)?v.map(stable):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;
const digest=v=>createHash('sha256').update(JSON.stringify(stable(v))).digest('hex');
const enumString=(...values)=>({bsonType:'string',enum:values});
const string={bsonType:'string',minLength:1,maxLength:253},hash={bsonType:'string',pattern:'^[a-f0-9]{64}$'},date={bsonType:'date'},nullableDate={anyOf:[date,{bsonType:'null'}]},id={bsonType:'objectId'};
const object=properties=>({bsonType:'object',additionalProperties:false,required:Object.keys(properties),properties});
const int=(min,max)=>({bsonType:['int','long','double'],minimum:min,maximum:max,multipleOf:1});
const frozen=v=>{if(v&&typeof v==='object'){Object.values(v).forEach(frozen);Object.freeze(v);}return v;};
const LIMITS=frozen({subject:{general:20,asset:60,total:1000},global:{general:30,asset:80,total:1200}});
const contracts=[];
for(const [scope,limits] of Object.entries(LIMITS))for(const [lane,max] of Object.entries(limits))contracts.push({scope,lane,period:lane==='total'?'day':'minute',max,width:lane==='total'?DAY:MINUTE});
const quotaRules=contracts.map(({scope,lane,period,max,width})=>({scope,lane,period,hits:{$gte:1,$lte:max},$expr:{$and:[{$eq:[{$mod:[{$toLong:'$windowStart'},width]},0]},{$eq:['$expiresAt',{$add:['$windowStart',width+GRACE]}]}]}}));
function edgeValidator(name){
 if(name===MARKER)return {$jsonSchema:object({_id:enumString(MARKER_ID),schemaVersion:{bsonType:'int',enum:[VERSION]},baseSchemaDigest:hash,catalogDigest:hash,bindingDigest:hash,fixtureDigest:hash,edgeKeyId:hash,audienceDigest:hash,subjectAlias:hash,atlasHost:string,replicaSet:string,externalOrigin:string,backendOrigin:string,scope:enumString(SCOPE),syntheticOnly:{enum:[true]},state:enumString('initializing','ready'),createdAt:date,readyAt:nullableDate}),$or:[{state:'initializing',readyAt:null},{state:'ready',readyAt:{$type:'date'}}]};
 if(name===NONCE)return {$jsonSchema:object({_id:id,keyId:hash,nonceDigest:hash,receivedAt:date,expiresAt:date}),$expr:{$eq:['$expiresAt',{$add:['$receivedAt',NONCE_TTL_MS]}]}};
 if(name===QUOTA)return {$jsonSchema:object({_id:id,bucketDigest:hash,scope:enumString('subject','global'),lane:enumString('general','asset','total'),period:enumString('minute','day'),windowStart:date,hits:int(1,1200),expiresAt:date}),$or:structuredClone(quotaRules)};
 const v=validatorFor(name);
 // Dedicated synthetic namespace is stricter than the reusable v8 schemas.
 // Canonical address fields are limited to reserved .invalid identities.
 for(const k of ['canonicalEmail','email','targetEmail','oldEmail','newEmail']){const p=v.$jsonSchema.properties[k];if(p){if(typeof p.pattern!=='string'||!p.pattern.startsWith('^'))refuse();p.pattern='^(?=.*\\.invalid$)'+p.pattern.slice(1);}}
 return v;
}
const idx=(key,unique=false,extra={})=>({key,unique,...extra});
const EDGE_CATALOG=frozen({...structuredClone(CATALOG),[NONCE]:[idx({keyId:1,nonceDigest:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})],[QUOTA]:[idx({bucketDigest:1,windowStart:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})]});
function rolePlan(kind){
 if(!Object.hasOwn(ROLES,kind))refuse();
 const privileges=Object.keys(EDGE_CATALOG).map(collection=>({resource:{db:DATABASE,collection},actions:kind==='runtime'?(collection===NONCE?['insert']:collection===QUOTA?['find','insert','update']:runtimeActions(collection)):['find','createIndex','createCollection',...(collection===MARKER?['insert','update']:[])]}));
 if(kind==='migration')privileges.push({resource:{db:DATABASE,collection:''},actions:['listCollections','listIndexes']});
 return {user:kind==='runtime'?APP_USER:MIGRATION_USER,role:ROLES[kind],authenticationDb:'admin',roleDb:'admin',privileges};
}
function sameSet(a,b){return Array.isArray(a)&&a.length===b.length&&new Set(a).size===a.length&&b.every(x=>a.includes(x));}
function assertObservedEdgePrivileges(authInfo,kind){
 const plan=rolePlan(kind),u=authInfo?.authenticatedUsers,r=authInfo?.authenticatedUserRoles,p=authInfo?.authenticatedUserPrivileges;
 if(!Array.isArray(u)||u.length!==1||!exact(u[0],['user','db'])||u[0].user!==plan.user||u[0].db!=='admin'||!Array.isArray(r)||r.length!==1||!exact(r[0],['role','db'])||r[0].role!==plan.role||r[0].db!=='admin'||!Array.isArray(p)||p.length!==plan.privileges.length)refuse();
 for(const x of p)if(!exact(x,['resource','actions'])||!exact(x.resource,['db','collection'])||x.resource.db!==DATABASE)refuse();
 for(const x of plan.privileges){const match=p.filter(v=>v.resource.collection===x.resource.collection);if(match.length!==1||!sameSet(match[0].actions,x.actions))refuse();}
 return Object.freeze({status:'observed-contract-match',kind,releaseApproved:false});
}
function catalogDigest(){return digest({scope:SCOPE,base:BASE,version:VERSION,validators:Object.keys(EDGE_CATALOG).map(n=>[n,edgeValidator(n)]),indexes:Object.entries(EDGE_CATALOG).map(([n,indexes])=>[n,indexes.map(i=>({...i,key:Object.entries(i.key)}))]),roles:['runtime','migration'].map(rolePlan),limits:LIMITS});}
function fixtureDigest(c){if(!isEdgePreviewConfig(c))refuse();return digest(['grs:edge-fixture:v1',edgePreviewMaterial(c,'seed')]);}
function bindingDigest(c){
 if(!isEdgePreviewConfig(c))refuse();
 return createHmac('sha256',Buffer.from(edgePreviewMaterial(c,'marker'),'hex')).update(JSON.stringify(['grs:edge-marker:v1',DATABASE,APP_USER,MIGRATION_USER,ROLES.runtime,ROLES.migration,c.host,c.replicaSet,c.externalOrigin,c.backendOrigin,c.keyIdHex,c.accessAudienceDigestHex,c.opaqueSubjectAliasHex,fixtureDigest(c),catalogDigest()])).digest('hex');
}
function markerContract(c,state,createdAt,readyAt=null){if(!isEdgePreviewConfig(c)||!['initializing','ready'].includes(state)||!(createdAt instanceof Date)||!Number.isSafeInteger(createdAt.valueOf())||createdAt.valueOf()<1||(state==='initializing'?readyAt!==null:!(readyAt instanceof Date)||!Number.isSafeInteger(readyAt.valueOf())||readyAt<createdAt))refuse();return {_id:MARKER_ID,schemaVersion:VERSION,baseSchemaDigest:BASE,catalogDigest:catalogDigest(),bindingDigest:bindingDigest(c),fixtureDigest:fixtureDigest(c),edgeKeyId:c.keyIdHex,audienceDigest:c.accessAudienceDigestHex,subjectAlias:c.opaqueSubjectAliasHex,atlasHost:c.host,replicaSet:c.replicaSet,externalOrigin:c.externalOrigin,backendOrigin:c.backendOrigin,scope:SCOPE,syntheticOnly:true,state,createdAt:new Date(createdAt),readyAt:readyAt?new Date(readyAt):null};}
function assertMarker(marker,c,{state='ready',now=Date.now()}={}){
 if(!marker||!Number.isSafeInteger(now)||!hex(marker.bindingDigest)||!(marker.createdAt instanceof Date)||marker.createdAt.valueOf()>now||marker.readyAt instanceof Date&&marker.readyAt.valueOf()>now)refuse();
 const expected=markerContract(c,state,marker.createdAt,marker.readyAt);if(!exact(marker,Object.keys(expected))||!timingSafeEqual(Buffer.from(marker.bindingDigest,'hex'),Buffer.from(expected.bindingDigest,'hex')))refuse();
 for(const [k,v] of Object.entries(expected)){if(v instanceof Date?!(marker[k] instanceof Date)||marker[k].valueOf()!==v.valueOf():marker[k]!==v)refuse();}
 return Object.freeze({status:'marker-contract-match',releaseApproved:false});
}
function matchIndex(a,b){if(!a||JSON.stringify(a.key)!==JSON.stringify(b.key)||Boolean(a.unique)!==b.unique||typeof a.name!=='string'||a.name==='_id_'||Object.keys(a).some(k=>!['v','key','name','unique',...Object.keys(b)].includes(k)))return false;return ['partialFilterExpression','expireAfterSeconds'].every(k=>Object.hasOwn(a,k)===Object.hasOwn(b,k)&&(!Object.hasOwn(b,k)||equivalent(a[k],b[k])));}
function assertObservedEdgeCatalog(rows,indexes,{emptyCounts}={}){
 const names=Object.keys(EDGE_CATALOG);if(!Array.isArray(rows)||rows.length!==names.length||!exact(indexes,names)||emptyCounts!==undefined&&!exact(emptyCounts,names))refuse();
 for(const n of names){const matches=rows.filter(r=>r.name===n);if(matches.length!==1)refuse();const r=matches[0],actual=indexes[n],expected=EDGE_CATALOG[n];
 if(r.type!=='collection'||!exact(r.options,['validator','validationLevel','validationAction'])||r.options.validationLevel!=='strict'||r.options.validationAction!=='error'||!equivalent(r.options.validator,edgeValidator(n))||!Array.isArray(actual)||actual.length!==expected.length+1||actual.filter(i=>i.name==='_id_'&&JSON.stringify(i.key)==='{"_id":1}'&&Object.keys(i).every(k=>['v','key','name'].includes(k))).length!==1||expected.some(i=>actual.filter(a=>matchIndex(a,i)).length!==1)||emptyCounts!==undefined&&emptyCounts[n]!== (n===MARKER?1:0))refuse();}
 return Object.freeze({status:'catalog-contract-match',collections:names.length,releaseApproved:false});
}
// Four durable counters per request. Transaction must reserve all or none,
// with exact expected hits below limit; ambiguous or duplicate race denies.
function quotaPlan(c,lane,now){
 if(!isEdgePreviewConfig(c,'runtime')||!['general','asset'].includes(lane)||!Number.isSafeInteger(now)||now<=0||now>8640000000000000-DAY-GRACE)refuse();
 return ['subject','global'].flatMap(scope=>[lane,'total'].map(kind=>{
  const period=kind==='total'?'day':'minute',width=period==='day'?DAY:MINUTE,start=Math.floor(now/width)*width;
  return {bucketDigest:digest(['grs:edge-quota:v1',scope,kind,period,scope==='subject'?c.opaqueSubjectAliasHex:'global']),scope,lane:kind,period,windowStart:new Date(start),expiresAt:new Date(start+width+GRACE),maxHits:LIMITS[scope][kind]};
 }));
}
module.exports={MARKER,MARKER_ID,NONCE,QUOTA,SCOPE,VERSION,NONCE_TTL_MS,LIMITS,EDGE_CATALOG,edgeValidator,rolePlan,assertObservedEdgePrivileges,catalogDigest,fixtureDigest,bindingDigest,markerContract,assertMarker,assertObservedEdgeCatalog,quotaPlan};
