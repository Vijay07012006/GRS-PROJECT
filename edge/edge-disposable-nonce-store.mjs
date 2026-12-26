// Stage B2 isolated Mongo rehearsal only, separate marker & namespace.
// Zero URI/env override, no real/app/Atlas credentials, no hosted route.
import {createRequire} from 'node:module';
import {randomBytes} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {NONCE_TTL_MS} from './origin-admission.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
const URI='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true&retryWrites=false&retryReads=false';
const DB=/^grs_edge_test_[a-f0-9]{24}$/,HEX64=/^[a-f0-9]{64}$/,MARKER='grs_edge_test_owner',COLLECTION='pilot_edge_nonces',SCOPE='edge-nonce-disposable-v1';
const refuse=()=>{throw Error('EDGE_NONCE_STORE_REFUSED');};
// Match the actual GitHub-hosted integration job and independently observe
// the running pinned Compose container on the fixed local Docker socket.
// Test environment flags alone do not authorize a connection. A local
// preview on the same port is not this uniquely identified CI replica.
function ciBoundary(){
 const e=process.env,id=e.GITHUB_RUN_ID,attempt=e.GITHUB_RUN_ATTEMPT;
 if(e.CI!=='true'||e.GITHUB_ACTIONS!=='true'||e.RUNNER_ENVIRONMENT!=='github-hosted'||e.GITHUB_REPOSITORY!=='Vijay07012006/GRS-PROJECT'||e.GITHUB_JOB!=='mongo-replica-set'||!/^[1-9][0-9]{0,19}$/.test(id||'')||!/^[1-9][0-9]{0,9}$/.test(attempt||'')||e.COMPOSE_PROJECT_NAME!=='grs-ci-'+id+'-'+attempt)refuse();
 const project=e.COMPOSE_PROJECT_NAME;
 const docker=args=>{try{return execFileSync('/usr/bin/docker',['--host','unix:///var/run/docker.sock',...args],{encoding:'utf8',timeout:5000,maxBuffer:16384,stdio:['ignore','pipe','pipe']}).trim();}catch{refuse();}};
 const container=docker(['ps','--no-trunc','--filter','status=running','--filter','label=com.docker.compose.project='+project,'--filter','label=com.docker.compose.service=mongo','--format','{{.ID}}']);
 if(!/^[a-f0-9]{64}$/.test(container))refuse();
 const format=['{{index .Config.Labels "com.docker.compose.project"}}','{{index .Config.Labels "com.docker.compose.service"}}','{{.State.Running}}','{{.Config.Image}}','{{json .Config.Cmd}}','{{json .NetworkSettings.Ports}}'].join('\n');
 const lines=docker(['inspect','--type','container','--format',format,container]).split('\n');
 const image='mongo@sha256:409c6c0c62512e19f2b24460e17d5114ed147d555ef4b782d72c902cb816c81c';
 const cmd=['mongod','--replSet','grsrs','--bind_ip_all','--port','27029','--wiredTigerCacheSizeGB','0.25'];
 if(lines.length!==6||lines[0]!==project||lines[1]!=='mongo'||lines[2]!=='true'||lines[3]!==image)refuse();
 try{const ports=JSON.parse(lines[5]);if(JSON.stringify(JSON.parse(lines[4]))!==JSON.stringify(cmd)||!ports||!Array.isArray(ports['27029/tcp'])||ports['27029/tcp'].length!==1||Object.keys(ports['27029/tcp'][0]).sort().join(',')!=='HostIp,HostPort'||ports['27029/tcp'][0].HostIp!=='127.0.0.1'||ports['27029/tcp'][0].HostPort!=='27029'||Object.entries(ports).some(([k,v])=>k!=='27029/tcp'&&v!==null))refuse();}catch{refuse();}
}

const freeze=v=>{if(v&&typeof v==='object'){Object.values(v).forEach(freeze);Object.freeze(v);}return v;};
const hash={bsonType:'string',pattern:'^[a-f0-9]{64}$'},date={bsonType:'date'};
const markerValidator=freeze({$jsonSchema:{bsonType:'object',additionalProperties:false,required:['_id','marker','scope','syntheticOnly'],properties:{_id:{enum:[SCOPE]},marker:hash,scope:{enum:[SCOPE]},syntheticOnly:{enum:[true]}}}});
export const nonceValidator=freeze({$jsonSchema:{bsonType:'object',additionalProperties:false,required:['_id','keyId','nonceDigest','receivedAt','expiresAt'],properties:{_id:{bsonType:'objectId'},keyId:hash,nonceDigest:hash,receivedAt:date,expiresAt:date}},$expr:{$eq:['$expiresAt',{$add:['$receivedAt',NONCE_TTL_MS]}]}});
export const nonceIndexes=freeze([{key:{keyId:1,nonceDigest:1},name:'edge_nonce_unique',unique:true},{key:{expiresAt:1},name:'edge_nonce_expiry',expireAfterSeconds:0}]);
function exactRecord(v){if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))refuse();const d=Object.getOwnPropertyDescriptors(v),keys=['keyId','nonceDigest','receivedAt','expiresAt'];if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!Object.hasOwn(d,k)||!Object.hasOwn(d[k],'value')||!d[k].enumerable))refuse();const x=Object.fromEntries(keys.map(k=>[k,d[k].value]));if(typeof x.keyId!=='string'||!HEX64.test(x.keyId)||typeof x.nonceDigest!=='string'||!HEX64.test(x.nonceDigest)||!(x.receivedAt instanceof Date)||!(x.expiresAt instanceof Date)||!Number.isSafeInteger(x.receivedAt.valueOf())||x.receivedAt.valueOf()<1||x.expiresAt.valueOf()-x.receivedAt.valueOf()!==NONCE_TTL_MS)refuse();return x;}
const stable=v=>Array.isArray(v)?v.map(stable):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;
const equal=(a,b)=>JSON.stringify(stable(a))===JSON.stringify(stable(b));
const OWNED=new WeakMap();
async function guard(meta,{catalog=false}={}){
 const {client,db,name,marker}=meta;if(meta.closed||!DB.test(name)||db.databaseName!==name||client.options.directConnection!==true||client.options.retryWrites!==false||client.options.retryReads!==false||client.options.hosts.length!==1||client.options.hosts[0].host!=='127.0.0.1'||client.options.hosts[0].port!==27029||client.options.replicaSet!=='grsrs')refuse();
 const hello=await db.admin().command({hello:1});if(hello?.setName!=='grsrs'||hello?.isWritablePrimary!==true)refuse();
 const sentinel=db.collection(MARKER),owner=await sentinel.findOne({_id:SCOPE});if(await sentinel.countDocuments({},{limit:2})!==1||!owner||Object.keys(owner).sort().join(',')!=='_id,marker,scope,syntheticOnly'||owner.marker!==marker||owner.scope!==SCOPE||owner.syntheticOnly!==true)refuse();
 if(catalog){const rows=await db.listCollections({},{nameOnly:false}).toArray();if(rows.length!==2||rows.filter(x=>x.name===MARKER).length!==1)refuse();const ownerCatalog=rows.find(x=>x.name===MARKER);if(ownerCatalog.type!=='collection'||ownerCatalog.options.validationLevel!=='strict'||ownerCatalog.options.validationAction!=='error'||!equal(ownerCatalog.options.validator,markerValidator))refuse();const item=rows.find(x=>x.name===COLLECTION);if(!item||item.type!=='collection'||item.options.validationLevel!=='strict'||item.options.validationAction!=='error'||!equal(item.options.validator,nonceValidator))refuse();
  const indexes=await db.collection(COLLECTION).indexes();if(indexes.length!==3||indexes.filter(x=>x.name==='_id_'&&equal(x.key,{_id:1})).length!==1)refuse();for(const expected of nonceIndexes){const observed=indexes.filter(x=>x.name===expected.name);if(observed.length!==1)refuse();const {v,...actual}=observed[0];if(JSON.stringify(actual.key)!==JSON.stringify(expected.key)||!equal(actual,expected))refuse();}}
}
// A caller cannot supply a client, connection string, host, database name,
// marker or mocked principal to this constructor. Only its owned random
// namespace is admitted; it does not reuse the existing canonical catalog.
export async function openDisposableEdgeNonceStore(){
 ciBoundary();
 const {MongoClient,ObjectId}=require('mongoose').mongo;const name='grs_edge_test_'+randomBytes(12).toString('hex'),marker=randomBytes(32).toString('hex'),client=new MongoClient(URI,{serverSelectionTimeoutMS:4000,maxPoolSize:3});let meta;
 try{await client.connect();const db=client.db(name);meta={client,db,name,marker,closed:false,ObjectId};const hello=await db.admin().command({hello:1});if(hello?.setName!=='grsrs'||hello?.isWritablePrimary!==true||(await db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();
  await db.createCollection(MARKER,{validator:markerValidator,validationLevel:'strict',validationAction:'error'});await db.collection(MARKER).insertOne({_id:SCOPE,marker,scope:SCOPE,syntheticOnly:true},{writeConcern:{w:'majority',wtimeoutMS:3000}});await guard(meta);
  await db.createCollection(COLLECTION,{validator:nonceValidator,validationLevel:'strict',validationAction:'error'});for(const {key,...options} of nonceIndexes)await db.collection(COLLECTION).createIndex(key,options);await guard(meta,{catalog:true});
  const store=Object.freeze({scope:SCOPE});OWNED.set(store,meta);return store;
 }catch{if(meta)meta.closed=true;await client.close().catch(()=>{});refuse();}
}
// Multiple adapter closures share one verified owned store, so race/restart
// behavior is exercised without any in-memory deduplication. No call retries.
function repository(meta){return Object.freeze({async reserve(record){try{const row=exactRecord(record);await guard(meta,{catalog:true});if(Math.abs(Date.now()-row.receivedAt.valueOf())>5000)refuse();const _id=new meta.ObjectId(),result=await meta.db.collection(COLLECTION).insertOne({_id,...row},{writeConcern:{w:'majority',wtimeoutMS:3000}});return result?.acknowledged===true&&result.insertedId?.equals(_id)===true;}catch{return false;}}});}
export function createDisposableNonceRepository(store){const meta=OWNED.get(store);if(!meta||meta.closed)refuse();return repository(meta);}
// Recreated connection is bound to the original opaque owned store; no raw
// target or marker can be supplied. Tests can prove persistence independently
// of a particular client/adapter, not an in-memory promise.
export async function reopenDisposableNonceRepository(store){const owner=OWNED.get(store);if(!owner||owner.closed)refuse();ciBoundary();const {MongoClient}=require('mongoose').mongo,client=new MongoClient(URI,{serverSelectionTimeoutMS:4000,maxPoolSize:3});let meta;try{await client.connect();meta={...owner,client,db:client.db(owner.name),closed:false};await guard(meta,{catalog:true});const repo=repository(meta);return Object.freeze({reserve:repo.reserve,close:async()=>{if(meta.closed)return;meta.closed=true;await client.close();}});}catch{if(meta)meta.closed=true;await client.close().catch(()=>{});refuse();}}
export async function inspectDisposableEdgeNonceStore(store){const meta=OWNED.get(store);if(!meta||meta.closed)refuse();await guard(meta,{catalog:true});return {scope:SCOPE,rows:await meta.db.collection(COLLECTION).countDocuments({}),catalogVerified:true};}
export async function closeDisposableEdgeNonceStore(store,{drop=false}={}){const meta=OWNED.get(store);if(!meta||meta.closed)refuse();try{if(drop){await guard(meta,{catalog:true});if(await meta.db.dropDatabase()!==true||(await meta.db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();}}catch{refuse();}finally{meta.closed=true;OWNED.delete(store);await meta.client.close().catch(()=>{});}}
