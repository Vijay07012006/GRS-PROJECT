'use strict';
// Dedicated edge connection and admission storage. No runtime/listener mount.
// Existing canonical, hosted and local contexts are deliberately untouched.
const {createHash,createHmac,randomBytes,generateKeyPairSync,timingSafeEqual}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {createEdgeQuotaQueue}=require('./edge-quota-queue');
const {readEdgePreviewConfig,readRenderEdgeMigrationConfig,isEdgePreviewConfig,edgePreviewMaterial,DATABASE,APP_USER,MIGRATION_USER}=require('../config/edge-preview-config');
const {EDGE_CATALOG,MARKER,MARKER_ID,NONCE,QUOTA,NONCE_TTL_MS,edgeValidator,rolePlan,assertObservedEdgePrivileges,markerContract,assertMarker,assertObservedEdgeCatalog,quotaPlan,catalogDigest}=require('./edge-preview-catalog');
const CONTEXT=new WeakMap(),DISPOSABLE=/^grs_edge_runtime_test_[a-f0-9]{24}$/,PORT=27029,CI_URI='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true&retryWrites=false&retryReads=false';
const WC=Object.freeze({w:'majority',wtimeoutMS:3000}),OP_MS=3000;
const refuse=()=>{throw Error('EDGE_PREVIEW_CONTEXT_REFUSED');};
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&[Object.prototype,null].includes(Object.getPrototypeOf(o))&&Reflect.ownKeys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k)&&Object.hasOwn(Object.getOwnPropertyDescriptor(o,k),'value'));
const stamp=()=>{const n=Date.now();if(!Number.isSafeInteger(n)||n<=0)refuse();return n;};
function ciBoundary(){
 const e=process.env,id=e.GITHUB_RUN_ID,attempt=e.GITHUB_RUN_ATTEMPT;
 if(e.CI!=='true'||e.GITHUB_ACTIONS!=='true'||e.RUNNER_ENVIRONMENT!=='github-hosted'||e.GITHUB_REPOSITORY!=='Vijay07012006/GRS-PROJECT'||e.GITHUB_JOB!=='mongo-replica-set'||!/^[1-9][0-9]{0,19}$/.test(id||'')||!/^[1-9][0-9]{0,9}$/.test(attempt||'')||e.COMPOSE_PROJECT_NAME!=='grs-ci-'+id+'-'+attempt)refuse();
 const project=e.COMPOSE_PROJECT_NAME;
 const docker=args=>{try{return execFileSync('/usr/bin/docker',['--host','unix:///var/run/docker.sock',...args],{encoding:'utf8',timeout:5000,maxBuffer:16384,stdio:['ignore','pipe','pipe']}).trim();}catch{refuse();}};
 const container=docker(['ps','--no-trunc','--filter','status=running','--filter','label=com.docker.compose.project='+project,'--filter','label=com.docker.compose.service=mongo','--format','{{.ID}}']);
 if(!/^[a-f0-9]{64}$/.test(container))refuse();
 const format=['{{index .Config.Labels "com.docker.compose.project"}}','{{index .Config.Labels "com.docker.compose.service"}}','{{.State.Running}}','{{.Config.Image}}','{{json .Config.Cmd}}','{{json .NetworkSettings.Ports}}'].join('\n');
 const lines=docker(['inspect','--type','container','--format',format,container]).split('\n');
 const image='mongo@sha256:409c6c0c62512e19f2b24460e17d5114ed147d555ef4b782d72c902cb816c81c',cmd=['mongod','--replSet','grsrs','--bind_ip_all','--port','27029','--wiredTigerCacheSizeGB','0.25'];
 if(lines.length!==6||lines[0]!==project||lines[1]!=='mongo'||lines[2]!=='true'||lines[3]!==image)refuse();
 try{const ports=JSON.parse(lines[5]);if(JSON.stringify(JSON.parse(lines[4]))!==JSON.stringify(cmd)||!ports||!Array.isArray(ports['27029/tcp'])||ports['27029/tcp'].length!==1||Object.keys(ports['27029/tcp'][0]).sort().join(',')!=='HostIp,HostPort'||ports['27029/tcp'][0].HostIp!=='127.0.0.1'||ports['27029/tcp'][0].HostPort!=='27029'||Object.entries(ports).some(([k,v])=>k!=='27029/tcp'&&v!==null))refuse();}catch{refuse();}
 return container;
}
async function connect(config,kind,fixture){
 if(!isEdgePreviewConfig(config,kind))refuse();
 const name=fixture?.name||DATABASE;
 if(fixture&&(!DISPOSABLE.test(name)||fixture.container!==ciBoundary()))refuse();
 // Deliberately disable driver-level automatic operation retry even though
 // the pinned SRV URI requires retryWrites=true as an explicit declaration.
 // Core transactions may independently have their existing semantics.
 const mongoose=require('mongoose'),options={dbName:name,autoCreate:false,autoIndex:false,readPreference:'primary',retryReads:false,retryWrites:false,serverSelectionTimeoutMS:5000,connectTimeoutMS:5000,socketTimeoutMS:5000,maxPoolSize:5};
 let connection;try{connection=mongoose.createConnection(fixture?CI_URI:edgePreviewMaterial(config,'uri'),{...options,...(!fixture?{tls:true}: {})});await connection.asPromise();return connection;}catch{await connection?.close().catch(()=>{});refuse();}
}
async function principal(m){
 const {connection:c,config,fixture}=m,p=rolePlan(config.kind),name=fixture?.name||DATABASE;
 if(!isEdgePreviewConfig(config,config.kind)||m.closed||c?.readyState!==1||c.name!==name||c.db?.databaseName!==name)refuse();
 const o=c.getClient()?.options;if(o?.retryReads!==false||o?.retryWrites!==false||o?.readPreference?.mode!=='primary')refuse();
 if(fixture){
  if(!DISPOSABLE.test(name)||o.directConnection!==true||o.replicaSet!=='grsrs'||o.hosts?.length!==1||o.hosts[0].host!=='127.0.0.1'||o.hosts[0].port!==PORT||o.credentials)refuse();
 }else if(o?.srvHost!==config.host||o.tls!==true||o.credentials?.username!==p.user||o.credentials?.source!=='admin'||o.tlsAllowInvalidCertificates||o.tlsAllowInvalidHostnames||o.tlsInsecure)refuse();
 const h=await c.db.admin().command({hello:1},{maxTimeMS:OP_MS});
 if(h?.isWritablePrimary!==true||h.setName!==(fixture?'grsrs':config.replicaSet))refuse();
 const s=await c.db.command({connectionStatus:1,showPrivileges:true},{maxTimeMS:OP_MS});
 if(s?.ok!==1)refuse();
 if(fixture){
  if(s.authInfo?.authenticatedUsers?.length!==0||s.authInfo?.authenticatedUserRoles?.length!==0||s.authInfo?.authenticatedUserPrivileges?.length!==0)refuse();
 }else assertObservedEdgePrivileges(s.authInfo,config.kind);
}
function markerRow(m,state,createdAt,readyAt){
 const row=markerContract(m.config,state,createdAt,readyAt);
 if(m.fixture){const key=Buffer.from(edgePreviewMaterial(m.config,'marker'),'hex');try{row.bindingDigest=createHmac('sha256',key).update(JSON.stringify(['grs:edge-ci-marker:v1',m.fixture.name,m.fixture.container,'127.0.0.1','grsrs',row.bindingDigest])).digest('hex');}finally{key.fill(0);}row.atlasHost='127.0.0.1';row.replicaSet='grsrs';}
 return row;
}
function assertCurrentMarker(m,row,state='ready'){
 const now=stamp();if(!m.fixture){assertMarker(row,m.config,{state,now});return;}
 if(!row||!hex(row.bindingDigest)||!(row.createdAt instanceof Date)||row.createdAt.valueOf()>now||row.readyAt instanceof Date&&row.readyAt.valueOf()>now)refuse();
 const wanted=markerRow(m,state,row.createdAt,row.readyAt);
 if(!exact(row,Object.keys(wanted))||!timingSafeEqual(Buffer.from(row.bindingDigest,'hex'),Buffer.from(wanted.bindingDigest,'hex')))refuse();
 for(const [k,v] of Object.entries(wanted))if(v instanceof Date?!(row[k] instanceof Date)||row[k].valueOf()!==v.valueOf():row[k]!==v)refuse();
}
async function marker(m,state='ready',session){
 const table=m.connection.db.collection(MARKER),opts={session,maxTimeMS:OP_MS};
 if(await table.countDocuments({},{...opts,limit:2})!==1)refuse();
 assertCurrentMarker(m,await table.findOne({_id:MARKER_ID},opts),state);
}
async function observeCatalog(db,empty=false){
 const rows=await db.listCollections({},{nameOnly:false}).toArray(),indexes={},emptyCounts=empty?{}:undefined;
 for(const name of Object.keys(EDGE_CATALOG)){const table=db.collection(name);indexes[name]=await table.indexes();if(empty)emptyCounts[name]=await table.countDocuments({},{limit:2,maxTimeMS:OP_MS});}
 assertObservedEdgeCatalog(rows,indexes,{emptyCounts});
}
async function initialize(m){
 const db=m.connection.db;
 await principal(m);if((await db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();
 const createdAt=new Date(stamp()),initial=markerRow(m,'initializing',createdAt,null);
 await db.createCollection(MARKER,{validator:edgeValidator(MARKER),validationLevel:'strict',validationAction:'error',writeConcern:WC});
 const written=await db.collection(MARKER).insertOne(initial,{writeConcern:WC});if(written.acknowledged!==true||written.insertedId!==MARKER_ID)refuse();
 await marker(m,'initializing');
 for(const [name,indexes] of Object.entries(EDGE_CATALOG)){if(name===MARKER)continue;await db.createCollection(name,{validator:edgeValidator(name),validationLevel:'strict',validationAction:'error',writeConcern:WC});
  for(const {key,unique,...opts} of indexes)await db.collection(name).createIndex(key,{...(unique?{unique:true}:{}),...opts,writeConcern:WC});
 }
 await observeCatalog(db,true);await principal(m);await marker(m,'initializing');
 const readyAt=new Date(stamp());if(readyAt<createdAt)refuse();
 const changed=await db.collection(MARKER).updateOne({_id:MARKER_ID,state:'initializing',bindingDigest:initial.bindingDigest,readyAt:null},{$set:{state:'ready',readyAt}},{writeConcern:WC});
 if(changed.acknowledged!==true||changed.modifiedCount!==1||changed.matchedCount!==1)refuse();
 await marker(m);await observeCatalog(db,true);
 return Object.freeze({status:'ready-contract',syntheticOnly:true,collections:Object.keys(EDGE_CATALOG).length,catalogDigest:catalogDigest(),releaseApproved:false});
}
async function migrateEdgePreview(env){
 let c;try{const config=readEdgePreviewConfig(env,'migration');c=await connect(config,'migration');return await initialize({config,connection:c,closed:false});}catch{refuse();}finally{await c?.close().catch(()=>{});}
}
async function verifyEdgePreviewMigration(env){let connection;try{const config=readEdgePreviewConfig(env,'migration');connection=await connect(config,'migration');const m={connection,config,closed:false};await principal(m);await marker(m);await observeCatalog(connection.db,true);return Object.freeze({status:'independently-observed-empty-ready',syntheticOnly:true,catalogDigest:catalogDigest(),releaseApproved:false});}catch{refuse();}finally{await connection?.close().catch(()=>{});}}
// Dedicated provider-gated migration command; no runtime context, fixture, HTTP
// listener or caller-supplied DB override. Preflight and inspection cannot write.
async function runRenderEdgeMigration(env,operation){
 let connection;
 try{
  const config=readRenderEdgeMigrationConfig(env,operation);
  // Fresh authenticated primary selection, exact privilege and empty catalog
  // before any write. Never substitute a secondary or relax driver options.
  if(operation==='preflight'||operation==='init'){
   for(let i=0;i<3;i++){
    connection=await connect(config,'migration');
    const m={config,connection,closed:false};await principal(m);
    if((await connection.db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();
    await connection.close();connection=null;
   }
   if(operation==='preflight')return Object.freeze({status:'render-empty-primary-ready',syntheticOnly:true,releaseApproved:false});
  }
  if(operation==='init'){
   connection=await connect(config,'migration');
   const result=await initialize({config,connection,closed:false});
   if(result.status!=='ready-contract'||result.syntheticOnly!==true||result.releaseApproved!==false)refuse();
   await connection.close();connection=null;
  }
  // Separate physical connection after initialization, even when the platform
  // starts a process only once. If the schema is partial, verification refuses.
  connection=await connect(config,'migration');
  const m={config,connection,closed:false};await principal(m);await marker(m);await observeCatalog(connection.db,true);
  return Object.freeze({status:operation==='init'?'render-ready-independently-inspected':'independently-observed-empty-ready',syntheticOnly:true,catalogDigest:catalogDigest(),releaseApproved:false});
 }catch{refuse();}finally{await connection?.close().catch(()=>{});}
}
async function ready(m){if(m.closed)refuse();await principal(m);await marker(m);if(m.fixture)await observeCatalog(m.connection.db);if(m.closed)refuse();}
function meta(context,connection,origin){const m=CONTEXT.get(context);if(!m||m.closed||m.closing||m.connection!==connection||origin!==undefined&&origin!==m.config.externalOrigin)refuse();return m;}
function isEdgePreviewContext(context,connection,origin){try{meta(context,connection,origin);return true;}catch{return false;}}
async function assertEdgePreviewContext(context,connection,origin){try{const m=meta(context,connection,origin);await ready(m);if(m.closing)refuse();return m.config.externalOrigin;}catch{refuse();}}
function edgePreviewConfig(context,connection){return meta(context,connection).config;}
function edgePreviewContextMaterial(context,connection,name){const m=meta(context,connection);if(!['seed','access','operator'].includes(name))refuse();return edgePreviewMaterial(m.config,name);}
function edgePreviewPolicy(context,connection){const c=meta(context,connection).config;return {policy:Object.freeze({keyIdHex:c.keyIdHex,externalOrigin:c.externalOrigin,backendOrigin:c.backendOrigin,opaqueSubjectAliasHex:c.opaqueSubjectAliasHex,accessAudienceDigestHex:c.accessAudienceDigestHex}),publicKeySpki:new Uint8Array(Buffer.from(c.publicSpki,'base64url'))};}
function edgePreviewAdmissionStores(context,connection){
 const m=meta(context,connection);
 return Object.freeze({async reserveQuota(input){
  let request;try{if(m.closed||m.closing||!exact(input,['subjectAlias','method','asset','now'])||input.subjectAlias!==m.config.opaqueSubjectAliasHex||!['GET','POST'].includes(input.method)||typeof input.asset!=='boolean'||input.asset&&input.method!=='GET'||!Number.isSafeInteger(input.now)||Math.abs(stamp()-input.now)>5000)refuse();
   request=Object.freeze({subjectAlias:input.subjectAlias,method:input.method,asset:input.asset,now:input.now});
  }catch{return false;}
  // One bounded local queue per branded context, shared across all store
  // closures. Separate physical contexts still contend in Mongo and fail
  // closed; no transaction retry, quota reset or guard bypass.
  return m.quotaQueue.reserve(async()=>{
   let session;try{if(m.closed||m.closing||Math.abs(stamp()-request.now)>5000)refuse();
   await ready(m);if(m.closed||m.closing||Math.abs(stamp()-request.now)>5000)refuse();
   const rows=quotaPlan(m.config,request.asset?'asset':'general',request.now);session=await connection.startSession();session.startTransaction({readConcern:{level:'snapshot'},writeConcern:WC,readPreference:'primary',maxCommitTimeMS:OP_MS});await marker(m,'ready',session);
   const table=connection.db.collection(QUOTA);
   for(const {maxHits,...row} of rows){if(m.closed||m.closing||Math.abs(stamp()-request.now)>5000)refuse();const filter={bucketDigest:row.bucketDigest,windowStart:row.windowStart},prior=await table.findOne(filter,{session,maxTimeMS:OP_MS});
    if(prior){const keys=['_id',...Object.keys(row),'hits'];if(!exact(prior,keys)||!Number.isSafeInteger(prior.hits)||prior.hits<1||prior.hits>=maxHits||prior.scope!==row.scope||prior.lane!==row.lane||prior.period!==row.period||!(prior.expiresAt instanceof Date)||prior.expiresAt.valueOf()!==row.expiresAt.valueOf())refuse();
     const result=await table.updateOne({...filter,_id:prior._id,hits:prior.hits},{$inc:{hits:1}},{session,maxTimeMS:OP_MS});if(result.matchedCount!==1||result.modifiedCount!==1)refuse();
    }else{const result=await table.insertOne({...row,hits:1},{session});if(!result.insertedId)refuse();}
   }
   if(m.closed||m.closing||Math.abs(stamp()-request.now)>5000)refuse();await session.commitTransaction();return !m.closed&&!m.closing&&Math.abs(stamp()-request.now)<=5000;
  }catch{return false;}finally{if(session){if(session.inTransaction())await session.abortTransaction().catch(()=>{});await session.endSession().catch(()=>{});}}
  });
 },async reserveNonce(record){
  try{if(m.closed||m.closing||!exact(record,['keyId','nonceDigest','receivedAt','expiresAt'])||record.keyId!==m.config.keyIdHex||!hex(record.nonceDigest)||!(record.receivedAt instanceof Date)||!(record.expiresAt instanceof Date)||!Number.isSafeInteger(record.receivedAt.valueOf())||record.expiresAt.valueOf()-record.receivedAt.valueOf()!==NONCE_TTL_MS||Math.abs(stamp()-record.receivedAt.valueOf())>5000)refuse();
   await ready(m);if(m.closed||m.closing||Math.abs(stamp()-record.receivedAt.valueOf())>5000)refuse();
   const _id=new (require('mongoose').Types.ObjectId)(),result=await connection.db.collection(NONCE).insertOne({_id,keyId:record.keyId,nonceDigest:record.nonceDigest,receivedAt:new Date(record.receivedAt),expiresAt:new Date(record.expiresAt)},{writeConcern:WC});
   return !m.closed&&!m.closing&&result?.acknowledged===true&&result.insertedId?.equals(_id)===true&&Math.abs(stamp()-record.receivedAt.valueOf())<=5000;
  }catch{return false;}
 }});
}
function issueContext(m){m.quotaQueue=createEdgeQuotaQueue();const context=Object.freeze({scope:'private-synthetic-edge-preview'});CONTEXT.set(context,m);return context;}
async function closeContext(context,m){if(m.closed)return;m.closing=true;m.closed=true;CONTEXT.delete(context);await m.quotaQueue.close();await m.connection.close();}
async function openEdgePreviewContext(env){let connection;try{const config=readEdgePreviewConfig(env,'runtime');connection=await connect(config,'runtime');const m={config,connection,closed:false};await ready(m);const context=issueContext(m);return {context,connection,config,close:()=>closeContext(context,m)};}catch{await connection?.close().catch(()=>{});refuse();}}
function syntheticConfig(pair,fixtureAccessAudience){const pub=pair.publicKey.export({type:'spki',format:'der'}),hex=()=>randomBytes(32).toString('hex'),host='fixture.synthetic.mongodb.net',uri=user=>['mongodb+srv:','//',user,':',randomBytes(24).toString('base64url'),'@',host,'/',DATABASE,'?retryWrites=true&w=majority&tls=true&authSource=admin&readPreference=primary'].join('');
 const env={NODE_ENV:'production',GRS_EDGE_EXTERNAL_ORIGIN:'https://fixture.synthetic-account.workers.dev',GRS_EDGE_BACKEND_ORIGIN:'https://grs-canonical-edge-preview-fixture.onrender.com',GRS_EDGE_ATLAS_HOST:host,GRS_EDGE_REPLICA_SET:'atlas-fixture-shard-0',GRS_EDGE_PUBLIC_SPKI:pub.toString('base64url'),GRS_EDGE_KEY_ID:createHash('sha256').update(pub).digest('hex'),GRS_EDGE_AUDIENCE_DIGEST:createHash('sha256').update(fixtureAccessAudience,'utf8').digest('hex'),GRS_EDGE_SUBJECT_ALIAS:hex(),GRS_EDGE_MARKER:hex(),GRS_EDGE_FIXTURE_SEED:hex()};
 const runtime={...env,GRS_CANONICAL_EDGE_MODE:'private-edge-preview',GRS_EDGE_CONFIRMATION:'PRIVATE_SYNTHETIC_EDGE_V1',GRS_EDGE_APP_URI:uri(APP_USER),GRS_EDGE_ACCESS_KEY:hex(),GRS_EDGE_OPERATOR_KEY:hex(),RENDER:'true',RENDER_EXTERNAL_URL:env.GRS_EDGE_BACKEND_ORIGIN,PORT:'10000'};
 const migration={...env,GRS_CANONICAL_EDGE_MODE:'edge-preview-migrate',GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_EDGE_V1',GRS_EDGE_MIGRATION_URI:uri(MIGRATION_USER)};
 return {runtime:readEdgePreviewConfig(runtime,'runtime'),migration:readEdgePreviewConfig(migration,'migration')};
}
// Explicit CI only, fixed local replica, generated target. This cannot be
// selected by runtime env or caller-injected connector, name or marker.
async function openDisposableEdgePreviewContext(){
 const container=ciBoundary(),fixture={container,name:'grs_edge_runtime_test_'+randomBytes(12).toString('hex')},pair=generateKeyPairSync('ed25519'),fixtureAccessAudience=randomBytes(32).toString('hex'),configs=syntheticConfig(pair,fixtureAccessAudience);let migration,connection;
 try{migration=await connect(configs.migration,'migration',fixture);await initialize({connection:migration,config:configs.migration,fixture,closed:false});await migration.close();migration=null;
  connection=await connect(configs.runtime,'runtime',fixture);const m={connection,config:configs.runtime,fixture,closed:false};await ready(m);const context=issueContext(m);
  return {context,connection,config:configs.runtime,fixtureSigningPrivateKey:pair.privateKey,fixtureAccessAudience,async assertExistingMigrationRefused(){if(m.closed||ciBoundary()!==fixture.container)refuse();let previous;try{previous=await connect(configs.migration,'migration',fixture);const candidate={connection:previous,config:configs.migration,fixture,closed:false};await principal(candidate);await marker(candidate);try{await initialize(candidate);}catch(e){if(e?.message!=='EDGE_PREVIEW_CONTEXT_REFUSED')refuse();await marker(candidate);return true;}refuse();}finally{await previous?.close().catch(()=>{});}},async reopen(){if(m.closed||ciBoundary()!==fixture.container)refuse();let next;try{next=await connect(m.config,'runtime',fixture);const secondary={connection:next,config:m.config,fixture,closed:false};await ready(secondary);const token=issueContext(secondary);return {context:token,connection:next,config:m.config,close:()=>closeContext(token,secondary)};}catch{await next?.close().catch(()=>{});refuse();}},async close({drop=false}={}){if(m.closed||m.closing)return;m.closing=true;await m.quotaQueue.close();if(drop){try{if(ciBoundary()!==fixture.container)refuse();await ready(m);if(await connection.db.dropDatabase()!==true||(await connection.db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();}catch{refuse();}finally{await closeContext(context,m);}}else await closeContext(context,m);}};
 }catch{await migration?.close().catch(()=>{});await connection?.close().catch(()=>{});refuse();}
}
module.exports={migrateEdgePreview,verifyEdgePreviewMigration,runRenderEdgeMigration,openEdgePreviewContext,openDisposableEdgePreviewContext,isEdgePreviewContext,assertEdgePreviewContext,edgePreviewConfig,edgePreviewContextMaterial,edgePreviewPolicy,edgePreviewAdmissionStores};
