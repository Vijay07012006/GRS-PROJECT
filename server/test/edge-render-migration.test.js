'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,createHash}=require('node:crypto'),{spawnSync}=require('node:child_process'),M=require('node:module'),path=require('node:path');
const {readEdgePreviewConfig,readRenderEdgeMigrationConfig,DATABASE,APP_USER,MIGRATION_USER}=require('../config/edge-preview-config');
const {validateRenderMigrationCommand}=require('../edge-preview-render-migrate');
const {validateEdgeMigrationCommand}=require('../edge-preview-migrate');
const {validateEdgeRuntimeCommand}=require('../edge-preview-runtime');
const {rolePlan,markerContract,EDGE_CATALOG,MARKER}=require('../identity/edge-preview-catalog');
const {runRenderEdgeMigration}=require('../identity/edge-preview-context');
const hex=()=>randomBytes(32).toString('hex');
function fixture(operation='preflight'){
 const pub=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}),host='fixture.synthetic.mongodb.net',name='grs-canonical-edge-preview-fixture',backend='https://'+name+'.onrender.com',commit=randomBytes(20).toString('hex'),service='srv-'+randomBytes(10).toString('hex');
 const uri=user=>['mongodb+srv:','//',user,':',randomBytes(24).toString('base64url'),'@',host,'/',DATABASE,'?retryWrites=true&w=majority&tls=true&authSource=admin&readPreference=primary'].join('');
 const common={NODE_ENV:'production',GRS_EDGE_EXTERNAL_ORIGIN:'https://fixture.synthetic-account.workers.dev',GRS_EDGE_BACKEND_ORIGIN:backend,GRS_EDGE_ATLAS_HOST:host,GRS_EDGE_REPLICA_SET:'atlas-fixture-shard-0',GRS_EDGE_PUBLIC_SPKI:pub.toString('base64url'),GRS_EDGE_KEY_ID:createHash('sha256').update(pub).digest('hex'),GRS_EDGE_AUDIENCE_DIGEST:hex(),GRS_EDGE_SUBJECT_ALIAS:hex(),GRS_EDGE_MARKER:hex(),GRS_EDGE_FIXTURE_SEED:hex()};
 const local={...common,GRS_CANONICAL_EDGE_MODE:'edge-preview-migrate',GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_EDGE_V1',GRS_EDGE_MIGRATION_URI:uri(MIGRATION_USER)};
 const render={...local,GRS_CANONICAL_EDGE_MODE:'edge-preview-render-migrate',GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_RENDER_EDGE_V1',GRS_EDGE_RENDER_SERVICE_ID:service,GRS_EDGE_RENDER_COMMIT:commit,GRS_EDGE_RENDER_OPERATION:operation,RENDER:'true',IS_PULL_REQUEST:'false',RENDER_SERVICE_TYPE:'web',RENDER_WEB_CONCURRENCY:'1',RENDER_EXTERNAL_URL:backend,RENDER_EXTERNAL_HOSTNAME:name+'.onrender.com',RENDER_SERVICE_NAME:name,RENDER_GIT_REPO_SLUG:'Vijay07012006/GRS-PROJECT',RENDER_GIT_BRANCH:'review/grs-authenticated-edge-foundation',RENDER_GIT_COMMIT:commit,RENDER_SERVICE_ID:service,PORT:'10000'};
 const runtime={...common,GRS_CANONICAL_EDGE_MODE:'private-edge-preview',GRS_EDGE_CONFIRMATION:'PRIVATE_SYNTHETIC_EDGE_V1',GRS_EDGE_APP_URI:uri(APP_USER),GRS_EDGE_ACCESS_KEY:hex(),GRS_EDGE_OPERATOR_KEY:hex(),RENDER:'true',RENDER_EXTERNAL_URL:backend,PORT:'10000'};
 return {local,render,runtime};
}
test('provider-only selector accepts exact operation and preserves original local/runtime rejection and marker binding',()=>{
 for(const operation of ['preflight','init','inspect']){
  const {local,render,runtime}=fixture(operation),c=validateRenderMigrationCommand([operation],render).config;
  assert.equal(c.kind,'migration');assert.equal(c.port,null);assert.equal(c.syntheticOnly,true);
  const at=new Date(1000);assert.deepEqual(markerContract(c,'initializing',at),markerContract(readEdgePreviewConfig(local,'migration'),'initializing',at));
  for(const key of ['GRS_EDGE_MIGRATION_URI','GRS_EDGE_MARKER','GRS_EDGE_FIXTURE_SEED'])assert(!JSON.stringify(c).includes(render[key]));
  assert.throws(()=>validateEdgeMigrationCommand(['init'],render),/REFUSED/);assert.throws(()=>validateEdgeRuntimeCommand([],render),/REFUSED/);
  for(const other of [local,runtime,{}, {...render,GRS_EDGE_RENDER_OPERATION:'wrong'}])assert.throws(()=>readRenderEdgeMigrationConfig(other,operation),/REFUSED/);
  for(const args of [[],['INIT'],['init','inspect'],['--init'],['fixture']])assert.throws(()=>validateRenderMigrationCommand(args,render),/REFUSED/);
 }
});
test('wrong provider scope, branch, commit, service, operation, TLS URI or mixed secrets fail closed',()=>{
 const {render,runtime}=fixture('init');
 for(const key of ['RENDER','IS_PULL_REQUEST','RENDER_SERVICE_TYPE','RENDER_WEB_CONCURRENCY','RENDER_EXTERNAL_URL','RENDER_EXTERNAL_HOSTNAME','RENDER_SERVICE_NAME','RENDER_GIT_REPO_SLUG','RENDER_GIT_BRANCH','RENDER_GIT_COMMIT','RENDER_SERVICE_ID','GRS_EDGE_RENDER_SERVICE_ID','GRS_EDGE_RENDER_COMMIT','GRS_EDGE_RENDER_OPERATION','PORT','NODE_ENV','GRS_EDGE_CONFIRMATION']){
  const absent={...render};delete absent[key];assert.throws(()=>validateRenderMigrationCommand(['init'],absent),/REFUSED/,key+' absent');assert.throws(()=>validateRenderMigrationCommand(['init'],{...render,[key]:'wrong'}),/REFUSED/,key+' wrong');
 }
 for(const changes of [{IS_PULL_REQUEST:'true'},{RENDER_GIT_BRANCH:'main'},{GRS_EDGE_APP_URI:runtime.GRS_EDGE_APP_URI},{GRS_EDGE_ACCESS_KEY:hex()},{GRS_EDGE_UNKNOWN:''},{MONGO_URI:'ignored'},{GRS_EDGE_MIGRATION_URI:render.GRS_EDGE_MIGRATION_URI.replace('tls=true','tls=false')},{GRS_EDGE_MIGRATION_URI:render.GRS_EDGE_MIGRATION_URI.replace(DATABASE,'unrelated')},{GRS_EDGE_MIGRATION_URI:runtime.GRS_EDGE_APP_URI},{GRS_EDGE_MIGRATION_URI:render.GRS_EDGE_MIGRATION_URI+'&tlsInsecure=true'}])assert.throws(()=>validateRenderMigrationCommand(['init'],{...render,...changes}),/REFUSED/);
});
// Simulate the driver boundary only. The actual schema, plan, marker and
// initializer code execute, but no socket or provider credential is used.
function fakeAdapter(env,{nonempty=false,badPrimary=false,badRole=false,failWrite=false}={}){
 const tables=new Map(),counters={connect:0,close:0,writes:0};const plan=rolePlan('migration');
 if(nonempty)tables.set('unexpected',{rows:[],indexes:[],options:{}});
 const exactOptions={retryReads:false,retryWrites:false,readPreference:{mode:'primary'},srvHost:env.GRS_EDGE_ATLAS_HOST,tls:true,credentials:{username:MIGRATION_USER,source:'admin'}};
 const db={databaseName:DATABASE,admin:()=>({command:async()=>({isWritablePrimary:!badPrimary,setName:env.GRS_EDGE_REPLICA_SET})}),command:async()=>({ok:1,authInfo:{authenticatedUsers:[{user:badRole?'wrong':plan.user,db:'admin'}],authenticatedUserRoles:[{role:plan.role,db:'admin'}],authenticatedUserPrivileges:plan.privileges}}),listCollections:({nameOnly})=>({toArray:async()=>[...tables.entries()].map(([name,t])=>nameOnly?{name}:{name,type:'collection',options:structuredClone(t.options)})}),
  async createCollection(name,{validator,validationLevel,validationAction,writeConcern}){counters.writes++;assert.equal(writeConcern.w,'majority');if(failWrite&&name!==MARKER)throw Error('synthetic write refused');assert(!tables.has(name));tables.set(name,{rows:[],indexes:[{v:2,key:{_id:1},name:'_id_'}],options:{validator:structuredClone(validator),validationLevel,validationAction}})},
  collection(name){const t=tables.get(name);assert(t);return {async countDocuments(){return t.rows.length},async findOne(){return structuredClone(t.rows[0])},async indexes(){return structuredClone(t.indexes)},async insertOne(row,{writeConcern}){counters.writes++;assert.equal(writeConcern.w,'majority');t.rows.push(structuredClone(row));return {acknowledged:true,insertedId:row._id}},async createIndex(key,{writeConcern,...opts}){counters.writes++;assert.equal(writeConcern.w,'majority');t.indexes.push({v:2,key:structuredClone(key),name:'fixture_'+t.indexes.length,...structuredClone(opts)})},async updateOne(filter,change,{writeConcern}){counters.writes++;assert.equal(writeConcern.w,'majority');assert.equal(t.rows[0].state,'initializing');assert.equal(filter.bindingDigest,t.rows[0].bindingDigest);Object.assign(t.rows[0],structuredClone(change.$set));return {acknowledged:true,matchedCount:1,modifiedCount:1}}}}
 };
 const driver={createConnection(uri,opts){counters.connect++;assert.equal(uri,env.GRS_EDGE_MIGRATION_URI);assert.equal(opts.dbName,DATABASE);assert.equal(opts.tls,true);assert.equal(opts.retryReads,false);assert.equal(opts.retryWrites,false);assert.equal(opts.readPreference,'primary');return {name:DATABASE,db,readyState:1,getClient:()=>({options:exactOptions}),asPromise:async()=>{},close:async()=>{counters.close++}}}};
 return {driver,tables,counters};
}
async function withAdapter(adapter,fn){const original=M._load;M._load=function(id,...args){if(id==='mongoose')return adapter.driver;if(id==='mongodb')throw Error('network driver load refused');return original.call(this,id,...args)};try{return await fn()}finally{M._load=original}}
test('three separate empty-primary observations do not write',async()=>{
 const {render}=fixture(),a=fakeAdapter(render);await withAdapter(a,async()=>assert.equal((await runRenderEdgeMigration(render,'preflight')).status,'render-empty-primary-ready'));assert.deepEqual(a.counters,{connect:3,close:3,writes:0});
});
test('bad primary, wrong privilege, or nonempty database refuse before any write',async()=>{
 for(const options of [{nonempty:true},{badPrimary:true},{badRole:true}]){const {render}=fixture('init'),a=fakeAdapter(render,options);await withAdapter(a,async()=>assert.rejects(runRenderEdgeMigration(render,'init'),/REFUSED/));assert.equal(a.counters.writes,0);assert.equal(a.counters.connect,a.counters.close)}
});
test('initialization uses exact catalog and majority writes, independently reconnects, and refuses duplicate init',async()=>{
 const {render}=fixture('init'),a=fakeAdapter(render);await withAdapter(a,async()=>{const result=await runRenderEdgeMigration(render,'init');assert.equal(result.status,'render-ready-independently-inspected');assert.equal(result.releaseApproved,false);assert.equal(a.tables.size,Object.keys(EDGE_CATALOG).length);assert.equal(a.tables.get(MARKER).rows[0].state,'ready');assert.equal(a.counters.connect,5);assert.equal(a.counters.close,5);const n=a.counters.writes;await assert.rejects(runRenderEdgeMigration(render,'init'),/REFUSED/);const inspect={...render,GRS_EDGE_RENDER_OPERATION:'inspect'};assert.equal((await runRenderEdgeMigration(inspect,'inspect')).status,'independently-observed-empty-ready');assert.equal(a.counters.writes,n)});
});
test('partial failure refuses inspection and subsequent init; no cleanup or automatic retry',async()=>{
 const {render}=fixture('init'),a=fakeAdapter(render,{failWrite:true});await withAdapter(a,async()=>{await assert.rejects(runRenderEdgeMigration(render,'init'),/REFUSED/);assert.equal(a.tables.get(MARKER).rows[0].state,'initializing');const n=a.counters.writes;await assert.rejects(runRenderEdgeMigration(render,'init'),/REFUSED/);await assert.rejects(runRenderEdgeMigration({...render,GRS_EDGE_RENDER_OPERATION:'inspect'},'inspect'),/REFUSED/);assert.equal(a.counters.writes,n)});
});
test('invalid CLI refuses before context/driver import and prints no secrets',()=>{
 const {render}=fixture('init'),entry=path.resolve(__dirname,'..','edge-preview-render-migrate.js');
 const script='const M=require("node:module"),old=M._load;M._load=function(id,...rest){if(/(?:edge-preview-context|mongoose|mongodb)$/.test(id))process.exit(99);return old.call(this,id,...rest)};process.argv=[process.execPath,'+JSON.stringify(entry)+',"init"];M.runMain();';
 const result=spawnSync(process.execPath,['-e',script],{env:{PATH:process.env.PATH||'',...render,IS_PULL_REQUEST:'true'},encoding:'utf8',timeout:5000});assert.equal(result.status,1);assert.equal(result.stdout,'');assert.equal(result.stderr,'EDGE_RENDER_MIGRATION_REFUSED; STOP AND INSPECT\n');
});
