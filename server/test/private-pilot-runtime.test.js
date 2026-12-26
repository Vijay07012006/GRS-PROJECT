'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {DATABASE,PRINCIPAL,MIGRATOR,assertLegacyRuntimeNotPilot}=require('../config/production-reservation');
const {plannedProductionPrivileges}=require('../config/production-principal-verification');
const {readPrivatePilotConfig,activationDigest}=require('../config/private-pilot-config');
const {runPrivateMigration}=require('../identity/private-pilot-migration');
const {openPrivateRuntime,authorizeHealth}=require('../identity/private-pilot-runtime');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {MARKER,MARKER_ID,SCOPE,VERSION,payloadBytes,catalogDigest}=require('../identity/private-pilot-catalog');
const {CATALOG}=require('../config/production-preflight');
const hex=()=>randomBytes(32).toString('hex');
function fixture(){
 const keys=generateKeyPairSync('ed25519'),host='cluster-fixture.example.mongodb.net',origin='https://grs-pilot-fixture.onrender.com',now=Date.now(),activation=hex(),health=hex();
 const common={NODE_ENV:'production',GRS_PILOT_ORIGIN:origin,GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_MARKER:hex(),GRS_PILOT_APPROVAL_ID:'FIXTURE-APPROVAL',GRS_PILOT_RELEASE_PUBLIC_KEY:keys.publicKey.export({type:'spki',format:'der'}).toString('base64url')};
 const uri=user=>'mongodb+srv://'+user+':'+hex()+'@'+host+'/'+DATABASE+'?retryWrites=true&w=majority&tls=true&authSource=admin';
 const migrate={...common,GRS_CANONICAL_PILOT_MODE:'private-migrate',GRS_PILOT_MIGRATION_URI:uri(MIGRATOR),GRS_PILOT_MIGRATION_CONFIRMATION:'CREATE_EMPTY_PRIVATE_PILOT_V6'};
 const runtime={...common,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_APP_URI:uri(PRINCIPAL),GRS_PILOT_ACTIVATION_KEY:activation,GRS_PILOT_HEALTH_KEY:health,GRS_PILOT_TRUSTED_PROXY_IPS:'10.1.2.3',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V6',RENDER:'true',RENDER_EXTERNAL_URL:origin,PORT:'8080'};
 return {keys,host,origin,now,activation,health,migrate,runtime};
}
function mockStore(){
 const collections=new Map(),events=[];
 const clone=v=>structuredClone(v),same=(a,b)=>a instanceof Date&&b instanceof Date?a.valueOf()===b.valueOf():a===b;
 const match=(row,query)=>Object.entries(query).every(([k,v])=>same(row[k],v));
 const ops={databaseName:DATABASE,listCollections:()=>({toArray:async()=>{events.push('catalog');return [...collections].map(([name,r])=>({name,type:'collection',options:r.options}));}}),
  createCollection:async(name,options)=>{events.push('create:'+name);if(collections.has(name))throw Error('exists');collections.set(name,{options:clone(options),rows:[],indexes:[{v:2,name:'_id_',key:{_id:1}}]});},
  collection(name){
   const get=()=>{const r=collections.get(name);if(!r)throw Error('missing');return r;};
   return {insertOne:async row=>{events.push('insert:'+name);get().rows.push(clone(row));},findOne:async q=>{events.push('find:'+name);return clone(get().rows.find(r=>match(r,q))||null);},countDocuments:async(q={})=>get().rows.filter(r=>match(r,q)).length,
    updateOne:async(q,update)=>{events.push('update:'+name);const row=get().rows.find(r=>match(r,q));if(!row)return {modifiedCount:0};Object.assign(row,clone(update.$set));return {modifiedCount:1};},
    createIndex:async(key,options)=>get().indexes.push({v:2,name:Object.entries(key).map(([k,v])=>k+'_'+v).join('_'),key:clone(key),...clone(options)}),
    indexes:async()=>clone(get().indexes)};
  }
 };
 function connector(kind,host,wrong=false){return async(_uri,options)=>{
  events.push('connect:'+kind);assert.equal(options.dbName,DATABASE);assert.equal(options.tls,true);assert.equal(options.autoIndex,false);assert.equal(options.autoCreate,false);
  const plan=plannedProductionPrivileges(kind),db={...ops,admin:()=>({command:async()=>{events.push('hello');return {isWritablePrimary:true,setName:'fixture-rs'};}}),command:async()=>{events.push('auth:'+kind);return {ok:1,authInfo:{authenticatedUsers:[{user:plan.user,db:'admin'}],authenticatedUserRoles:[{role:wrong?'unexpected':plan.role,db:'admin'}],authenticatedUserPrivileges:plan.privileges}};}};
  return {readyState:1,name:DATABASE,db,getClient:()=>({options:{srvHost:host,tls:true,credentials:{username:plan.user,source:'admin'}}}),close:async()=>events.push('close:'+kind)};
 };}
 return {collections,events,connector};
}
test('private pilot config is explicit; legacy remains refused; malformed targets cannot connect',async()=>{
 const f=fixture(),valid=readPrivatePilotConfig(f.runtime,'runtime');assert.equal(valid.port,8080);
 assert.throws(()=>assertLegacyRuntimeNotPilot(f.runtime),/not enabled/);
 for(const delta of [{GRS_CANONICAL_PILOT_MODE:'preflight'},{GRS_PILOT_ACTIVATION_KEY:f.health},{GRS_PILOT_RUNTIME_CONFIRMATION:'enabled'},{RENDER_EXTERNAL_URL:'https://other.onrender.com'},{GRS_PILOT_TRUSTED_PROXY_IPS:'0.0.0.0/0'},{GRS_PILOT_TRUSTED_PROXY_IPS:'127.0.0.1'},{GRS_BREVO_API_KEY:hex()},{GRS_PILOT_EMAIL_MODE:'sandbox'},{GRS_PILOT_APP_URI:f.runtime.GRS_PILOT_APP_URI.replace(PRINCIPAL,MIGRATOR)}])assert.throws(()=>readPrivatePilotConfig({...f.runtime,...delta},'runtime'),/refused/);
 let touched=false;await assert.rejects(connectVerifiedPilot({...valid},'runtime',{connect:async()=>{touched=true;}}),/refused/);assert.equal(touched,false);
 for(const name of ['private-pilot-runtime.js','private-pilot-migrate.js']){
  const args=[path.resolve(__dirname,'../'+name),...(name.includes('migrate')?['init']:[])];const p=spawnSync(process.execPath,args,{env:{},encoding:'utf8',timeout:20000});
  assert.equal(p.status,1);assert.match(p.stdout+p.stderr,/REFUSED/);
 }
});
test('actual private migration/runtime entrypoints order auth before marker/catalog, certify empty catalog only, no legacy routes',async()=>{
 const f=fixture(),store=mockStore(),clock=()=>f.now,connect=store.connector('migration',f.host);
 const init=await runPrivateMigration(f.migrate,'init',{connect,clock});assert.equal(init.status,'provisioned');assert.equal(init.scope,SCOPE);assert.equal(init.releaseApproved,false);
 assert.equal(store.collections.size,Object.keys(CATALOG).length);assert(store.events.indexOf('auth:migration')<store.events.indexOf('catalog'));assert(store.events.indexOf('auth:migration')<store.events.indexOf('create:'+MARKER));
 const marker=store.collections.get(MARKER).rows[0];assert.equal(marker.syntheticOnly,false);assert.equal(marker._id,MARKER_ID);assert(!Object.hasOwn(marker,'certificate'));
 await assert.rejects(runPrivateMigration(f.migrate,'init',{connect,clock}),/refused/);
 const inspect=await runPrivateMigration({...f.migrate,GRS_PILOT_MIGRATION_CONFIRMATION:'INSPECT_PRIVATE_PILOT_V6'},'inspect',{connect,clock});assert.equal(inspect.catalogDigest,catalogDigest());
 const payload={purpose:'grs-private-pilot-release-v6',scope:SCOPE,approvalId:init.approvalId,schemaVersion:VERSION,catalogDigest:init.catalogDigest,bindingDigest:init.bindingDigest,origin:f.origin,activationDigest:activationDigest(f.activation),issuedAt:f.now,expiresAt:f.now+86400000};
 const receipt={payload,signature:sign(null,payloadBytes(payload),f.keys.privateKey).toString('base64url')},encoded=Buffer.from(JSON.stringify(receipt)).toString('base64url');
 const certEnv={...f.migrate,GRS_PILOT_MIGRATION_CONFIRMATION:'CERTIFY_PRIVATE_HEALTH_ONLY_V6',GRS_PILOT_RELEASE_CERTIFICATE:encoded};
 const changed={...receipt,payload:{...payload,scope:'all-routes'}};await assert.rejects(runPrivateMigration({...certEnv,GRS_PILOT_RELEASE_CERTIFICATE:Buffer.from(JSON.stringify(changed)).toString('base64url')},'certify',{connect,clock}),/refused/);
 assert.equal(marker.state,'provisioned');
 const priorIndex=store.collections.get('pilot_accounts').indexes.pop();await assert.rejects(runPrivateMigration(certEnv,'certify',{connect,clock}),/refused/);store.collections.get('pilot_accounts').indexes.push(priorIndex);
 const ready=await runPrivateMigration(certEnv,'certify',{connect,clock});assert.equal(ready.status,'ready');assert.equal(ready.releaseApproved,false);
 await assert.rejects(runPrivateMigration(certEnv,'certify',{connect,clock}),/refused/);
 const before=store.events.length;
 await assert.rejects(openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host,true),clock}),/refused/);
 assert(!store.events.slice(before).some(e=>e.startsWith('find:')));
 await assert.rejects(openPrivateRuntime({...f.runtime,GRS_PILOT_ACTIVATION_KEY:hex()},{connect:store.connector('runtime',f.host),clock}),/refused/);
 await assert.rejects(openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host),clock:()=>payload.expiresAt}),/refused/);
 const start=store.events.length,live=await openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host),clock});
 assert.equal(live.scope,SCOPE);assert(store.events.slice(start).indexOf('auth:runtime')<store.events.slice(start).indexOf('find:'+MARKER));assert(!store.events.slice(start).includes('catalog'));
 let server;
 try{server=await new Promise(resolve=>{const s=live.app.listen(0,'127.0.0.1',()=>resolve(s));});const base='http://127.0.0.1:'+server.address().port;
  assert.equal((await fetch(base+'/health/private',{headers:{Authorization:'Bearer '+f.health}})).status,403);
  for(const path of ['/health','/api/admin/login','/api/pilot/owner/prepare','/api/pilot/student'])assert.equal((await fetch(base+path)).status,404);
 }finally{if(server)await new Promise(r=>server.close(r));await live.close();}
 const config=readPrivatePilotConfig(f.runtime,'runtime'),headers={host:new URL(f.origin).host,'x-forwarded-proto':'https','x-forwarded-for':'192.0.2.1',authorization:'Bearer '+f.health};
 const request=(patch={},remote='10.1.2.3')=>({socket:{remoteAddress:remote},get:n=>({...headers,...patch})[n]});
 assert(authorizeHealth(request(),config));
 for(const p of [{host:'foreign.example.invalid'},{'x-forwarded-proto':'http'},{'x-forwarded-for':'192.0.2.1, 10.1.2.3'},{authorization:'Bearer '+hex()},{origin:'https://foreign.example.invalid'},{forwarded:'for=192.0.2.1'}])assert(!authorizeHealth(request(p),config));
 assert(!authorizeHealth(request({},'127.0.0.1'),config));
});
test('existing synthetic marker cannot be upgraded by real migration',async()=>{
 const f=fixture(),store=mockStore();store.collections.set(MARKER,{rows:[{_id:'canonical-pilot-v6',syntheticOnly:true}],indexes:[],options:{}});
 await assert.rejects(runPrivateMigration(f.migrate,'init',{connect:store.connector('migration',f.host),clock:()=>f.now}),/refused/);
 assert.equal(store.collections.size,1);assert.equal(store.collections.get(MARKER).rows[0].syntheticOnly,true);assert(!store.events.some(e=>e.startsWith('create:')));
});
