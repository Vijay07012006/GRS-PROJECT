'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,createHash}=require('node:crypto'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {DATABASE,PRINCIPAL,MIGRATOR,reservedUri,assertLegacyRuntimeNotPilot}=require('../config/production-reservation');
const {preflight,CATALOG,runtimeActions}=require('../config/production-preflight');
const hex=()=>randomBytes(32).toString('hex');
const mockUri=(scheme,user,host,database,query='')=>scheme+'://'+encodeURIComponent(user)+':'+hex()+'@'+host+'/'+database+query;
function fixture(){
 const host='cluster-fixture.example.mongodb.net';
 const env={NODE_ENV:'production',GRS_CANONICAL_PILOT_MODE:'preflight',GRS_PILOT_ORIGIN:'https://grs-pilot-fixture.onrender.com',GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_APP_URI:mockUri('mongodb+srv',PRINCIPAL,host,DATABASE,'?retryWrites=true&w=majority'),
 GRS_PILOT_SESSION_KEY:hex(),GRS_PILOT_MFA_KEY:hex(),GRS_PILOT_CEREMONY_KEY:hex(),GRS_PILOT_EMAIL_PROOF_KEY:hex(),GRS_PILOT_RATE_KEY:hex(),GRS_PILOT_MARKER:hex()};
 const manifest={database:DATABASE,principal:PRINCIPAL,migrationPrincipal:MIGRATOR,schemaVersion:3,markerDigest:createHash('sha256').update('grs:pilot:preflight:v3:'+env.GRS_PILOT_MARKER).digest('hex'),state:'planned',
 collections:Object.fromEntries(Object.entries(CATALOG).map(([n,indexes])=>[n,{indexes:structuredClone(indexes),validatorMode:'strict-error'}])),
 permissions:Object.fromEntries(Object.keys(CATALOG).map(n=>[n,runtimeActions(n)]))};
 return {env,manifest};
}
test('offline config and exact planned catalog pass without ever approving release',()=>{
 const {env,manifest}=fixture(),result=preflight(env,manifest);
 assert.equal(result.configuration,'PASS');assert.equal(result.catalogContract,'PASS');assert.equal(result.releaseApproved,false);
 assert(result.blockers.length>=5);for(const v of Object.values(env))if(v.length>30)assert(!JSON.stringify(result).includes(v));
});
test('reject mixed modes, unrelated credentials, origin, host, options, privilege and marker drift',()=>{
 const {env,manifest}=fixture();
 const failures=[{GRS_CANONICAL_PILOT_MODE:'enabled'},{GRS_WORKFLOW_ENABLED:'true'},{GRS_HOSTED_STAGING_ENABLED:'true'},{PUBLIC_REGISTRATION_ENABLED:'true'},{MONGO_URI:env.GRS_PILOT_APP_URI},{JWT_SECRET:hex()},{GRS_PILOT_UNKNOWN:'foo'},
 {GRS_PILOT_SESSION_KEY:env.GRS_PILOT_MARKER},{GRS_PILOT_MFA_KEY:'short'},{GRS_PILOT_ORIGIN:'https://grs-staging-fixture.onrender.com'},{GRS_PILOT_ORIGIN:'https://grs-pilot-fixture.onrender.com/'},{GRS_PILOT_ORIGIN:'http://grs-pilot-fixture.onrender.com'},{GRS_PILOT_ATLAS_HOST:'other.example.mongodb.net'},
 {GRS_PILOT_APP_URI:env.GRS_PILOT_APP_URI.replace(PRINCIPAL,MIGRATOR)},{GRS_PILOT_APP_URI:env.GRS_PILOT_APP_URI.replace(DATABASE,'grs_staging')},{GRS_PILOT_APP_URI:env.GRS_PILOT_APP_URI+'&tls=false'},{GRS_PILOT_APP_URI:env.GRS_PILOT_APP_URI+'&w=majority'},{GRS_PILOT_APP_URI:env.GRS_PILOT_APP_URI.replace('&w=majority','')}];
 for(const changes of failures){const r=preflight({...env,...changes},manifest);assert.equal(r.configuration,'FAIL');assert.equal(r.releaseApproved,false);}
 const changes=[
 m=>m.markerDigest=hex(),m=>m.schemaVersion=2,m=>m.state='ready',m=>m.collections.pilot_accounts.indexes[0].unique=false,m=>m.collections.pilot_sessions.indexes[2].expireAfterSeconds=1,
 m=>m.collections.pilot_memberships.indexes[0].key={identityId:1,institutionId:1},m=>m.collections.pilot_invites.indexes[0].partialFilterExpression={open:false},
 m=>m.collections.pilot_enrollments.indexes[0].sparse=true,m=>m.collections.pilot_pending.validatorMode='moderate',m=>m.collections.pilot_unknown={indexes:[],validatorMode:'strict-error'},
 m=>m.permissions.pilot_migration_marker.push('update'),m=>m.permissions.pilot_audit.push('remove'),m=>m.permissions.pilot_credentials.push('createIndex'),m=>delete m.permissions.pilot_passkeys];
 for(const change of changes){const m=structuredClone(manifest);change(m);const r=preflight(env,m);assert.equal(r.catalogContract,'FAIL');assert.equal(r.releaseApproved,false);}
});
test('legacy runtime rejects reserved database, principal, origin, unknown mode and prefixed settings',()=>{
 const {env}=fixture();
 for(const input of [env.GRS_PILOT_APP_URI,'mongodb://a.example.invalid,b.example.invalid/'+DATABASE,'mongodb://127.0.0.1/'+DATABASE.toUpperCase(),'mongodb://127.0.0.1/%67rs_production_pilot',mockUri('mongodb',MIGRATOR,'127.0.0.1','other'),'mongodb://127.0.0.1/other?dbName='+DATABASE]){
  assert(reservedUri(input));assert.throws(()=>assertLegacyRuntimeNotPilot({MONGO_URI:input}),/not enabled/);
 }
 for(const x of [{GRS_CANONICAL_PILOT_MODE:'enabled'},{GRS_PILOT_APP_URI:'x'},{FRONTEND_URL:env.GRS_PILOT_ORIGIN},{RENDER_EXTERNAL_URL:env.GRS_PILOT_ORIGIN}]){
  assert.throws(()=>assertLegacyRuntimeNotPilot(x),/not enabled/);
 }
 assert.doesNotThrow(()=>assertLegacyRuntimeNotPilot({MONGO_URI:'mongodb://127.0.0.1/grs_test',FRONTEND_URL:'http://localhost:5173'}));
 assert.doesNotThrow(()=>assertLegacyRuntimeNotPilot({MONGO_URI:mockUri('mongodb+srv','grs_staging_app','cluster.example.mongodb.net','grs_staging'),FRONTEND_URL:'https://grs-staging-v2.onrender.com'}));
 assert.doesNotThrow(()=>assertLegacyRuntimeNotPilot({GRS_CANONICAL_PILOT_MODE:'off',MONGO_URI:mockUri('mongodb+srv','legacy','cluster.example.mongodb.net','legacy'),FRONTEND_URL:'https://other.onrender.com'}));
});
test('CLI output is categorical and exits nonzero for matching, malformed and rejected inputs',()=>{
 const {env,manifest}=fixture(),cli=path.resolve(__dirname,'../production-identity-preflight.js');
 for(const [input,expected,status] of [[JSON.stringify(manifest),2,'PASS'],['{bad',1,'FAIL'],['x'.repeat(65537),1,'FAIL']]){
  const p=spawnSync(process.execPath,[cli],{env,input,encoding:'utf8'});assert.equal(p.status,expected);assert.equal(p.stderr,'');
  const r=JSON.parse(p.stdout);assert.equal(r.releaseApproved,false);assert.equal(r.catalogContract,status);
  for(const v of Object.values(env).concat(manifest.markerDigest))if(v.length>30)assert(!p.stdout.includes(v));
 }
 const p=spawnSync(process.execPath,[cli],{env:{...env,GRS_CANONICAL_PILOT_MODE:'enabled'},input:JSON.stringify(manifest),encoding:'utf8'});
 assert.equal(p.status,1);assert.equal(JSON.parse(p.stdout).configuration,'FAIL');
});
test('actual current runtime, DB connector and Express entrypoint refuse reserved pilot before connecting or mounting',async()=>{
 const {env}=fixture(),{readRuntime}=require('../config/runtime');
 const bad={NODE_ENV:'production',MONGO_URI:env.GRS_PILOT_APP_URI,FRONTEND_URL:'https://legacy-fixture.onrender.com',JWT_SECRET:hex()};
 assert.throws(()=>readRuntime(bad),/not enabled/);
 const ok={...bad,MONGO_URI:'mongodb://127.0.0.1/legacy_fixture'};
 assert.equal(readRuntime(ok).frontendOrigin,ok.FRONTEND_URL);
 const entry=path.resolve(__dirname,'../index.js'),db=path.resolve(__dirname,'../config/db.js');
 for(const [script,expected] of [
  ['try{require('+JSON.stringify(entry)+');process.stdout.write("UNSAFE");process.exitCode=9;}catch(e){process.stdout.write(e.message);}', 'Canonical production pilot is not enabled'],
  ['require('+JSON.stringify(db)+')().then(()=>{process.stdout.write("UNSAFE");process.exitCode=9;}).catch(e=>process.stdout.write(e.message));','Canonical production pilot is not enabled']
 ]){
  const p=spawnSync(process.execPath,['-e',script],{env:bad,cwd:path.resolve(__dirname,'..'),encoding:'utf8',timeout:10000});
  assert.equal(p.status,0);assert.equal(p.stdout,expected);assert.equal(p.stderr,'');
  assert(!p.stdout.includes(bad.MONGO_URI));
 }
});
