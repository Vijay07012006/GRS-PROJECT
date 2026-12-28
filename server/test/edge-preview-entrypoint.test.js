'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,createHash}=require('node:crypto'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {validateEdgeMigrationCommand}=require('../edge-preview-migrate'),{validateEdgeRuntimeCommand}=require('../edge-preview-runtime');
const {DATABASE,APP_USER,MIGRATION_USER}=require('../config/edge-preview-config');
const hex=()=>randomBytes(32).toString('hex');
function fixture(kind){
 const pub=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}),host='fixture.synthetic.mongodb.net',external='https://fixture.synthetic-account.workers.dev',backend='https://grs-canonical-edge-preview-fixture.onrender.com';
 const uri=(user)=>['mongodb+srv:','//',user,':',randomBytes(24).toString('base64url'),'@',host,'/',DATABASE,'?retryWrites=true&w=majority&tls=true&authSource=admin&readPreference=primary'].join('');
 const base={NODE_ENV:'production',GRS_EDGE_EXTERNAL_ORIGIN:external,GRS_EDGE_BACKEND_ORIGIN:backend,GRS_EDGE_ATLAS_HOST:host,GRS_EDGE_REPLICA_SET:'atlas-fixture-shard-0',GRS_EDGE_PUBLIC_SPKI:pub.toString('base64url'),GRS_EDGE_KEY_ID:createHash('sha256').update(pub).digest('hex'),GRS_EDGE_AUDIENCE_DIGEST:hex(),GRS_EDGE_SUBJECT_ALIAS:hex(),GRS_EDGE_MARKER:hex(),GRS_EDGE_FIXTURE_SEED:hex()};
 return kind==='runtime'?{...base,GRS_CANONICAL_EDGE_MODE:'private-edge-preview',GRS_EDGE_CONFIRMATION:'PRIVATE_SYNTHETIC_EDGE_V1',GRS_EDGE_APP_URI:uri(APP_USER),GRS_EDGE_ACCESS_KEY:hex(),GRS_EDGE_OPERATOR_KEY:hex(),RENDER:'true',RENDER_EXTERNAL_URL:backend,PORT:'10000'}:{...base,GRS_CANONICAL_EDGE_MODE:'edge-preview-migrate',GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_EDGE_V1',GRS_EDGE_MIGRATION_URI:uri(MIGRATION_USER)};
}
test('exact explicit migration operation and mode; inspect never defaults or aliases init',()=>{
 const m=fixture('migration'),r=fixture('runtime');
 assert.equal(validateEdgeMigrationCommand(['init'],m).operation,'init');assert.equal(validateEdgeMigrationCommand(['inspect'],m).operation,'inspect');
 for(const args of [[],['INIT'],['--init'],['inspect','init'],['init','fixture'],['ready']])assert.throws(()=>validateEdgeMigrationCommand(args,m),/REFUSED/);
 for(const env of [r,{}, {...m,GRS_EDGE_CONFIRMATION:'PRIVATE_SYNTHETIC_EDGE_V1'},{...m,GRS_EDGE_APP_URI:r.GRS_EDGE_APP_URI},{...m,GRS_PILOT_MARKER:''},{...m,RENDER:'true'}])assert.throws(()=>validateEdgeMigrationCommand(['inspect'],env),/REFUSED/);
});
test('runtime command only no args, exact dedicated startup config, secret material not JSON',()=>{
 const r=fixture('runtime'),m=fixture('migration');const c=validateEdgeRuntimeCommand([],r);assert.equal(c.externalOrigin,r.GRS_EDGE_EXTERNAL_ORIGIN);assert.equal(c.port,10000);
 for(const k of ['GRS_EDGE_APP_URI','GRS_EDGE_ACCESS_KEY','GRS_EDGE_OPERATOR_KEY','GRS_EDGE_MARKER','GRS_EDGE_FIXTURE_SEED'])assert(!JSON.stringify(c).includes(r[k]));
 for(const args of [['--port','4000'],['init'],['fixture']])assert.throws(()=>validateEdgeRuntimeCommand(args,r),/REFUSED/);
 for(const env of [m,{}, {...r,GRS_CANONICAL_PREVIEW_MODE:'private-preview'},{...r,GRS_LOCAL_PREVIEW_CONFIRMATION:''},{...r,GRS_EDGE_MIGRATION_URI:m.GRS_EDGE_MIGRATION_URI},{...r,RENDER_EXTERNAL_URL:r.GRS_EDGE_EXTERNAL_ORIGIN},{...r,GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_EDGE_V1'}])assert.throws(()=>validateEdgeRuntimeCommand([],env),/REFUSED/);
});
test('invalid actual standalone commands refuse before context/F2/driver import and emit only safe status',()=>{
 const base={PATH:process.env.PATH||''},r=fixture('runtime'),m=fixture('migration');
 const cases=[['edge-preview-migrate.js',[],m,'EDGE_PREVIEW_MIGRATION_REFUSED'],['edge-preview-migrate.js',['init'],r,'EDGE_PREVIEW_MIGRATION_REFUSED'],['edge-preview-migrate.js',['inspect'],{...m,GRS_EDGE_UNKNOWN:''},'EDGE_PREVIEW_MIGRATION_REFUSED'],['edge-preview-runtime.js',[],m,'EDGE_PREVIEW_STARTUP_REFUSED'],['edge-preview-runtime.js',['--port','4000'],r,'EDGE_PREVIEW_STARTUP_REFUSED'],['edge-preview-runtime.js',[],{...r,GRS_PILOT_MARKER:''},'EDGE_PREVIEW_STARTUP_REFUSED']];
 for(const [name,args,env,status] of cases){
  const entry=path.resolve(__dirname,'..',name);
  // Run actual CJS entrypoint as main while making any driver/context/runtime
  // import before the config gate fatal. No dependency/mock injection into
  // production code, no actual valid command execution or network.
  const script='const M=require("node:module"),old=M._load;M._load=function(id,...rest){if(/(?:edge-preview-context|identity\\/edge-preview-runtime|mongoose|mongodb)$/.test(id))process.exit(99);return old.call(this,id,...rest)};process.argv=[process.execPath,'+JSON.stringify(entry)+',...'+JSON.stringify(args)+'];M.runMain();';
  const result=spawnSync(process.execPath,['-e',script],{env:{...base,...env},encoding:'utf8',timeout:2000});assert.equal(result.status,1);assert.equal(result.stdout,'');assert.equal(result.stderr,status+'\n');
 }
});
