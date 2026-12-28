'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync}=require('node:crypto');
const {hasEdgePreviewEnv,assertLegacyRuntimeNotPilot}=require('../config/production-reservation');
const {readPrivatePilotConfig}=require('../config/private-pilot-config'),{readHostedPreviewConfig}=require('../config/hosted-preview-config'),{hostedStagingConfig,databaseConfig}=require('../config/hosted-staging');
const {preflight}=require('../config/production-preflight'),{readPilotEmailConfig}=require('../config/production-email-config');
const {readLocalPreviewConfig}=require('../identity/local-preview-runtime'),{parseOperator,pilotDatabaseConfig,URI}=require('../identity/operator');
const hex=()=>randomBytes(32).toString('hex'),host='fixture.synthetic.mongodb.net';
const uri=(user,name)=>['mongodb+srv:','//',user,':',randomBytes(24).toString('base64url'),'@',host,'/',name,'?retryWrites=true&w=majority&tls=true&authSource=admin&readPreference=primary'].join('');
const mixed=[{GRS_CANONICAL_EDGE_MODE:'off'},{GRS_EDGE_MARKER:''},{grs_edge_unknown:''},{grs_canonical_edge_mode:undefined}];
function check(fn,env){assert.doesNotThrow(()=>fn(env));for(const x of mixed)assert.throws(()=>fn({...env,...x}),/refused|unavailable|not enabled/i);}
test('legacy, local preview and local operator reject any edge env key without changing accepted inputs',()=>{
 assert.equal(hasEdgePreviewEnv({}),false);assert.equal(hasEdgePreviewEnv(null),false);for(const x of mixed)assert.equal(hasEdgePreviewEnv(x),true);
 check(assertLegacyRuntimeNotPilot,{NODE_ENV:'test'});
 const local={NODE_ENV:'test',GRS_LOCAL_PREVIEW_CONFIRMATION:'LOCAL_SYNTHETIC_ONLY_V8',GRS_LOCAL_PREVIEW_PORT:'4080',GRS_LOCAL_PREVIEW_ACCESS_KEY:hex(),GRS_LOCAL_PREVIEW_OPERATOR_KEY:hex()};
 check(readLocalPreviewConfig,local);assert.equal(readLocalPreviewConfig(local).port,4080);
 const operator={NODE_ENV:'test',GRS_OPERATOR_CONFIRMATION:'ISOLATED_SYNTHETIC_OPERATOR_ONLY',GRS_OPERATOR_DB:'grs_test_'+randomBytes(12).toString('hex'),GRS_OPERATOR_MARKER:randomBytes(16).toString('hex')};
 check(e=>parseOperator(e,['create-institution']),operator);check(pilotDatabaseConfig,{...operator,GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',MONGO_URI:URI});
});
test('hosted preview runtime and migration reject mixed edge variables; legal older config unchanged',()=>{
 const origin='https://grs-canonical-preview-fixture.onrender.com',base={NODE_ENV:'production',GRS_PREVIEW_ORIGIN:origin,GRS_PREVIEW_ATLAS_HOST:host,GRS_PREVIEW_MARKER:hex(),GRS_PREVIEW_FIXTURE_SEED:hex()};
 check(e=>readHostedPreviewConfig(e,'runtime'),{...base,GRS_CANONICAL_PREVIEW_MODE:'private-preview',GRS_PREVIEW_CONFIRMATION:'PRIVATE_SYNTHETIC_PREVIEW_V8',GRS_PREVIEW_APP_URI:uri('grs_preview_app','grs_canonical_preview'),GRS_PREVIEW_ACCESS_KEY:hex(),GRS_PREVIEW_OPERATOR_KEY:hex(),GRS_PREVIEW_TRUSTED_PROXY_IPS:'192.0.2.1',RENDER:'true',RENDER_EXTERNAL_URL:origin,PORT:'10000'});
 check(e=>readHostedPreviewConfig(e,'migration'),{...base,GRS_CANONICAL_PREVIEW_MODE:'preview-migrate',GRS_PREVIEW_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_PREVIEW_V8',GRS_PREVIEW_MIGRATION_URI:uri('grs_preview_migrator','grs_canonical_preview')});
});
test('real health-only private pilot runtime and migration selectors reject edge variables',()=>{
 const origin='https://grs-pilot-fixture.onrender.com',base={NODE_ENV:'production',GRS_PILOT_ORIGIN:origin,GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_MARKER:hex(),GRS_PILOT_APPROVAL_ID:'SYNTH-REVIEW-1',GRS_PILOT_RELEASE_PUBLIC_KEY:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64url')};
 check(e=>readPrivatePilotConfig(e,'runtime'),{...base,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8',GRS_PILOT_APP_URI:uri('grs_pilot_app','grs_production_pilot'),GRS_PILOT_ACTIVATION_KEY:hex(),GRS_PILOT_HEALTH_KEY:hex(),GRS_PILOT_TRUSTED_PROXY_IPS:'192.0.2.1',RENDER:'true',RENDER_EXTERNAL_URL:origin,PORT:'10000'});
 for(const [op,confirmation] of [['init','CREATE_EMPTY_PRIVATE_PILOT_V8'],['inspect','INSPECT_PRIVATE_PILOT_V8']])check(e=>readPrivatePilotConfig(e,'migration',op),{...base,GRS_CANONICAL_PILOT_MODE:'private-migrate',GRS_PILOT_MIGRATION_CONFIRMATION:confirmation,GRS_PILOT_MIGRATION_URI:uri('grs_pilot_migrator','grs_production_pilot')});
});
test('production preflight and pilot email config reject standalone mixed edge inputs',()=>{
 const e={NODE_ENV:'production',GRS_CANONICAL_PILOT_MODE:'preflight',GRS_PILOT_ORIGIN:'https://grs-pilot-fixture.onrender.com',GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_APP_URI:uri('grs_pilot_app','grs_production_pilot')};
 for(const k of ['SESSION_KEY','MFA_KEY','CEREMONY_KEY','EMAIL_PROOF_KEY','RATE_KEY','MARKER'])e['GRS_PILOT_'+k]=hex();
 assert.equal(preflight(e,null).configuration,'PASS');for(const x of mixed)assert.equal(preflight({...e,...x},null).configuration,'FAIL');
 check(readPilotEmailConfig,{GRS_PILOT_EMAIL_MODE:'off'});
});
test('hosted staging runtime and standalone database setup reject edge variables before interpreting URI',()=>{
 const origin='https://grs-staging-fixture.onrender.com',base={GRS_STAGING_ATLAS_HOST:host,GRS_STAGING_MARKER:hex(),MONGO_URI:uri('grs_staging_app','grs_staging')};
 check(databaseConfig,base);
 const runtime={...base,NODE_ENV:'production',GRS_HOSTED_STAGING_ENABLED:'true',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_DISTRIBUTED_RATE_LIMIT:'true',GRS_REQUIRE_STAFF_MFA:'true',GRS_REQUIRE_STUDENT_MFA:'true',RENDER:'true',TRUST_PROXY:'1',FRONTEND_URL:origin,RENDER_EXTERNAL_URL:origin,JWT_SECRET:hex(),GRS_STAGING_ACCESS_KEY:hex(),GRS_MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url'),GRS_STUDENT_MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url')};
 check(hostedStagingConfig,runtime);
});
