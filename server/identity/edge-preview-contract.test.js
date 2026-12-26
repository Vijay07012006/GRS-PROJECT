'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,createHash}=require('node:crypto');
const c=require('../config/edge-preview-config'),s=require('./edge-preview-catalog'),legacy=require('../config/production-reservation'),{CATALOG,runtimeActions}=require('../config/production-preflight'),{validatorFor}=require('./production-identity-schema');
const hex=()=>randomBytes(32).toString('hex');
function fixture(kind='runtime',base){
 const p=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'}),host='fixture.synthetic.mongodb.net';
 const env=base?{...base}:{NODE_ENV:'production',GRS_EDGE_EXTERNAL_ORIGIN:'https://fixture.synthetic-account.workers.dev',GRS_EDGE_BACKEND_ORIGIN:'https://grs-canonical-edge-preview-fixture.onrender.com',GRS_EDGE_ATLAS_HOST:host,GRS_EDGE_REPLICA_SET:'atlas-fixture-shard-0',GRS_EDGE_PUBLIC_SPKI:p.toString('base64url'),GRS_EDGE_KEY_ID:createHash('sha256').update(p).digest('hex'),GRS_EDGE_AUDIENCE_DIGEST:hex(),GRS_EDGE_SUBJECT_ALIAS:hex(),GRS_EDGE_MARKER:hex(),GRS_EDGE_FIXTURE_SEED:hex()};
 const uri=(user)=>['mongodb+srv:', '//', user,':',randomBytes(24).toString('base64url'),'@',env.GRS_EDGE_ATLAS_HOST,'/',c.DATABASE,'?retryWrites=true&w=majority&tls=true&authSource=admin&readPreference=primary'].join('');
 if(kind==='runtime')return {...env,GRS_CANONICAL_EDGE_MODE:'private-edge-preview',GRS_EDGE_CONFIRMATION:'PRIVATE_SYNTHETIC_EDGE_V1',GRS_EDGE_APP_URI:uri(c.APP_USER),GRS_EDGE_ACCESS_KEY:hex(),GRS_EDGE_OPERATOR_KEY:hex(),RENDER:'true',RENDER_EXTERNAL_URL:env.GRS_EDGE_BACKEND_ORIGIN,PORT:'10000'};
 const copy={...env};for(const k of ['GRS_EDGE_APP_URI','GRS_EDGE_ACCESS_KEY','GRS_EDGE_OPERATOR_KEY','RENDER','RENDER_EXTERNAL_URL','PORT'])delete copy[k];return {...copy,GRS_CANONICAL_EDGE_MODE:'edge-preview-migrate',GRS_EDGE_CONFIRMATION:'CREATE_EMPTY_SYNTHETIC_EDGE_V1',GRS_EDGE_MIGRATION_URI:uri(c.MIGRATION_USER)};
}
const denied=/EDGE_PREVIEW_(CONFIG|CATALOG)_REFUSED/;
test('config exact independent branded runtime and migration, secret material omitted from report',()=>{
 const env=fixture(),r=c.readEdgePreviewConfig(env,'runtime'),m=c.readEdgePreviewConfig(fixture('migration',env),'migration');
 assert(c.isEdgePreviewConfig(r,'runtime'));assert(c.isEdgePreviewConfig(m,'migration'));assert(!c.isEdgePreviewConfig({...r}));assert.equal(c.edgePreviewMaterial(r,'uri'),env.GRS_EDGE_APP_URI);assert.throws(()=>c.edgePreviewMaterial({...r},'uri'),denied);
 const json=JSON.stringify(r);for(const k of ['GRS_EDGE_APP_URI','GRS_EDGE_MARKER','GRS_EDGE_FIXTURE_SEED','GRS_EDGE_ACCESS_KEY','GRS_EDGE_OPERATOR_KEY'])assert(!json.includes(env[k]));
 assert.equal(s.bindingDigest(r),s.bindingDigest(m));assert.equal(s.fixtureDigest(r),s.fixtureDigest(m));
});
test('config denies mixed and target drift, mismatched key, all URI parameters exact',()=>{
 const env=fixture();for(const changes of [{GRS_PILOT_MODE:'off'},{GRS_STAGING_ENABLED:'false'},{GRS_LOCAL_PREVIEW_MODE:'off'},{GRS_PREVIEW_CONFIRMATION:'x'},{GRS_EDGE_MIGRATION_URI:'x'},{MONGO_URI:''},{GRS_EDGE_KEY_ID:hex()},{GRS_EDGE_MARKER:env.GRS_EDGE_FIXTURE_SEED},{GRS_EDGE_EXTERNAL_ORIGIN:'https://workers.dev'},{GRS_EDGE_BACKEND_ORIGIN:'https://grs-canonical-preview.onrender.com'},{RENDER_EXTERNAL_URL:env.GRS_EDGE_EXTERNAL_ORIGIN},{GRS_EDGE_REPLICA_SET:'grsrs'},{GRS_EDGE_APP_URI:env.GRS_EDGE_APP_URI.replace(c.DATABASE,'grs_production_pilot')},{GRS_EDGE_APP_URI:env.GRS_EDGE_APP_URI.replace(c.APP_USER,'grs_pilot_app')},{GRS_EDGE_APP_URI:env.GRS_EDGE_APP_URI+'&tls=true'},{GRS_EDGE_APP_URI:env.GRS_EDGE_APP_URI.replace('tls=true','tls=false')},{GRS_EDGE_APP_URI:env.GRS_EDGE_APP_URI.replace('&readPreference=primary','')},{GRS_EDGE_PUBLIC_SPKI:generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64url')}])assert.throws(()=>c.readEdgePreviewConfig({...env,...changes},'runtime'),denied);
 assert.throws(()=>c.readEdgePreviewConfig({...fixture('migration'),RENDER:'true'},'migration'),denied);
});
test('legacy runtime rejects reserved edge targets and config while old reservations remain',()=>{
 const e=fixture();for(const env of [{MONGO_URI:e.GRS_EDGE_APP_URI},{MONGO_URI:e.GRS_EDGE_APP_URI.replace(c.DATABASE,'other')},{MONGO_URI:e.GRS_EDGE_APP_URI.replace(c.APP_USER,'other')},{MONGO_URI:e.GRS_EDGE_APP_URI.replace(c.APP_USER,'other').replace(c.DATABASE,'other')+'&dbName='+c.DATABASE},{RENDER_EXTERNAL_URL:e.GRS_EDGE_BACKEND_ORIGIN},{GRS_CANONICAL_EDGE_MODE:'off'},{GRS_EDGE_MARKER:''},{GRS_PILOT_MARKER:''}])assert.throws(()=>legacy.assertLegacyRuntimeNotPilot(env));
 assert.doesNotThrow(()=>legacy.assertLegacyRuntimeNotPilot({NODE_ENV:'production'}));
});
test('edge marker is exact and bound all configuration independently, no release approval',()=>{
 const env=fixture(),cfg=c.readEdgePreviewConfig(env,'runtime'),now=Date.now(),row=s.markerContract(cfg,'ready',new Date(now-2000),new Date(now-1000));
 assert.equal(s.assertMarker(row,cfg,{now}).releaseApproved,false);const init=s.markerContract(cfg,'initializing',new Date(now-2000));assert.equal(s.assertMarker(init,cfg,{state:'initializing',now}).releaseApproved,false);assert.throws(()=>s.assertMarker(init,cfg,{now}),denied);
 for(const k of ['edgeKeyId','audienceDigest','subjectAlias','fixtureDigest','bindingDigest','catalogDigest','baseSchemaDigest'])assert.throws(()=>s.assertMarker({...row,[k]:hex()},cfg,{now}),denied);
 for(const changes of [{syntheticOnly:false},{scope:'private-health-only'},{replicaSet:'other'},{readyAt:new Date(now+1)},{unknown:1}])assert.throws(()=>s.assertMarker({...row,...changes},cfg,{now}),denied);
 for(const field of ['GRS_EDGE_MARKER','GRS_EDGE_FIXTURE_SEED','GRS_EDGE_AUDIENCE_DIGEST','GRS_EDGE_SUBJECT_ALIAS'])assert.throws(()=>s.assertMarker(row,c.readEdgePreviewConfig({...env,[field]:hex()},'runtime'),{now}),denied);
});
test('least privilege exact roles and inherited/resource/action drift refuse',()=>{
 for(const kind of ['runtime','migration']){const plan=s.rolePlan(kind),info={authenticatedUsers:[{user:plan.user,db:'admin'}],authenticatedUserRoles:[{role:plan.role,db:'admin'}],authenticatedUserPrivileges:plan.privileges};assert.equal(s.assertObservedEdgePrivileges(info,kind).releaseApproved,false);
 for(const alter of [x=>x.authenticatedUserRoles.push({role:'readWrite',db:'admin'}),x=>x.authenticatedUserPrivileges[0].resource.db='*',x=>x.authenticatedUserPrivileges[0].actions.push('dropCollection'),x=>x.authenticatedUserPrivileges.push(x.authenticatedUserPrivileges[0]),x=>x.authenticatedUsers[0].user='grs_preview_app']){const wrong=structuredClone(info);alter(wrong);assert.throws(()=>s.assertObservedEdgePrivileges(wrong,kind),denied);}
 }
 const runtime=s.rolePlan('runtime').privileges;
 for(const p of runtime)assert.deepEqual(p.actions,p.resource.collection===s.NONCE?['insert']:p.resource.collection===s.QUOTA?['find','insert','update']:runtimeActions(p.resource.collection));
 assert.equal(runtime.some(p=>p.resource.collection===''),false);
});
test('observed catalog exact validators/index order/TTL/empty marker, canonical untouched',()=>{
 const names=Object.keys(s.EDGE_CATALOG),rows=names.map(name=>({name,type:'collection',options:{validator:s.edgeValidator(name),validationLevel:'strict',validationAction:'error'}})),indexes=Object.fromEntries(names.map(n=>[n,[{v:2,key:{_id:1},name:'_id_'},...s.EDGE_CATALOG[n].map((i,j)=>({v:2,name:'index-'+j,...structuredClone(i)}))]])),emptyCounts=Object.fromEntries(names.map(n=>[n,n===s.MARKER?1:0]));
 assert.equal(s.assertObservedEdgeCatalog(rows,indexes,{emptyCounts}).releaseApproved,false);
 assert.deepEqual(Object.keys(s.EDGE_CATALOG).sort(),[...Object.keys(CATALOG),s.NONCE,s.QUOTA].sort());
 for(const [name,key] of [['pilot_accounts','canonicalEmail'],['pilot_invites','targetEmail'],['pilot_email_changes','oldEmail']]){const e=s.edgeValidator(name).$jsonSchema.properties[key].pattern,base=validatorFor(name).$jsonSchema.properties[key].pattern;assert(new RegExp(e).test('fixture@example.invalid'));assert(!new RegExp(e).test('fixture@example.com'));assert(new RegExp(base).test('fixture@example.com'));}
 for(const alter of [(r,i)=>i[s.NONCE][1].key={nonceDigest:1,keyId:1},(r,i)=>i[s.NONCE][2].expireAfterSeconds=1,(r,i)=>r.find(x=>x.name===s.QUOTA).options.validator.$or.pop(),(r,i)=>r.find(x=>x.name===s.MARKER).options.validationAction='warn',(r,i)=>i[s.QUOTA][1].sparse=true]){const r=structuredClone(rows),i=structuredClone(indexes);alter(r,i);assert.throws(()=>s.assertObservedEdgeCatalog(r,i,{emptyCounts}),denied);}
 assert.throws(()=>s.assertObservedEdgeCatalog(rows,indexes,{emptyCounts:{...emptyCounts,[s.NONCE]:1}}),denied);
});
test('quota plan bounded global and subject, separate asset minute and shared day; expiry exact',()=>{
 const cfg=c.readEdgePreviewConfig(fixture(),'runtime'),now=Date.now(),general=s.quotaPlan(cfg,'general',now),assets=s.quotaPlan(cfg,'asset',now);
 assert.equal(general.length,4);assert.equal(assets.length,4);assert.deepEqual(general.filter(x=>x.period==='day'),assets.filter(x=>x.period==='day'));assert.deepEqual(general.map(x=>x.maxHits),[20,1000,30,1200]);assert.deepEqual(assets.map(x=>x.maxHits),[60,1000,80,1200]);assert.equal(new Set(general.map(x=>x.bucketDigest)).size,4);
 for(const x of [...general,...assets]){const width=x.period==='day'?86400000:60000;assert.equal(x.windowStart.valueOf()%width,0);assert.equal(x.expiresAt.valueOf()-x.windowStart.valueOf(),width+600000);}
 assert.throws(()=>s.quotaPlan({...cfg},'general',now),denied);assert.throws(()=>s.quotaPlan(cfg,'other',now),denied);assert.throws(()=>s.quotaPlan(cfg,'asset',Number.MAX_SAFE_INTEGER),denied);
});
