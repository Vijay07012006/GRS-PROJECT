'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
const api=require('./edge-preview-context'),denied=/EDGE_PREVIEW_CONTEXT_REFUSED/;
test('unbranded contexts cannot open admission, expose material or claim external origin',async()=>{
 const c={scope:'private-synthetic-edge-preview'},conn={readyState:1};assert.equal(api.isEdgePreviewContext(c,conn),false);
 await assert.rejects(api.assertEdgePreviewContext(c,conn),denied);for(const name of ['edgePreviewAdmissionStores','edgePreviewPolicy','edgePreviewConfig','edgePreviewContextMaterial'])assert.throws(()=>api[name](c,conn,'seed'),denied);
});
test('invalid or mixed env refuses migration, independent inspection and runtime before connector',async()=>{
 for(const f of [api.migrateEdgePreview,api.verifyEdgePreviewMigration,api.openEdgePreviewContext])await assert.rejects(f({NODE_ENV:'production',GRS_CANONICAL_EDGE_MODE:'private-edge-preview',MONGO_URI:'fixture'}),denied);
});
test('disposable context non-CI, partial or mismatching CI flags refuse before driver or network',()=>{
 const entry=path.resolve(__dirname,'edge-preview-context.js'),script='const {openDisposableEdgePreviewContext}=require('+JSON.stringify(entry)+');openDisposableEdgePreviewContext().then(()=>process.exit(2),e=>process.exit(e.message==="EDGE_PREVIEW_CONTEXT_REFUSED"?0:3))';
 const base={PATH:process.env.PATH||''};for(const env of [base,{...base,CI:'true',GITHUB_ACTIONS:'true'},{...base,CI:'true',GITHUB_ACTIONS:'true',RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'Vijay07012006/GRS-PROJECT',GITHUB_JOB:'mongo-replica-set',GITHUB_RUN_ID:'1',GITHUB_RUN_ATTEMPT:'1',COMPOSE_PROJECT_NAME:'grs-ci-1-2'}]){
  const r=spawnSync(process.execPath,['-e',script],{env,encoding:'utf8',timeout:2000});assert.equal(r.status,0);assert.equal(r.stdout,'');assert.equal(r.stderr,'');
 }
});
