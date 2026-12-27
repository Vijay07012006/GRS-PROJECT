'use strict';
// Render one-time synthetic migration only. Never bind an HTTP socket.
const {readRenderEdgeMigrationConfig}=require('./config/edge-preview-config');
const refuse=()=>{throw Error('EDGE_RENDER_MIGRATION_REFUSED');};
function validateRenderMigrationCommand(args,env){
 if(!Array.isArray(args)||args.length!==1||!['preflight','init','inspect'].includes(args[0]))refuse();
 return Object.freeze({operation:args[0],config:readRenderEdgeMigrationConfig(env,args[0])});
}
async function main(){
 try{
  const env=Object.freeze({...process.env}),{operation}=validateRenderMigrationCommand(process.argv.slice(2),env);
  const {runRenderEdgeMigration}=require('./identity/edge-preview-context');
  const expected={preflight:'render-empty-primary-ready',init:'render-ready-independently-inspected',inspect:'independently-observed-empty-ready'};
  const result=await runRenderEdgeMigration(env,operation);
  if(result?.status!==expected[operation]||result.syntheticOnly!==true||result.releaseApproved!==false)refuse();
  const status={preflight:'EDGE_RENDER_PREFLIGHT_READY',init:'EDGE_RENDER_MIGRATION_READY',inspect:'EDGE_RENDER_INSPECTION_READY'}[operation];
  process.stdout.write(JSON.stringify({status,syntheticOnly:true,releaseApproved:false})+'\n');
 }catch{process.stderr.write('EDGE_RENDER_MIGRATION_REFUSED; STOP AND INSPECT\n');process.exitCode=1;}
}
if(require.main===module)void main();
module.exports={validateRenderMigrationCommand};
