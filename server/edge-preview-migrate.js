'use strict';
// New dedicated command. Never invoked or selected by the legacy runtime.
const {readEdgePreviewConfig}=require('./config/edge-preview-config');
const refuse=()=>{throw Error('EDGE_PREVIEW_MIGRATION_REFUSED');};
function validateEdgeMigrationCommand(args,env){
 if(!Array.isArray(args)||args.length!==1||!['init','inspect'].includes(args[0]))refuse();
 // Both operations require the existing exact C1 migration confirmation.
 // The command is the additional, mutually exclusive operation selection.
 const config=readEdgePreviewConfig(env,'migration');
 return Object.freeze({operation:args[0],config});
}
async function main(){
 try{
  const env=Object.freeze({...process.env}),{operation}=validateEdgeMigrationCommand(process.argv.slice(2),env);
  // No driver/context import occurs before the exact command + env gate.
  const {migrateEdgePreview,verifyEdgePreviewMigration}=require('./identity/edge-preview-context');
  const result=await (operation==='init'?migrateEdgePreview(env):verifyEdgePreviewMigration(env));
  if(result?.releaseApproved!==false||result.syntheticOnly!==true||result.status!==(operation==='init'?'ready-contract':'independently-observed-empty-ready'))refuse();
  process.stdout.write(JSON.stringify({status:operation==='init'?'EDGE_PREVIEW_MIGRATION_READY':'EDGE_PREVIEW_INSPECTION_READY',syntheticOnly:true,releaseApproved:false})+'\n');
 }catch{process.stderr.write('EDGE_PREVIEW_MIGRATION_REFUSED\n');process.exitCode=1;}
}
if(require.main===module)void main();
module.exports={validateEdgeMigrationCommand};
