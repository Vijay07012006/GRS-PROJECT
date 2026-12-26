'use strict';
(async()=>{
 if(process.argv.length!==3||process.argv[2]!=='--disposable-rehearsal'){process.stdout.write('{"status":"REFUSED","releaseApproved":false}\n');process.exitCode=1;return;}
 const {openDisposable,closeDisposable}=require('./identity/production-migration-disposable');
 const {migrate}=require('./identity/production-identity-migration');
 let fixture;
 try{
  fixture=await openDisposable();
  const result=await migrate(fixture.connection,fixture.marker);
  await closeDisposable(fixture,{drop:true});fixture=null;
  process.stdout.write(JSON.stringify(result)+'\n');
 }catch{
  process.stdout.write('{"status":"REHEARSAL_UNAVAILABLE","releaseApproved":false}\n');process.exitCode=1;
 }finally{
  // Never auto-drop a failed/partially migrated namespace. The caller must
  // stop and investigate only that disposable replica, never production.
  if(fixture)await closeDisposable(fixture,{drop:false}).catch(()=>{});
 }
})().catch(()=>{process.stdout.write('{"status":"REHEARSAL_UNAVAILABLE","releaseApproved":false}\n');process.exitCode=1;});
