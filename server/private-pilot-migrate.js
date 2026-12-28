'use strict';
const {runPrivateMigration}=require('./identity/private-pilot-migration');
(async()=>{
 const operation=process.argv.length===3?process.argv[2]:'';
 try{const result=await runPrivateMigration(process.env,operation);process.stdout.write(JSON.stringify(result)+'\n');}
 catch{process.stdout.write('{"status":"PRIVATE_MIGRATION_REFUSED","releaseApproved":false}\n');process.exitCode=1;}
})();
