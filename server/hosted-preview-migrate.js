'use strict';
const {migrateHostedPreview}=require('./identity/hosted-preview-context');
(async()=>{try{if(process.argv.length!==2)throw Error();const result=await migrateHostedPreview(process.env);process.stdout.write(JSON.stringify(result)+'\n');}catch{process.stderr.write('HOSTED_PREVIEW_MIGRATION_REFUSED\n');process.exitCode=1;}})();
