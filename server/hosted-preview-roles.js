'use strict';
const {previewPrivileges}=require('./identity/hosted-preview-context');
if(process.argv.length!==2){process.stderr.write('HOSTED_PREVIEW_ROLE_PLAN_REFUSED\n');process.exitCode=1;}else process.stdout.write(JSON.stringify({database:'grs_canonical_preview',runtime:previewPrivileges('runtime'),migration:previewPrivileges('migration')},null,2)+'\n');
