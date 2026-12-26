'use strict';
const {openHostedPreviewRuntime}=require('./identity/hosted-preview-runtime');
(async()=>{try{if(process.argv.length!==2)throw Error();const runtime=await openHostedPreviewRuntime(process.env),server=runtime.app.listen(runtime.port,'0.0.0.0',()=>process.stdout.write('PRIVATE_SYNTHETIC_PREVIEW_READY\n'));const stop=()=>server.close(()=>runtime.close().finally(()=>process.exit()));process.once('SIGTERM',stop);process.once('SIGINT',stop);}catch{process.stderr.write('HOSTED_PREVIEW_RUNTIME_REFUSED\n');process.exitCode=1;}})();
