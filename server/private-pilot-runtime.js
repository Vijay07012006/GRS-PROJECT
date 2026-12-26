'use strict';
const {openPrivateRuntime}=require('./identity/private-pilot-runtime');
(async()=>{
 let runtime,server;
 try{
  if(process.argv.length!==2)throw Error('refused');
  runtime=await openPrivateRuntime(process.env);
  server=await new Promise((resolve,reject)=>{const s=runtime.app.listen(runtime.port,'0.0.0.0',()=>resolve(s));s.once('error',reject);});
  process.stdout.write('PRIVATE_PILOT_HEALTH_ONLY_READY\n');
  const stop=()=>server.close(()=>runtime.close().catch(()=>{}));
  process.once('SIGTERM',stop);process.once('SIGINT',stop);
 }catch{if(runtime)await runtime.close().catch(()=>{});process.stderr.write('PRIVATE_PILOT_STARTUP_REFUSED\n');process.exitCode=1;}
})();
