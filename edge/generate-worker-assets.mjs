// Offline build artifact generation only. No Wrangler, provider, account,
// credentials, dynamic root, command-line destination or deployment.
import {createRequire} from 'node:module';
import {writeFile,rename,unlink} from 'node:fs/promises';
import {randomBytes} from 'node:crypto';
const require=createRequire(new URL('../server/package.json',import.meta.url));
const refuse=()=>{throw Error('EDGE_WORKER_ASSETS_REFUSED');};
try{
 if(process.argv.length!==2)refuse();
 const {readEdgeAssets}=require('./identity/edge-preview-assets');
 const assets=readEdgeAssets();
 if(!assets||!Array.isArray(assets.assetPaths)||assets.assetPaths.length!==2||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.js$/.test(assets.assetPaths[0])||!/^\/preview-assets\/assets\/[A-Za-z0-9_.-]+\.css$/.test(assets.assetPaths[1])||typeof assets.digest!=='string'||! /^[a-f0-9]{64}$/.test(assets.digest))refuse();
 const output=new URL('./worker-assets.generated.mjs',import.meta.url),temp=new URL('./.worker-assets-'+randomBytes(12).toString('hex')+'.tmp',import.meta.url);
 const source='// Generated from reviewed fixed edge build; no credentials.\nexport const workerAssets=Object.freeze({assetPaths:Object.freeze('+JSON.stringify(assets.assetPaths)+'),digest:'+JSON.stringify(assets.digest)+'});\n';
 try{await writeFile(temp,source,{flag:'wx',mode:0o600});await rename(temp,output);}finally{await unlink(temp).catch(()=>{});}
 process.stdout.write('EDGE_WORKER_ASSETS_READY\n');
}catch{process.stderr.write('EDGE_WORKER_ASSETS_REFUSED\n');process.exitCode=1;}
