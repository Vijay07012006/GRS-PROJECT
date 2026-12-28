'use strict';
// Offline only. No dotenv, network, DB driver or writes. Input is a proposed
// machine-readable catalog plan, not a claim about an actual database.
const {preflight}=require('./config/production-preflight');
(async()=>{
 let manifest=null;
 try{
  const chunks=[];let size=0;
  for await(const chunk of process.stdin){size+=chunk.length;if(size>65536)throw Error();chunks.push(chunk);}
  manifest=JSON.parse(Buffer.concat(chunks).toString('utf8'));
 }catch{}
 const result=preflight(process.env,manifest);
 process.stdout.write(JSON.stringify(result)+'\n');
 // Always nonzero: a matching dry-run contract is still not a release gate.
 process.exitCode=result.configuration==='PASS'&&result.catalogContract==='PASS'?2:1;
})().catch(()=>{process.stdout.write('{"releaseApproved":false,"error":"PREFLIGHT_UNAVAILABLE"}\n');process.exitCode=1;});
