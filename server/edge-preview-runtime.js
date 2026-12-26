'use strict';
// Explicit standalone signed-edge launcher only. Never imported/selected by
// legacy, hosted Render-only, local preview or health-only pilot entrypoints.
const {readEdgePreviewConfig}=require('./config/edge-preview-config');
const refuse=()=>{throw Error('EDGE_PREVIEW_STARTUP_REFUSED');};
function validateEdgeRuntimeCommand(args,env){
 if(!Array.isArray(args)||args.length!==0)refuse();
 return readEdgePreviewConfig(env,'runtime');
}
// No exported listener, runtime factory override, unsigned app or injected
// dispatch. Only the exact internally constructed F2 runtime can reach here.
function rejectRaw(req,res){
 try{
  if(res.headersSent||res.destroyed){req.socket.destroy();return;}
  res.shouldKeepAlive=false;res.writeHead(403,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Connection':'close','X-Content-Type-Options':'nosniff'});
  res.end('{"error":"UNAVAILABLE"}');req.pause();
 }catch{req.socket.destroy();}
}
function createListener(runtime){
 const http=require('node:http');
 const server=http.createServer({maxHeaderSize:32768,headersTimeout:5000,requestTimeout:15000,keepAliveTimeout:1000,connectionsCheckingInterval:1000,insecureHTTPParser:false,requireHostHeader:true},(req,res)=>{
  // The original raw IncomingMessage enters only F2/D3; no parser, proxy
  // metadata handling, path rewrite, CORS, health, static or fallback here.
  Promise.resolve().then(()=>runtime.dispatch(req,res)).catch(()=>rejectRaw(req,res));
 });
 // Do not truncate the raw header count before B2 can reject the complete
 // actual list. Node byte limit + B2 count and selected field limits bound it.
 server.maxHeadersCount=0;server.maxRequestsPerSocket=100;
 server.setTimeout(30000,socket=>socket.destroy());
 server.on('checkContinue',rejectRaw);server.on('checkExpectation',rejectRaw);
 server.on('upgrade',(_req,socket)=>socket.destroy());server.on('connect',(_req,socket)=>socket.destroy());
 server.on('clientError',(_error,socket)=>socket.destroy());
 return server;
}
async function main(){
 let opened,runtime,server,stopping=false,ready=false;
 const close=async()=>{
  if(server?.listening)await new Promise(resolve=>{server.close(()=>resolve());server.closeAllConnections();});
  try{await runtime?.dispose();}finally{await opened?.close();}
 };
 try{
  const env=Object.freeze({...process.env}),checked=validateEdgeRuntimeCommand(process.argv.slice(2),env);
  // Verify exact config before either D1 or F2 import; no optional fallback.
  const {openEdgePreviewContext,assertEdgePreviewContext}=require('./identity/edge-preview-context');
  opened=await openEdgePreviewContext(env);
  if(opened.config.externalOrigin!==checked.externalOrigin||opened.config.backendOrigin!==checked.backendOrigin||opened.config.port!==checked.port||opened.config.keyIdHex!==checked.keyIdHex||await assertEdgePreviewContext(opened.context,opened.connection,checked.externalOrigin)!==checked.externalOrigin)refuse();
  const {createEdgePreviewRuntime}=require('./identity/edge-preview-runtime');
  runtime=await createEdgePreviewRuntime({edgeContext:opened.context,connection:opened.connection});
  if(!runtime||runtime.origin!==checked.externalOrigin||typeof runtime.dispatch!=='function'||typeof runtime.dispose!=='function'||!Array.isArray(runtime.assetPaths)||! /^[a-f0-9]{64}$/.test(runtime.assetDigest))refuse();
  // Recheck after F2 composition/fixture initialization and before TCP ready.
  await assertEdgePreviewContext(opened.context,opened.connection,checked.externalOrigin);
  server=createListener(runtime);
  await new Promise((resolve,reject)=>{const failed=()=>reject(Error('EDGE_PREVIEW_STARTUP_REFUSED'));server.once('error',failed);server.listen({host:'0.0.0.0',port:checked.port,exclusive:true},()=>{server.off('error',failed);resolve();});});
  // Render must use TCP-only readiness. No unsigned HTTP health endpoint.
  const address=server.address();if(!address||typeof address==='string'||address.address!=='0.0.0.0'||address.port!==checked.port)refuse();
  const stop=code=>{
   if(stopping)return;stopping=true;
   const deadline=setTimeout(()=>{process.stderr.write('EDGE_PREVIEW_SHUTDOWN_REFUSED\n');process.exit(1);},10000);deadline.unref();
   close().then(()=>{clearTimeout(deadline);if(code)process.stderr.write('EDGE_PREVIEW_RUNTIME_REFUSED\n');else process.stdout.write('PRIVATE_SYNTHETIC_EDGE_RUNTIME_CLOSED\n');process.exit(code);},()=>{clearTimeout(deadline);process.stderr.write('EDGE_PREVIEW_SHUTDOWN_REFUSED\n');process.exit(1);});
  };
  server.on('error',()=>stop(1));process.once('SIGINT',()=>stop(0));process.once('SIGTERM',()=>stop(0));
  ready=true;process.stdout.write('PRIVATE_SYNTHETIC_EDGE_RUNTIME_READY\n');
 }catch{
  if(!ready)await close().catch(()=>{});
  process.stderr.write('EDGE_PREVIEW_STARTUP_REFUSED\n');process.exitCode=1;
 }
}
if(require.main===module)void main();
module.exports={validateEdgeRuntimeCommand};
