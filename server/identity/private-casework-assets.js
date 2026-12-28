'use strict';
const fs=require('node:fs'),path=require('node:path');
const ROOT=path.resolve(__dirname,'../../client/dist-private-casework');
const refuse=()=>{throw Error('Private casework assets unavailable');};
const clean=(p,extension)=>typeof p==='string'&&new RegExp('^assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\\.'+extension+'$').test(p);
function read(relative,limit){
 const absolute=path.join(ROOT,relative);
 if(!absolute.startsWith(ROOT+path.sep)||fs.realpathSync(absolute)!==absolute)refuse();
 const info=fs.lstatSync(absolute);if(!info.isFile()||info.size<1||info.size>limit)refuse();
 const bytes=fs.readFileSync(absolute);if(bytes.length!==info.size)refuse();return bytes;
}
function readPrivateCaseworkAssets(){
 try{
  if(arguments.length||fs.realpathSync(ROOT)!==ROOT||!fs.lstatSync(ROOT).isDirectory())refuse();
  for(const dir of ['.vite','assets']){const f=path.join(ROOT,dir);if(fs.realpathSync(f)!==f||!fs.lstatSync(f).isDirectory())refuse();}
  const manifest=JSON.parse(read('.vite/manifest.json',32000).toString('utf8'));
  if(!manifest||Object.keys(manifest).length!==1||!Object.hasOwn(manifest,'index.html'))refuse();
  const e=manifest['index.html'];if(!e||Object.keys(e).length!==5||e.name!=='index'||e.src!=='index.html'||e.isEntry!==true||!clean(e.file,'js')||!Array.isArray(e.css)||e.css.length!==1||!clean(e.css[0],'css'))refuse();
  const names=[e.file,e.css[0]];if(JSON.stringify([...names].sort())!==JSON.stringify(fs.readdirSync(path.join(ROOT,'assets')).map(n=>'assets/'+n).sort()))refuse();
  const index=read('index.html',20000).toString('utf8'),expected='<!doctype html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width, initial-scale=1.0"/><meta name="robots" content="noindex,nofollow"/><title>GRS · Private casework</title>  <script type="module" crossorigin src="/casework-assets/'+e.file+'"></script>\n  <link rel="stylesheet" crossorigin href="/casework-assets/'+e.css[0]+'">\n</head><body><div id="root"></div></body></html>\n';
  if(index!==expected)refuse();
  const script=read(e.file,5000000),css=read(e.css[0],5000000),code=script.toString('utf8');
  if(!code.includes('__Host-grs_real_member_session_csrf')||!code.includes('/api/pilot/member-session/session')||code.includes('__Host-grs_edge_csrf'))refuse();
  const map=new Map([['/casework-assets/'+e.file,{type:'application/javascript',bytes:script}],['/casework-assets/'+e.css[0],{type:'text/css',bytes:css}]]);
  return Object.freeze({paths:Object.freeze([...map.keys()]),index,asset(p){const found=map.get(p);return found?{type:found.type,bytes:Buffer.from(found.bytes)}:null;}});
 }catch{refuse();}
}
module.exports={readPrivateCaseworkAssets};
