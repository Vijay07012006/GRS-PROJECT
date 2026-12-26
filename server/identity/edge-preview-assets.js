'use strict';
// Unmounted fixed build loader. No caller-selected roots, fallbacks or static serving.
const fs=require('node:fs'),path=require('node:path');
const {createHash}=require('node:crypto');
const ROOT=path.resolve(__dirname,'../../client/dist-edge-preview');
const PATH=/^assets\/[A-Za-z0-9_.-]+\.(?:js|css|woff2|png|svg)$/;
const refuse=()=>{throw Error('EDGE_ASSETS_REFUSED');};
const plain=v=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.getPrototypeOf(v)===Object.prototype;
function regular(base,relative,max){
 const absolute=path.join(base,relative);
 if(fs.realpathSync(absolute)!==absolute||!absolute.startsWith(base+path.sep))refuse();
 const stat=fs.lstatSync(absolute);if(!stat.isFile()||stat.size<1||stat.size>max)refuse();
 const bytes=fs.readFileSync(absolute);if(bytes.length!==stat.size)refuse();
 return bytes;
}
function readEdgeAssets(){
 try{
  if(arguments.length||fs.realpathSync(ROOT)!==ROOT||!fs.lstatSync(ROOT).isDirectory())refuse();
  for(const dir of ['.vite','assets']){const f=path.join(ROOT,dir);if(fs.realpathSync(f)!==f||!fs.lstatSync(f).isDirectory())refuse();}
  const manifest=JSON.parse(regular(ROOT,'.vite/manifest.json',32000).toString('utf8'));
  // Deliberately pin the currently reviewed one-entry Vite build. A future
  // code-split manifest requires its own review instead of implicit expansion.
  if(!plain(manifest)||Object.keys(manifest).length!==1||!Object.hasOwn(manifest,'index.html'))refuse();
  const entry=manifest['index.html'],keys=['file','name','src','isEntry','css'];
  if(!plain(entry)||Object.keys(entry).length!==keys.length||keys.some(k=>!Object.hasOwn(entry,k))||entry.name!=='index'||entry.src!=='index.html'||entry.isEntry!==true||typeof entry.file!=='string'||!PATH.test(entry.file)||!entry.file.endsWith('.js')||!Array.isArray(entry.css)||entry.css.length!==1||typeof entry.css[0]!=='string'||!PATH.test(entry.css[0])||!entry.css[0].endsWith('.css'))refuse();
  const names=[entry.file,...entry.css],listed=fs.readdirSync(path.join(ROOT,'assets')).map(n=>'assets/'+n).sort();
  if(new Set(names).size!==names.length||JSON.stringify([...names].sort())!==JSON.stringify(listed))refuse();
  const js=regular(ROOT,entry.file,5000000),css=regular(ROOT,entry.css[0],5000000);
  const code=js.toString('utf8');if(!code.includes('__Host-grs_edge_csrf')||!code.includes('__Host-grs_edge_account_csrf')||code.includes('__Host-grs_pilot_'))refuse();
  const index=regular(ROOT,'index.html',20000);
  // Pin the edge index template and only these exact generated script/style URLs.
  // No arbitrary URL, inline script, base tag, or other asset reference.
  const html=index.toString('utf8');
  const head='<!doctype html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width, initial-scale=1.0"/><meta name="robots" content="noindex,nofollow"/><title>GRS · Private school pilot</title>';
  const expected=head+'  <script type="module" crossorigin src="/preview-assets/'+entry.file+'"></script>\n  <link rel="stylesheet" crossorigin href="/preview-assets/'+entry.css[0]+'">\n</head><body><div id="root"></div></body></html>\n';
  if(html!==expected)refuse();
  // Capture immutable in-memory bytes. No serving-time pathname or symlink
  // lookup; callers get fresh byte copies and exact manifest path allowlist.
  const assets=new Map([['/preview-assets/'+entry.file,{bytes:js,type:'application/javascript'}],['/preview-assets/'+entry.css[0],{bytes:css,type:'text/css'}]]);
  const digest=createHash('sha256').update(js).update('\0').update(css).update('\0').update(index).digest('hex');
  return Object.freeze({assetPaths:Object.freeze([...assets.keys()]),digest,index:()=>Buffer.from(index),asset(target){const v=assets.get(target);return v?Object.freeze({type:v.type,bytes:Buffer.from(v.bytes)}):null;}});
 }catch{refuse();}
}
module.exports={readEdgeAssets};
