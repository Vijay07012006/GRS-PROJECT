'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const source=path.resolve(__dirname,'../identity/edge-preview-assets.js');
function setup(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'grs-edge-assets-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const modulePath=path.join(root,'server/identity/edge-preview-assets.js');fs.mkdirSync(path.dirname(modulePath),{recursive:true});fs.copyFileSync(source,modulePath);
 const base=path.join(root,'client/dist-edge-preview');fs.mkdirSync(path.join(base,'.vite'),{recursive:true});fs.mkdirSync(path.join(base,'assets'),{recursive:true});
 const js='assets/index-test.js',css='assets/index-test.css',manifest={'index.html':{file:js,name:'index',src:'index.html',isEntry:true,css:[css]}};
 const head='<!doctype html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width, initial-scale=1.0"/><meta name="robots" content="noindex,nofollow"/><title>GRS · Private school pilot</title>';
 const html=head+'  <script type="module" crossorigin src="/preview-assets/'+js+'"></script>\n  <link rel="stylesheet" crossorigin href="/preview-assets/'+css+'">\n</head><body><div id="root"></div></body></html>\n';
 const writeManifest=()=>fs.writeFileSync(path.join(base,'.vite/manifest.json'),JSON.stringify(manifest));
 writeManifest();fs.writeFileSync(path.join(base,js),'// __Host-grs_edge_csrf __Host-grs_edge_account_csrf');fs.writeFileSync(path.join(base,css),'body{color:black}');fs.writeFileSync(path.join(base,'index.html'),html);
 return {base,js,css,manifest,writeManifest,html,read:require(modulePath).readEdgeAssets};
}
test('fixed exact manifest loader pins asset bytes, no arbitrary root or lookup path',t=>{
 const x=setup(t),assets=x.read();assert.deepEqual(assets.assetPaths,['/preview-assets/'+x.js,'/preview-assets/'+x.css]);assert.match(assets.digest,/^[a-f0-9]{64}$/);
 assert.equal(assets.index().toString(),x.html);const script=assets.asset('/preview-assets/'+x.js);assert.equal(script.type,'application/javascript');script.bytes.fill(0);
 assert.match(assets.asset('/preview-assets/'+x.js).bytes.toString(),/__Host-grs_edge_csrf/);
 for(const p of ['../index-test.js','/preview-assets/../index.html','/preview-assets/'+x.js+'?v=1','https://example.invalid/'+x.js,x.js])assert.equal(assets.asset(p),null);
 assert.throws(()=>x.read(x.base),/REFUSED/);
 fs.renameSync(path.join(x.base,x.js),path.join(x.base,'assets/other.js'));assert.match(assets.asset('/preview-assets/'+x.js).bytes.toString(),/__Host-grs_edge_csrf/);assert.throws(()=>x.read(),/REFUSED/);
});
test('rejects legacy bundle, extra paths, unreviewed manifest and HTML references',t=>{
 const x=setup(t),script=path.join(x.base,x.js);
 fs.appendFileSync(script,' __Host-grs_pilot_csrf');assert.throws(()=>x.read(),/REFUSED/);fs.writeFileSync(script,'// __Host-grs_edge_csrf __Host-grs_edge_account_csrf');
 x.manifest['index.html'].file='../index.html';x.writeManifest();assert.throws(()=>x.read(),/REFUSED/);x.manifest['index.html'].file=x.js;x.writeManifest();
 fs.writeFileSync(path.join(x.base,'assets/extra.js'),'x');assert.throws(()=>x.read(),/REFUSED/);fs.unlinkSync(path.join(x.base,'assets/extra.js'));
 fs.writeFileSync(path.join(x.base,'index.html'),x.html.replace('</head>','<script src="https://example.invalid/x.js"></script></head>'));assert.throws(()=>x.read(),/REFUSED/);
});
test('no symlink target or legacy build fallback',t=>{
 const x=setup(t),legacy=path.join(path.dirname(x.base),'dist-preview');
 fs.renameSync(x.base,legacy);assert.throws(()=>x.read(),/REFUSED/);
 try{fs.symlinkSync(legacy,x.base,'dir');}catch(err){if(err.code==='EPERM'){t.skip('Symlink creation unavailable');return;}throw err;}
 assert.throws(()=>x.read(),/REFUSED/);
});
