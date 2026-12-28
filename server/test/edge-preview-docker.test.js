'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const root=path.resolve(__dirname,'../..'),read=v=>fs.readFileSync(path.join(root,v),'utf8'),json=v=>JSON.parse(read(v));
const pin='node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202';
test('edge image hard pins reviewed base, builds locked dedicated asset/dependency stages and only nonroot F3',()=>{
 const d=read('Dockerfile.edge-preview'),lines=d.split('\n').filter(x=>x.trim()&&!x.startsWith('#'));
 assert(read('Dockerfile').includes(pin));assert.deepEqual(lines.filter(x=>x.startsWith('FROM ')),['FROM '+pin+' AS edge-client-build','FROM '+pin+' AS edge-server-deps','FROM '+pin+' AS edge-runtime']);
 assert.deepEqual(lines.filter(x=>x.startsWith('RUN ')),['RUN npm ci --no-fund --no-audit','RUN npm run build:edge-preview','RUN npm ci --omit=dev --no-fund --no-audit']);
 assert.deepEqual(lines.filter(x=>x.startsWith('ENV ')),['ENV NODE_ENV=production']);assert(!lines.some(x=>/^(ARG|ADD|EXPOSE)\b/.test(x)));
 assert.deepEqual(lines.filter(x=>x.startsWith('USER ')),['USER node']);assert.deepEqual(lines.filter(x=>x.startsWith('HEALTHCHECK ')),['HEALTHCHECK NONE']);
 assert.deepEqual(lines.filter(x=>x.startsWith('ENTRYPOINT ')),['ENTRYPOINT ["node","/app/server/edge-preview-runtime.js"]']);assert.deepEqual(lines.filter(x=>x.startsWith('CMD ')),['CMD []']);
 const runtime=d.split('AS edge-runtime')[1];assert(runtime.includes('/build/client/dist-edge-preview /app/client/dist-edge-preview'));assert(runtime.includes('server/package.json /app/server/package.json'));assert(!runtime.includes('client/dist-demo')&&!runtime.includes('client/dist-preview')&&!runtime.includes('server/server.js'));assert(!runtime.match(/COPY\s+(?:--chown=0:0\s+)?(?:\.|server\/?\s|edge\/?\s)/));
 for(const f of ['client','server']){const pkg=json(f+'/package.json'),lock=json(f+'/package-lock.json');assert.equal(lock.lockfileVersion,3);assert.deepEqual(pkg.dependencies,lock.packages[''].dependencies);assert.deepEqual(pkg.devDependencies,lock.packages[''].devDependencies);assert(Object.values(lock.packages).every(entry=>!entry.resolved||entry.resolved.startsWith('https://registry.npmjs.org/')));}
 assert.equal(json('client/package.json').scripts['build:edge-preview'],'vite build --config vite.edge-preview.config.js');assert.equal(json('server/package-lock.json').packages['node_modules/qrcode-generator'].version,'2.0.4');
});
test('Dockerfile-specific context starts closed, allows only needed source paths and ends by excluding private/build artifacts',()=>{
 const lines=read('Dockerfile.edge-preview.dockerignore').split('\n').filter(x=>x.trim()&&!x.startsWith('#'));assert.equal(lines[0],'**');
 for(const name of ['client/package-lock.json','server/package-lock.json','client/edge-preview/**','server/edge-preview-runtime.js','edge/edge-request-protocol.mjs','edge/edge-worker-handler.mjs','edge/origin-admission.mjs','edge/edge-request-bridge.mjs'])assert(lines.includes('!'+name));
 assert(!lines.some(x=>['!**','!server/**','!edge/**','!client/**','!server/test/**','!server/integration/**','!client/dist-edge-preview/**'].includes(x)));
 const last=lines.findLastIndex(x=>x.startsWith('!'));for(const pattern of ['**/.env*','**/.npmrc','**/*.pem','**/*.key','**/*.p12','**/*.pfx','**/node_modules/**','**/dist-*/**','**/*.test.js'])assert(lines.indexOf(pattern)>last);
});
test('dedicated launcher refuses empty configuration and explicit arguments before any connector',()=>{
 const launcher=path.join(root,'server/edge-preview-runtime.js');
 for(const args of [[],['--unexpected']]){const r=spawnSync(process.execPath,[launcher,...args],{env:{NODE_ENV:'production'},encoding:'utf8',timeout:10000,windowsHide:true});assert.equal(r.status,1);assert.equal(r.signal,null);assert.equal(r.stdout,'');assert.equal(r.stderr.trim(),'EDGE_PREVIEW_STARTUP_REFUSED');}
});
