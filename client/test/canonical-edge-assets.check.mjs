import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,readdir} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const client=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const valid=/^assets\/[A-Za-z0-9_.-]+\.(?:js|css|woff2|png|svg)$/;
async function inspect(dir,expected,forbidden){
 const root=path.join(client,dir),manifest=JSON.parse(await readFile(path.join(root,'.vite/manifest.json'),'utf8'));
 const entry=manifest['index.html'];assert(entry?.isEntry);assert(valid.test(entry.file));
 const paths=new Set();for(const row of Object.values(manifest)){for(const asset of [row.file,...(row.css??[]),...(row.assets??[])]){assert(valid.test(asset));paths.add(asset)}}
 const listed=(await readdir(path.join(root,'assets'))).map(file=>'assets/'+file);
 assert.deepEqual([...paths].sort(),listed.sort());assert(paths.size<=128);
 let script='';for(const asset of paths){if(asset.endsWith('.js'))script+=await readFile(path.join(root,asset),'utf8')}
 for(const suffix of ['csrf','account_csrf'])assert(script.includes('__Host-grs_'+expected+'_'+suffix));
 assert(!script.includes('__Host-grs_'+forbidden+'_'));
 const html=await readFile(path.join(root,'index.html'),'utf8');assert(html.includes('/preview-assets/'+entry.file));assert(!html.includes('http://')&&!html.includes('https://'));
 return entry.file;
}
test('edge and default compiled assets have exclusive cookie markers and exact distinct entry manifests',async()=>{
 const preview=await inspect('dist-preview','pilot','edge'),edge=await inspect('dist-edge-preview','edge','pilot');assert.notEqual(preview,edge);
});
