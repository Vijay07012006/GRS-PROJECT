'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),{randomBytes}=require('node:crypto');
const {JS,EDGE_JS}=require('../identity/production-owner-ui');
function evaluate(script,initial){const lines=script.split('\n'),snippet=lines.filter(line=>line.startsWith('const csrfName=')||line.startsWith('function csrf()')||line.startsWith('async function api(')).join('\n');let calls=[];const document={cookie:initial},context={document,activeController:null,fetch:async(path,options)=>{calls.push({path,options});return {ok:true,json:async()=>({}),headers:{get:()=>null}}}};vm.runInNewContext(snippet+'\nglobalThis.call=api;globalThis.read=csrf;',context);return {document,calls,call:context.call,read:context.read}}
test('owner edge variant retains fixed same-origin path and strict edge-only ceremony proof',async()=>{
 const old=randomBytes(32).toString('base64url'),edge=randomBytes(32).toString('base64url'),legacy='__Host-grs_pilot_ceremony_csrf='+old,current='__Host-grs_edge_ceremony_csrf='+edge;
 assert(JS.includes('__Host-grs_pilot_ceremony_csrf'));assert(!JS.includes('__Host-grs_edge_ceremony_csrf'));assert(!EDGE_JS.includes('__Host-grs_pilot_ceremony_csrf'));new vm.Script(EDGE_JS);
 const e=evaluate(EDGE_JS,legacy);assert.equal(e.read(),'');await assert.rejects(e.call('owner/mailbox/start',{}));assert.equal(e.calls.length,0);
 await e.call('owner/prepare',{});assert.equal(e.calls.at(-1).options.headers['X-GRS-Ceremony-CSRF'],undefined);
 e.document.cookie=legacy+'; '+current;assert.equal(e.read(),edge);await e.call('owner/mailbox/verify',{});
 const r=e.calls.at(-1);assert.equal(r.path,'/api/pilot/owner/mailbox/verify');assert.equal(r.options.headers['X-GRS-Ceremony-CSRF'],edge);assert.equal(r.options.headers['X-GRS-Pilot'],'1');assert.equal(r.options.credentials,'same-origin');assert.equal(r.options.redirect,'error');assert.equal(r.options.cache,'no-store');
 e.document.cookie=current+'; '+current;await assert.rejects(e.call('owner/complete',{}));assert.equal(e.calls.length,2);
 const p=evaluate(JS,current);assert.equal(p.read(),'');p.document.cookie=legacy;assert.equal(p.read(),old);
});
