'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createEdgePreviewRuntime}=require('../identity/edge-preview-runtime');
const denied=e=>e?.message==='EDGE_PREVIEW_RUNTIME_REFUSED';
test('unmounted runtime rejects forged/mixed/callback input before assets, connector or provider',async()=>{
 const fake=Object.freeze({scope:'private-synthetic-edge-preview'}),connection={};let read=0;
 const getter={get edgeContext(){read++;return fake;},connection};
 for(const value of [undefined,null,[],{},getter,{edgeContext:fake,connection},{edgeContext:fake,connection,previewContext:{}},{edgeContext:fake,connection,assetRoot:'anything'},{edgeContext:fake,connection,mode:'legacy'},{edgeContext:fake,connection,connector:()=>{read++;}},{edgeContext:fake,connection,trusted:()=>true},Object.assign(Object.create({edgeContext:fake}),{connection})])await assert.rejects(createEdgePreviewRuntime(value),denied);
 assert.equal(read,0);
});
