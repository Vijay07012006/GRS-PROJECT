'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{createEdgeQuotaQueue,MAX_WAITING,MAX_WAIT_MS}=require('./edge-quota-queue');
const defer=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const tick=()=>new Promise(setImmediate);
test('one active transaction, FIFO bounded pending depth and no retry',async()=>{
 const q=createEdgeQuotaQueue(),hold=defer(),order=[];let concurrent=0,peak=0;
 const work=id=>async()=>{order.push(id);concurrent++;peak=Math.max(peak,concurrent);if(id===0)await hold.promise;concurrent--;return true;};
 const first=q.reserve(work(0));await tick();
 const entries=Array.from({length:MAX_WAITING},(_,i)=>q.reserve(work(i+1)));
 assert.equal(await q.reserve(work(99)),false);assert.deepEqual(order,[0]);
 hold.resolve();assert.equal(await first,true);assert.deepEqual(await Promise.all(entries),Array(MAX_WAITING).fill(true));assert.equal(peak,1);assert.deepEqual(order,[0,...Array.from({length:MAX_WAITING},(_,i)=>i+1)]);
 let attempts=0;assert.equal(await q.reserve(async()=>{attempts++;throw Error('conflict');}),false);assert.equal(attempts,1);await q.close();
});
test('expired waiting work refuses without execution; active transaction remains exclusive',async()=>{
 const q=createEdgeQuotaQueue(),hold=defer();let called=0;
 const first=q.reserve(async()=>{await hold.promise;return true;});await tick();
 const next=q.reserve(async()=>{called++;return true;});
 assert.equal(await next,false);assert.equal(called,0);
 const after=q.reserve(async()=>{called++;return true;});await tick();assert.equal(called,0);
 hold.resolve();assert.equal(await first,true);assert.equal(await after,true);assert.equal(called,1);await q.close();
});
test('closing rejects queued, active caller and future work, waits actual active cleanup',async()=>{
 const q=createEdgeQuotaQueue(),hold=defer();let work=0,drained=false;
 const first=q.reserve(async()=>{await hold.promise;work++;return true;});await tick();const second=q.reserve(async()=>{work++;return true;});
 const closed=q.close().then(()=>{drained=true;});assert.equal(await first,false);assert.equal(await second,false);assert.equal(await q.reserve(async()=>true),false);await tick();assert.equal(drained,false);assert.equal(work,0);
 hold.resolve();await closed;assert.equal(drained,true);assert.equal(work,1);
});
