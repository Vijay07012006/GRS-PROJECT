'use strict';
// Local per-context scheduling only. It is not quota authority or persistence;
// the queued operation still performs the exact durable transaction once.
const {performance}=require('node:perf_hooks');
const MAX_WAITING=4,MAX_WAIT_MS=1500;
function createEdgeQuotaQueue(){
 let active=null,closed=false,waiting=[],drained=null,drainResolve;
 function settle(row,value){if(row.settled)return;row.settled=true;if(row.timer)clearTimeout(row.timer);row.resolve(value===true);}
 function checkDrain(){if(closed&&!active&&drainResolve){drainResolve();drainResolve=null;}}
 function next(){
  if(closed||active){checkDrain();return;}
  while(waiting.length){
   const row=waiting.shift();clearTimeout(row.timer);
   if(row.settled||performance.now()>row.deadline){settle(row,false);continue;}
   active=row;
   // Await the whole operation, including its transaction cleanup. No
   // subsequent operation starts merely because the caller timed out.
   Promise.resolve().then(()=>closed?false:row.operation()).then(result=>settle(row,!closed&&result===true),()=>settle(row,false)).finally(()=>{active=null;next();});
   return;
  }
  checkDrain();
 }
 function reserve(operation){
  if(closed||typeof operation!=='function'||active&&waiting.length>=MAX_WAITING)return Promise.resolve(false);
  return new Promise(resolve=>{
   const row={operation,resolve,deadline:performance.now()+MAX_WAIT_MS,settled:false,timer:null};
   waiting.push(row);
   row.timer=setTimeout(()=>{const i=waiting.indexOf(row);if(i>=0){waiting.splice(i,1);settle(row,false);}},MAX_WAIT_MS);
   next();
  });
 }
 function close(){
  if(drained)return drained;
  closed=true;drained=new Promise(resolve=>{drainResolve=resolve;});
  for(const row of waiting)settle(row,false);waiting=[];
  if(active)settle(active,false); // no caller admission after close
  checkDrain();return drained;
 }
 return Object.freeze({reserve,close});
}
module.exports={createEdgeQuotaQueue,MAX_WAITING,MAX_WAIT_MS};
