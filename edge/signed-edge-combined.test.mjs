import test from 'node:test';
import assert from 'node:assert/strict';
import {exerciseCombinedEdge} from './signed-edge-combined-harness.mjs';
test('combined Worker to raw loopback admission with explicitly simulated replay persistence',async()=>{
 const records=new Set();
 const make=()=>async record=>{const k=record.keyId+record.nonceDigest;if(records.has(k))return false;records.add(k);return true;};
 const result=await exerciseCombinedEdge({primary:make(),secondary:make(),reopen:async()=>({reserve:make(),close:async()=>{}}),inspect:async()=>records.size});
 assert.deepEqual(result,{dispatches:4,originCalls:4,nonceRows:4,replayDeniedAfterReopen:true});
});
