// No local or hosted data: existing independently observed GitHub CI-only
// pinned Docker guard, owned random namespace and verified cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import {exerciseCombinedEdge} from './signed-edge-combined-harness.mjs';
import {openDisposableEdgeNonceStore,createDisposableNonceRepository,reopenDisposableNonceRepository,inspectDisposableEdgeNonceStore,closeDisposableEdgeNonceStore} from './edge-disposable-nonce-store.mjs';
test('combined Worker to raw HTTP with actual owned CI Mongo and recreated independent replay client',async()=>{
 const store=await openDisposableEdgeNonceStore();let second;
 try{
  const first=createDisposableNonceRepository(store);second=await reopenDisposableNonceRepository(store);
  const result=await exerciseCombinedEdge({primary:first.reserve,secondary:second.reserve,reopen:()=>reopenDisposableNonceRepository(store),inspect:async()=>(await inspectDisposableEdgeNonceStore(store)).rows});
  assert.deepEqual(result,{dispatches:3,originCalls:3,nonceRows:3,replayDeniedAfterReopen:true});
 }finally{await second?.close();await closeDisposableEdgeNonceStore(store,{drop:true});}
});
