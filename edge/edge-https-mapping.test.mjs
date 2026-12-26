import test from 'node:test';
import assert from 'node:assert/strict';
import {proveLocalHttpsMapping} from './edge-https-browser-harness.mjs';
test('owned mapping permits only exact authority and certificate verified local TLS',async()=>{
 assert.deepEqual(await proveLocalHttpsMapping(),{localTls:true,foreignAuthorityDenied:true});
});
