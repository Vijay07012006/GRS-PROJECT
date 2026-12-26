import test from 'node:test';
import assert from 'node:assert/strict';
import {browserHeaderPlan} from './edge-canonical-browser-transport.mjs';
test('canonical browser helper sends only the exact route-sensitive app header class',()=>{
 assert.deepEqual(browserHeaderPlan('GET','/api/preview/operator/context'),{required:[['x-grs-preview-operator',null]],optional:[]});
 assert.deepEqual(browserHeaderPlan('POST','/api/pilot/login'),{required:[['x-grs-pilot',null]],optional:[]});
 assert.deepEqual(browserHeaderPlan('POST','/api/pilot/owner/prepare'),{required:[['x-grs-pilot',null]],optional:[['x-grs-ceremony-csrf','__Host-grs_edge_ceremony_csrf']]});
 assert.deepEqual(browserHeaderPlan('POST','/api/pilot/owner/mailbox/verify').required,[['x-grs-pilot',null],['x-grs-ceremony-csrf','__Host-grs_edge_ceremony_csrf']]);
 assert.deepEqual(browserHeaderPlan('POST','/api/pilot/account/verify').required,[['x-grs-pilot',null],['x-grs-account-csrf','__Host-grs_edge_account_csrf']]);
 assert.deepEqual(browserHeaderPlan('GET','/api/pilot/grievances/'+'a'.repeat(24)+'/student/cases?limit=25').required,[['x-grs-pilot',null],['x-grs-csrf','__Host-grs_edge_csrf']]);
 assert.throws(()=>browserHeaderPlan('POST','/api/legacy/login'));
 assert.throws(()=>browserHeaderPlan('HEAD','/preview'));
});
