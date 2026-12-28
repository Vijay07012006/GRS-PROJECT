import test from 'node:test';
import assert from 'node:assert/strict';
import {browserHeaderPlan,redactedLogoutObservation} from './edge-canonical-browser-transport.mjs';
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

test('logout boundary evidence retains only fixed clear names, flags and counts, not raw cookie or CSRF',()=>{
 const names=['access','operator','session','csrf','ceremony','ceremony_csrf','account','account_csrf'].map(x=>'__Host-grs_edge_'+x);
 const lines=names.map(name=>name+'=; Max-Age=0; Path=/'+(name.endsWith('_csrf')?'':'; HttpOnly')+'; Secure; SameSite=Strict');
 const origin='https://fixture.synthetic-account.workers.dev',csrf='A'.repeat(43),raw='synthetic-marker-not-for-output';
 const request={origin,'x-grs-pilot':'1','x-grs-csrf':csrf,cookie:'__Host-grs_edge_session='+raw};
 const evidence=redactedLogoutObservation(303,'/access',request,lines,origin);
 assert.equal(evidence.exactDeletionLines,true);assert.equal(evidence.cookieCount,8);assert.deepEqual(evidence.names,[...names].sort());
 assert.equal(evidence.originMatches&&evidence.locationMatches&&evidence.csrfPresent&&evidence.sessionPresent&&evidence.pilotPresent,true);
 assert(!JSON.stringify(evidence).includes(raw)&&!JSON.stringify(evidence).includes(csrf));
 for(const bad of [[...lines.slice(0,7),lines[0]],[...lines.slice(0,7),lines[7].replace('Secure; ','')],[...lines,'unexpected='+raw]])assert.equal(redactedLogoutObservation(303,'/access',request,bad,origin).exactDeletionLines,false);
});
