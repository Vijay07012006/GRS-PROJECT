import test from 'node:test';
import assert from 'node:assert/strict';
import {pageMetrics,queueTitles} from '../src/workflow/presentation.js';
const rows=[{state:'submitted',slaState:'overdue'},{state:'awaiting_student',slaState:'on_track'},{state:'resolution_proposed',slaState:'escalated'},{state:'resolved',slaState:'closed'}];
test('role-specific summary counts are page-only and do not fabricate aggregate totals',()=>{
 const values=role=>Object.fromEntries(pageMetrics(role,rows).map(m=>[m.label,m.value]));
 assert.deepEqual(values('Student'),{'Loaded records':4,'Your response needed':1,'Open cases':3,Resolved:1});
 assert.equal(values('Supervisor')['Awaiting approval'],1);assert.equal(values('Supervisor')['Overdue / escalated'],2);
 assert.deepEqual(values('Auditor'),{'Loaded records':4,'Active records':3,Resolved:1,Rejected:0});
 assert.deepEqual(pageMetrics('InstitutionAdmin',rows),[]);assert.equal(queueTitles.Resolver,'Assigned cases');
 assert(pageMetrics('Student',[]).every(m=>m.value===0));
});

import {parseReport,states} from '../src/workflow/presentation.js';
test('report presentation verifies window, fixed states and redacted response',()=>{
 const payload={days:7,from:'2026-01-24T12:00:00.000Z',asOf:'2026-01-31T12:00:00.000Z',basis:'created_in_window_current_scope',total:1,states:Object.keys(states).map(state=>({state,count:state==='submitted'?1:0,title:'ignored'}))};
 const safe=parseReport(payload,'Auditor',7);assert.equal(safe.total,1);assert.equal(safe.sla,undefined);assert.equal(safe.states[0].title,undefined);
 const nonRedacted={...payload,sla:{overdue:1,escalated:0,unknown:0}};assert.throws(()=>parseReport(nonRedacted,'Auditor',7),/redacted/);assert.deepEqual(parseReport(nonRedacted,'Supervisor',7).sla,nonRedacted.sla);
 assert.throws(()=>parseReport({...payload,total:2},'Auditor',7),/Invalid/);
 assert.throws(()=>parseReport(payload,'InstitutionAdmin',7),/unavailable/);
});

import {dashboardTitles,emptyQueueMessage,roleLabels} from '../src/workflow/presentation.js';
test('authenticated role titles and queue empty messages are precise',()=>{
 assert.deepEqual(Object.keys(dashboardTitles).sort(),Object.keys(roleLabels).sort());
 assert.equal(dashboardTitles.Student,'Student workspace');
 assert.match(emptyQueueMessage('Student'),/no grievances yet/);
 assert.match(emptyQueueMessage('Triage'),/awaiting triage/);
 assert.match(emptyQueueMessage('Resolver'),/assigned to you/);
 assert.match(emptyQueueMessage('Supervisor'),/oversight/);
 assert.match(emptyQueueMessage('Auditor'),/redacted records/);
 assert.match(emptyQueueMessage('Student',true),/No matching cases/);
 assert.match(emptyQueueMessage('Student',false,2),/No matching cases/);
});
