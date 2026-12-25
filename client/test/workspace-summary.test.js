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
