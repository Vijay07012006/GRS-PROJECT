import test from 'node:test';
import assert from 'node:assert/strict';
import {queueDefaults,queueView,moveQueuePage} from '../src/workflow/canonical/grievance-queue.js';
const rows=[{title:'Library system',state:'submitted',priority:'normal',slaState:'on_track',dueAt:'2026-12-31T00:00:00Z'},{title:'Classroom issue',state:'awaiting_student',priority:'urgent',slaState:'overdue',dueAt:'2026-12-29T00:00:00Z'},{title:'Library resolved',state:'resolved',priority:'low',slaState:'closed',dueAt:'2026-12-30T00:00:00Z'}];
test('queue page filtering never searches other pages, summarizes all loaded records and does not mutate input',()=>{
 const view=queueView('Student',rows,{...queueDefaults,search:' library ',state:'resolved'});
 assert.deepEqual(view.visible.map(r=>r.title),['Library resolved']);
 assert.equal(view.filtered,true);assert.equal(view.metrics[0].value,3);assert.equal(view.metrics.find(m=>m.label==='Your response needed').value,1);
 assert.equal(rows[0].title,'Library system');
 assert.equal(queueView('Student',rows,{...queueDefaults,search:'not present'}).visible.length,0);
});
test('priority and deadline sort only current validated page; auditor has no queue projection',()=>{
 assert.deepEqual(queueView('Supervisor',rows,{...queueDefaults,order:'priority'}).visible.map(r=>r.priority),['urgent','normal','low']);
 assert.deepEqual(queueView('Triage',rows,{...queueDefaults,order:'deadline'}).visible.map(r=>r.title),['Classroom issue','Library resolved','Library system']);
 assert.throws(()=>queueView('Auditor',rows));assert.throws(()=>queueView('Student',rows,{...queueDefaults,state:'unknown'}));assert.throws(()=>queueView('Student',Array(26).fill(rows[0])));
 assert.deepEqual(rows.map(r=>r.title),['Library system','Classroom issue','Library resolved']);
});
test('page navigation is bounded to verified cursors and resets after refresh',()=>{
 const a='a'.repeat(24),b='b'.repeat(24);let h=moveQueuePage([null],'next',a);h=moveQueuePage(h,'next',b);
 assert.deepEqual(moveQueuePage(h,'previous',a),[null,a]);assert.deepEqual(moveQueuePage([null,a],'previous',null),[null]);assert.deepEqual(moveQueuePage(h,'reset',null),[null]);assert.throws(()=>moveQueuePage(h,'next',a));assert.throws(()=>moveQueuePage(h,'previous',null));assert.throws(()=>moveQueuePage(h,'next','../'));
});
