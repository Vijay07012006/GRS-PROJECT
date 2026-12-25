import test from 'node:test';
import assert from 'node:assert/strict';
import {makeDemoCases,visibleDemoRows,demoDetail,demoAction,addDemoCase,demoOptions} from '../src/workflow/demoModel.js';
import {availableActions,summarize,canShowTransitionReceipt} from '../src/workflow/presentation.js';
test('demo role scopes, redacted auditor and institution admin deny',()=>{
 const rows=makeDemoCases();
 assert.equal(visibleDemoRows(rows,'Student').length,3);
 assert.equal(visibleDemoRows(rows,'Triage').length,2);
 assert.equal(visibleDemoRows(rows,'Resolver').length,3);
 assert.equal(visibleDemoRows(rows,'InstitutionAdmin').length,0);
 assert.equal(demoDetail(rows,'Student','demo-case-0102'),null);
 const audit=demoDetail(rows,'Auditor','demo-case-0102');assert.equal(audit.title,undefined);assert.equal(audit.events[0].note,undefined);
 assert.equal(summarize(visibleDemoRows(rows,'Student')).loaded,3);
});
test('fictional case can pass through a full review and appeal lifecycle without service calls',()=>{
 let rows=makeDemoCases(),id='demo-case-0101';
 const go=(role,action,revision,input)=>{rows=demoAction(rows,role,id,revision,action,input)};
 assert.throws(()=>go('Student','triage',0,{priority:'high'}));
 go('Triage','triage',0,{priority:'high'});go('Triage','assign',1,{assigneeId:demoOptions[0].id});
 assert.equal(demoDetail(rows,'Triage',id),null);
 go('Resolver','start',2,{});go('Resolver','propose_resolution',3,{note:'Fictional repair'});
 assert.throws(()=>go('Resolver','approve_resolution',4,{note:'No self approval'}));
 go('Supervisor','approve_resolution',4,{note:'Verified fixture'});go('Student','reopen',5,{note:'Fictional appeal'});
 assert.equal(demoDetail(rows,'Student',id).state,'reopened');
 assert.equal(demoDetail(rows,'Resolver',id),null);
 assert.equal(availableActions('Auditor','triaged').length,0);
});
test('demo new grievance is separate from the original fixture and is resettable',()=>{
 const original=makeDemoCases(),added=addDemoCase(original,{title:'Fictional issue',description:'Fictional evidence',category:'other'});
 assert.equal(added.length,original.length+1);assert.equal(original.length,5);assert.equal(makeDemoCases().length,5);
});

test('demo escalation, feedback and notification previews remain fictional and scoped',()=>{
 let rows=makeDemoCases();
 rows=demoAction(rows,'Supervisor','demo-case-0101',0,'escalate',{note:'Fictional escalation'});assert.equal(demoDetail(rows,'Supervisor','demo-case-0101').slaState,'escalated');
 assert.throws(()=>demoAction(rows,'Supervisor','demo-case-0101',1,'escalate',{note:'Repeat'}));
 rows=demoAction(rows,'Student','demo-case-0105',0,'submit_feedback',{rating:4,note:'Fictional response'});
 assert.equal(demoDetail(rows,'Student','demo-case-0105').feedback.rating,4);assert.equal(demoDetail(rows,'Resolver','demo-case-0105').feedback,undefined);
 assert.equal(demoDetail(rows,'Student','demo-case-0105').notificationPreview.delivery,'preview_only_not_sent');
});

test('new fictional case starts on track and escalation target cannot be extended by triage',()=>{
 let rows=addDemoCase(makeDemoCases(),{title:'Fresh issue',description:'Fictional',category:'other'});const id=rows.at(-1).id,first=rows.at(-1);
 assert.equal(first.slaState,'on_track');assert.equal(Date.parse(first.dueAt)-Date.parse(first.createdAt),72*3600000);
 rows=demoAction(rows,'Triage',id,0,'triage',{priority:'urgent'});assert.equal(Date.parse(rows.at(-1).dueAt)-Date.parse(first.createdAt),8*3600000);
 assert.equal(rows.at(-1).slaState,'on_track');
});
test('triage receipt disappears when case moves outside intake scope',()=>{
 assert.equal(canShowTransitionReceipt('Triage',{title:'Case',state:'assigned'}),false);
 assert.equal(canShowTransitionReceipt('Triage',{title:'Case',state:'triaged'}),true);
 assert.equal(canShowTransitionReceipt('Supervisor',{title:'Case',state:'assigned'}),true);
 assert.equal(canShowTransitionReceipt('Student',null),false);
});
