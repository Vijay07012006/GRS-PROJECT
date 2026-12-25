const test=require('node:test'),assert=require('node:assert/strict');
const {deadline,slaState,notificationPreview}=require('../workflow/sla');
const {planTransition}=require('../workflow/policy');
const id=c=>c.repeat(24);
const at=new Date('2026-01-01T00:00:00Z'),late=new Date('2026-01-05T00:00:00Z');
const supervisor={id:id('a'),institutionId:id('b'),role:'Supervisor',verified:true};
const student={id:id('c'),institutionId:id('b'),role:'Student',verified:true};
const row=(state,extra={})=>({_id:id('d'),institutionId:id('b'),studentId:student.id,assigneeId:id('e'),state,revision:2,priority:'normal',slaStartedAt:at,dueAt:deadline(at,'normal'),events:[],...extra});
test('SLA priority deadlines are deterministic and triage cannot extend an existing due date',()=>{
 assert.equal(deadline(at,'urgent').toISOString(),'2026-01-01T08:00:00.000Z');
 assert.equal(slaState(row('assigned'),at),'on_track');
 assert.equal(slaState(row('assigned'),late),'overdue');
 assert.equal(slaState(row('resolved'),late),'closed');
 const raised=planTransition(supervisor,row('submitted'),'triage',{priority:'high'},null,at);
 assert.equal(raised.patch.dueAt.toISOString(),'2026-01-02T00:00:00.000Z');
 const lowered=planTransition(supervisor,row('submitted'),'triage',{priority:'low'},null,at);
 assert.equal(lowered.patch.dueAt.toISOString(),'2026-01-04T00:00:00.000Z');
});
test('only supervisor can explicitly escalate overdue active cases once per cycle',()=>{
 const active=row('in_progress');
 assert.throws(()=>planTransition(supervisor,active,'escalate',{note:'Review'},null,at),/INVALID_TRANSITION/);
 const plan=planTransition(supervisor,active,'escalate',{note:'Review backlog'},null,late);
 assert.equal(plan.patch.state,'in_progress');assert.equal(plan.patch.escalatedAt.getTime(),late.getTime());
 assert.throws(()=>planTransition(supervisor,{...active,escalatedAt:late},'escalate',{note:'Again'},null,late),/INVALID_TRANSITION/);
 assert.throws(()=>planTransition(student,active,'escalate',{note:'Wrong role'},null,late),/FORBIDDEN/);
});
test('resolution approver cannot be the proposer even after changing staff role',()=>{
 const same=row('resolution_proposed',{events:[{kind:'propose_resolution',actorId:supervisor.id}]});
 assert.throws(()=>planTransition(supervisor,same,'approve_resolution',{note:'Self approval'},null,late),/FORBIDDEN/);
 assert.throws(()=>planTransition(supervisor,row('resolution_proposed'),'approve_resolution',{note:'No proposal evidence'},null,late),/INVALID_TRANSITION/);
 const independent=row('resolution_proposed',{events:[{kind:'propose_resolution',actorId:id('e')}]});
 assert.equal(planTransition(supervisor,independent,'approve_resolution',{note:'Independent review'},null,late).patch.state,'resolved');
});
test('feedback is owner-only, bounded and once per cycle; reopening clears old SLA/feedback',()=>{
 const resolved=row('resolved');
 const plan=planTransition(student,resolved,'submit_feedback',{rating:4,note:'Synthetic feedback'},null,late);
 assert.equal(plan.patch.feedback.rating,4);assert.equal(plan.event.note,undefined);
 assert.throws(()=>planTransition(student,{...resolved,feedback:plan.patch.feedback},'submit_feedback',{rating:4,note:''},null,late),/CONFLICT/);
 assert.throws(()=>planTransition(student,resolved,'submit_feedback',{rating:6,note:''},null,late),/INVALID_INPUT/);
 assert.throws(()=>planTransition(supervisor,resolved,'submit_feedback',{rating:4,note:''},null,late),/FORBIDDEN/);
 const reopened=planTransition(student,{...resolved,feedback:plan.patch.feedback,escalatedAt:late},'reopen',{note:'Still unresolved'},null,late);
 assert.equal(reopened.patch.feedback,null);assert.equal(reopened.patch.escalatedAt,null);assert.equal(reopened.patch.dueAt.toISOString(),'2026-01-08T00:00:00.000Z');
});
test('notification preview excludes any private notes, actor IDs and actual delivery',()=>{
 const preview=notificationPreview({kind:'propose_resolution',note:'Private content',actorId:id('a')});
 assert.deepEqual(preview,{audience:'Supervisor',message:'A proposed resolution awaits independent review.',delivery:'preview_only_not_sent'});
 assert.equal(notificationPreview({kind:'constructor'}),null);
});
