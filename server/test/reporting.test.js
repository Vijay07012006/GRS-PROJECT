const test=require('node:test'),assert=require('node:assert/strict');
const {reportQuery,reportScope,reportPipeline,reportDTO,MAX_RECORDS}=require('../workflow/reporting');
const actor={id:'a'.repeat(24),institutionId:'b'.repeat(24),role:'Student',verified:true};
const clock=new Date('2026-01-31T12:00:00Z');
test('report range is closed, bounded and server-clock based',()=>{
 assert.equal(reportQuery({},clock).days,30);
 assert.equal(reportQuery({days:'7'},clock).from.toISOString(),'2026-01-24T12:00:00.000Z');
 for(const query of [{days:'365'},{days:['7']},{days:7},{days:'30',institutionId:'x'},{days:{$ne:null}},{from:'2020-01-01'}])assert.throws(()=>reportQuery(query,clock),/INVALID_INPUT/);
});
test('report aggregates only trusted scope and redacted audit states',()=>{
 const range=reportQuery({},clock),student=reportPipeline(reportScope(actor),range,false);
 assert.equal(String(student[0].$match.studentId),actor.id);assert.equal(String(student[0].$match.institutionId),actor.institutionId);assert.equal(student[1].$limit,MAX_RECORDS+1);
 const audit=reportPipeline(reportScope({...actor,role:'Auditor'}),range,true);
 assert.deepEqual(Object.keys(audit[2].$group),['_id','count']);assert(!JSON.stringify(audit).includes('dueAt'));
 const resolver=reportPipeline(reportScope({...actor,role:'Resolver'}),range,false);assert.equal(String(resolver[0].$match.assigneeId),actor.id);
 assert.deepEqual(reportScope({...actor,role:'Triage'}).state,{$in:['submitted','triaged','reopened']});
 assert.throws(()=>reportScope({...actor,role:'InstitutionAdmin'}),/FORBIDDEN/);
});
test('report DTO contains fixed states, ISO-compatible window and no private fields',()=>{
 const range=reportQuery({},clock),rows=[{_id:'submitted',count:2,overdue:1,escalated:0,unknown:0,title:'private',studentId:actor.id},{_id:'resolved',count:1,overdue:0,escalated:0,unknown:0}];
 const dto=reportDTO(rows,range,false);assert.equal(dto.total,3);assert.equal(dto.states.length,9);assert.deepEqual(dto.sla,{overdue:1,escalated:0,unknown:0});assert(!JSON.stringify(dto).includes('private'));assert(!JSON.stringify(dto).includes(actor.id));
 const redacted=reportDTO(rows,range,true);assert.equal(redacted.sla,undefined);
 assert.throws(()=>reportDTO([{_id:'submitted',count:MAX_RECORDS+1}],range,true),/REPORT_TOO_LARGE/);
 assert.throws(()=>reportDTO([{_id:'other',count:1}],range,true),/Invalid report/);
 assert.equal(reportDTO([],range,true).total,0);
});
