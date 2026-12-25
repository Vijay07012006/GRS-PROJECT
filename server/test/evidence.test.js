const test=require('node:test'),assert=require('node:assert/strict');
const {validateEvidence,planEvidence,verifyDownload,metadata}=require('../workflow/evidence');
const id=x=>x.repeat(24),actor={id:id('a'),institutionId:id('b'),role:'Student',verified:true};
const row={_id:id('c'),institutionId:actor.institutionId,studentId:actor.id,state:'submitted',revision:0,events:[{}]};
const payload={expectedRevision:0,filename:'fictional-note.txt',text:'Synthetic evidence'};
test('evidence accepts bounded UTF-8, rejects filenames, URLs and control data',()=>{
 const valid=validateEvidence({...payload,text:'é'.repeat(8192)});assert.equal(valid.byteLength,16384);
 for(const filename of ['../x.txt','x.exe','x.txt\r\n','x.txt\n','CON.txt','a..txt','a/b.txt'])assert.throws(()=>validateEvidence({...payload,filename}),/INVALID_INPUT/);
 for(const text of ['', 'é'.repeat(8193),'a\0b','a\uD800','https://example.invalid','a\uFFFD'])assert.throws(()=>validateEvidence({...payload,text}),/INVALID_INPUT/);
 assert.throws(()=>validateEvidence({...payload,role:'Supervisor'}),/INVALID_INPUT/);
});
test('evidence policy fences role, revision, case state, case count and scopes',()=>{
 const p=validateEvidence(payload),plan=planEvidence(actor,row,p);
 assert.equal(plan.data.ordinal,1);assert.equal(plan.event.revision,1);assert.equal(plan.event.filename,undefined);assert.equal(plan.event.text,undefined);
 for(const a of [{...actor,id:id('d')},{...actor,role:'Triage'},{...actor,role:'Supervisor'},{...actor,institutionId:id('d')}])assert.throws(()=>planEvidence(a,row,p),/FORBIDDEN/);
 assert.throws(()=>planEvidence(actor,{...row,state:'resolved'},p),/INVALID_TRANSITION/);
 assert.throws(()=>planEvidence(actor,{...row,revision:1},p),/CONFLICT/);
 assert.throws(()=>planEvidence(actor,{...row,evidenceCount:5},p),/EVIDENCE_LIMIT/);
 assert.equal(planEvidence({...actor,role:'Resolver'},{...row,state:'assigned',assigneeId:actor.id},p).data.ordinal,1);
 assert.deepEqual(verifyDownload(plan.data),{filename:payload.filename,text:payload.text});assert.throws(()=>verifyDownload({...plan.data,text:'Tampered'}),/integrity/);
 const safe=metadata({...plan.data,_id:id('d')});assert.equal(safe.text,undefined);assert.equal(safe.sha256,undefined);assert.equal(safe.uploaderId,undefined);
});
