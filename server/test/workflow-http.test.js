const test=require('node:test');
const assert=require('node:assert/strict');
const express=require('express');
const {randomBytes}=require('node:crypto');
const Admin=require('../model/Admin');
const Student=require('../model/student');
const {signSession}=require('../middleware/auth');
const {createWorkflowRouter}=require('../routes/workflowRoute');
const {makeService}=require('../workflow/service');
const {hours}=require('../workflow/sla');
const {PolicyError}=require('../workflow/policy');
const {workflowEnabled}=require('../workflow/feature');
const {readRuntime}=require('../config/runtime');
const ids=Object.fromEntries(Object.entries({institution:'a',otherInstitution:'b',student:'c',otherStudent:'d',triage:'e',resolver:'f',supervisor:'1',auditor:'2',institutionAdmin:'3',case:'4',otherCase:'5',unverified:'6'}).map(([k,v])=>[k,v.repeat(24)]));
const actors={
 [ids.student]:{role:'Student',institutionId:ids.institution,departmentId:'9'.repeat(24),department:{id:'9'.repeat(24),code:'SYNTH',name:'Synthetic department'}},
 [ids.otherStudent]:{role:'Student',institutionId:ids.institution,departmentId:'9'.repeat(24),department:{id:'9'.repeat(24),code:'SYNTH',name:'Synthetic department'}},
 [ids.triage]:{role:'Triage',institutionId:ids.institution},
 [ids.resolver]:{role:'Resolver',institutionId:ids.institution},
 [ids.supervisor]:{role:'Supervisor',institutionId:ids.institution},
 [ids.auditor]:{role:'Auditor',institutionId:ids.institution},
 [ids.institutionAdmin]:{role:'InstitutionAdmin',institutionId:ids.institution}
};
const stored=[],evidence=[];
const match=(row,filter)=>Object.entries(filter).every(([key,v])=>key==='$and'?v.every(f=>match(row,f)):typeof v==='object'&&v!==null?(v.$in?v.$in.includes(row[key]):v.$lt!==undefined?row[key]<v.$lt:v.$regex!==undefined?new RegExp(v.$regex).test(row[key]||''):false):v===null?row[key]==null:row[key]===v);
const repo={
 transaction:async fn=>fn('synthetic-session'),
 checkActor:async(auth,institutionId,session)=>{
  assert.equal(session,'synthetic-session');
  const actor=actors[auth.id];
  if(!actor||actor.institutionId!==institutionId)throw new PolicyError('FORBIDDEN');
  return {id:auth.id,...actor,verified:true};
 },
 contexts:async(auth)=>actors[auth.id]?[{institutionId:actors[auth.id].institutionId,name:'Synthetic institution',role:actors[auth.id].role}]:[],
 slaPolicy:async()=>({version:0,hours:{...hours},publishedAt:null}),
 departments:async actor=>[{_id:actor.departmentId||'9'.repeat(24),code:'SYNTH',name:'Synthetic department',active:true}],
 resolverOptions:async org=>Object.entries(actors).filter(([,a])=>a.role==='Resolver'&&a.institutionId===org).map(([id])=>({id,label:'Synthetic officer'})),
 report:async(filter,range,redacted)=>{const rows=stored.filter(r=>match(r,filter)&&r.createdAt>=range.from&&r.createdAt<=range.asOf);return [...new Set(rows.map(r=>r.state))].map(state=>({_id:state,count:rows.filter(r=>r.state===state).length,...(!redacted?{overdue:0,escalated:0,unknown:0}:{})}));},
 listAudit:async(filter,limit,before)=>stored.filter(r=>match(r,filter)&&(!before||r._id<before)).sort((a,b)=>b._id.localeCompare(a._id)).slice(0,limit).map(r=>({id:r._id,state:r.state,revision:r.revision})),
 resolver:async(id,institutionId)=>{const actor=actors[id];if(actor?.role!=='Resolver'||actor.institutionId!==institutionId)throw new PolicyError('INVALID_ASSIGNEE');return {id,...actor,verified:true};},
 create:async data=>{const row={_id:ids.case,...data,createdAt:new Date(0),updatedAt:new Date(0)};stored.unshift(row);return row;},
 list:async(filter,limit,before)=>stored.filter(r=>match(r,filter)&&(!before||r._id<before)).sort((a,b)=>b._id.localeCompare(a._id)).slice(0,limit),
 read:async filter=>stored.find(r=>match(r,filter))??null,
 transition:async plan=>{const row=stored.find(r=>match(r,plan.filter));if(!row)return null;Object.assign(row,plan.patch);row.events.push({...plan.event,at:new Date(0)});row.revision++;return row;},
 listEvidence:async(org,caseId)=>evidence.filter(e=>e.institutionId===org&&e.caseId===caseId),
 readEvidence:async(org,caseId,id)=>evidence.find(e=>e.institutionId===org&&e.caseId===caseId&&e._id===id)||null,
 addEvidence:async(filter,plan)=>{const row=stored.find(r=>match(r,filter));if(!row)return null;row.evidenceCount=plan.count+1;row.revision++;row.events.push({...plan.event,at:new Date(0)});evidence.push({...plan.data,_id:'7'.repeat(24),createdAt:new Date(0)});return row;},
 audit:async filter=>{const row=stored.find(r=>match(r,filter));return row?{id:row._id,revision:row.revision,events:row.events}:null;}
};
test('isolated authenticated HTTP lifecycle: six roles and cross-institution/case guards',async()=>{
 const previous={...process.env};process.env.JWT_SECRET=randomBytes(32).toString('hex');process.env.NODE_ENV='test';
 const oldAdmin=Admin.findById,oldStudent=Student.findById;
 Admin.findById=()=>({select:async()=>({sessionVersion:0})});Student.findById=()=>({select:async()=>({sessionVersion:0})});
 const app=express();app.use(express.json());app.use('/api/v2',createWorkflowRouter(makeService(repo)));
 const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const base='http://127.0.0.1:'+server.address().port+'/api/v2/institutions/';
 const api=(actor,path,method='GET',body,org=ids.institution)=>{
  const role=actor===ids.student||actor===ids.otherStudent?'Student':'Admin';
  const cookie=actor?'grs_dev_session='+signSession({_id:actor,sessionVersion:0},role):'';
  return fetch(base+org+path,{method,headers:{'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
 };
 const action=(actor,action,expectedRevision,input,org=ids.institution)=>api(actor,'/cases/'+ids.case+'/transitions','POST',{action,expectedRevision,input},org);
 const createBody={title:'Wi-Fi issue',description:'Synthetic connection issue',category:'technology'};
 try{
  stored.length=0;
  assert.equal((await api(null,'/cases')).status,401);
  assert.equal((await api(ids.unverified,'/context')).status,403);
  const context=await fetch('http://127.0.0.1:'+server.address().port+'/api/v2/context',{headers:{Cookie:'grs_dev_session='+signSession({_id:ids.student,sessionVersion:0},'Student')}});assert.equal(context.status,200);assert.deepEqual((await context.json()).items,[{institutionId:ids.institution,name:'Synthetic institution',role:'Student'}]);
  assert.equal((await api(ids.student,'/resolvers')).status,403);
  const officers=await(await api(ids.triage,'/resolvers')).json();assert.deepEqual(officers.items,[{id:ids.resolver,label:'Synthetic officer'}]);
  assert.equal((await api(ids.student,'/cases','POST',createBody,ids.otherInstitution)).status,403);
  assert.equal((await api(ids.student,'/cases','POST',{...createBody,studentId:ids.otherStudent})).status,400);
  assert.equal((await api(ids.student,'/cases','POST',{...createBody,departmentId:'8'.repeat(24)})).status,400);
  assert.equal((await api(ids.triage,'/cases','POST',createBody)).status,403);
  const created=await api(ids.student,'/cases','POST',createBody);assert.equal(created.status,201);const receipt=await created.json();assert.equal(receipt.id,ids.case);assert.equal(receipt.revision,0);assert.equal(receipt.studentId,undefined);assert.equal(receipt.department.id,'9'.repeat(24));assert.equal(receipt.slaState,'on_track');assert.equal(receipt.notificationPreview.delivery,'preview_only_not_sent');
  stored.push({_id:ids.otherCase,institutionId:ids.otherInstitution,studentId:ids.otherStudent,title:'Cross-institution private fixture',state:'submitted',revision:0,events:[]});
  assert.equal((await api(ids.student,'/cases/'+ids.case)).status,200);
  assert.equal((await api(ids.otherStudent,'/cases/'+ids.case)).status,404);
  assert.equal((await api(ids.supervisor,'/cases/'+ids.otherCase)).status,404);
  const list=await (await api(ids.supervisor,'/cases?limit=1')).json();assert.equal(list.items.length,1);assert.equal(list.items[0].id,ids.case);
  assert.equal((await api(ids.supervisor,'/cases?limit=51')).status,400);
  stored.find(r=>r._id===ids.case).createdAt=new Date();
  const reportPath='/reports/summary?days=7';
  const report=await(await api(ids.student,reportPath)).json();assert.equal(report.total,1);assert.equal(report.title,undefined);
  const redactedReport=await(await api(ids.auditor,reportPath)).json();assert.equal(redactedReport.total,1);assert.equal(redactedReport.sla,undefined);
  assert.equal((await(await api(ids.otherStudent,reportPath)).json()).total,0);
  assert.equal((await api(ids.institutionAdmin,reportPath)).status,403);
  assert.equal((await api(ids.student,'/reports/summary?days=90&department=other')).status,400);
  const titleMatch=await(await api(ids.student,'/cases?q=Wi-Fi')).json();assert.equal(titleMatch.items.length,1);
  assert.equal((await(await api(ids.triage,'/cases?state=resolved')).json()).items.length,0);
  assert.equal((await(await api(ids.student,'/cases?q=Cross-institution')).json()).items.length,0);
  assert.equal((await api(ids.auditor,'/audit?q=Wi-Fi')).status,400);
  assert.equal((await api(ids.student,'/cases?state[$ne]=resolved')).status,400);
  assert.equal((await api(ids.student,'/departments')).status,200);
  assert.equal((await api(ids.auditor,'/departments')).status,403);
  assert.equal((await api(ids.institutionAdmin,'/cases')).status,403);
  assert.equal((await api(ids.auditor,'/cases/'+ids.case)).status,403);
  const redacted=await(await api(ids.auditor,'/audit')).json();assert.equal(redacted.items.length,1);assert.equal(redacted.items[0].title,undefined);assert.equal(redacted.items[0].id,ids.case);
  assert.equal((await api(ids.student,'/audit')).status,403);
  assert.equal((await action(ids.student,'triage',0,{priority:'normal'})).status,403);
  assert.equal((await action(ids.triage,'triage',0,{priority:'normal'})).status,200);
  assert.equal((await action(ids.triage,'assign',0,{assigneeId:ids.resolver})).status,409);
  assert.equal((await action(ids.triage,'assign',1,{assigneeId:ids.supervisor})).status,400);
  const assignment=await action(ids.triage,'assign',1,{assigneeId:ids.resolver});assert.equal(assignment.status,200);assert.deepEqual(await assignment.json(),{id:ids.case,state:'assigned',revision:2});
  assert.equal((await api(ids.triage,'/cases/'+ids.case)).status,404);
  assert.equal((await action(ids.resolver,'start',2,{})).status,200);
  assert.equal((await action(ids.resolver,'request_information',3,{note:'What network does this affect?'})).status,200);
  assert.equal((await action(ids.student,'provide_information',4,{note:'Synthetic network'})).status,200);
  assert.equal((await action(ids.resolver,'propose_resolution',5,{note:'Synthetic fix'})).status,200);
  assert.equal((await action(ids.resolver,'approve_resolution',6,{note:'wrong actor'})).status,403);
  assert.equal((await action(ids.supervisor,'approve_resolution',6,{note:'Reviewed'})).status,200);
  const audit=await (await api(ids.auditor,'/audit/'+ids.case)).json();assert.equal(audit.events.length,8);assert(audit.events.every(e=>e.note===undefined&&e.actorId===undefined&&e.assigneeId===undefined));
  assert.equal((await api(ids.auditor,'/audit/'+ids.otherCase)).status,404);
  const feedback=await action(ids.student,'submit_feedback',7,{rating:4,note:'Synthetic feedback'});assert.equal(feedback.status,200);assert.equal((await feedback.json()).feedback.rating,4);
  assert.equal((await action(ids.student,'submit_feedback',8,{rating:5,note:'Repeat'})).status,409);
  const resolverCase=await(await api(ids.resolver,'/cases/'+ids.case)).json();assert.equal(resolverCase.feedback,undefined);
  assert.equal((await action(ids.student,'reopen',8,{note:'Still unresolved'})).status,200);
  assert.equal(stored.find(x=>x._id===ids.case).assigneeId,null);
  assert.equal((await api(ids.resolver,'/cases/'+ids.case)).status,404);
  const ep='/cases/'+ids.case+'/evidence',attachment={expectedRevision:9,filename:'synthetic.txt',text:'Fictional evidence'};
  assert.equal((await api(ids.triage,ep,'POST',attachment)).status,403);
  assert.equal((await api(ids.student,ep,'POST',{...attachment,filename:'x.txt\n'})).status,400);
  assert.equal((await api(ids.student,ep,'POST',attachment)).status,201);
  const files=await(await api(ids.student,ep)).json();assert.equal(files.items.length,1);assert.equal(files.items[0].text,undefined);
  const download=await api(ids.student,ep+'/'+files.items[0].id);assert.equal(download.status,200);assert.equal(download.headers.get('content-disposition'),'attachment; filename="synthetic.txt"');assert.match(download.headers.get('content-type'),/^text\/plain/);assert.equal(download.headers.get('x-content-type-options'),'nosniff');assert.match(download.headers.get('cache-control'),/no-store/);assert.equal(await download.text(),attachment.text);
  assert.equal((await api(ids.otherStudent,ep+'/'+files.items[0].id)).status,404);assert.equal((await api(ids.auditor,ep+'/'+files.items[0].id)).status,403);
  delete actors[ids.triage];assert.equal((await api(ids.triage,'/cases')).status,403);
 }finally{await new Promise(r=>server.close(r));Admin.findById=oldAdmin;Student.findById=oldStudent;for(const k of Object.keys(process.env))if(!(k in previous))delete process.env[k];Object.assign(process.env,previous);}
});
test('workflow flag explicitly refuses production and public-enrollment use',()=>{
 assert.equal(workflowEnabled({}),false);assert.equal(workflowEnabled({NODE_ENV:'production',GRS_WORKFLOW_ENABLED:'true'}),false);assert.equal(workflowEnabled({NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'true'}),false);
 assert.equal(workflowEnabled({NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false'}),true);
 assert.throws(()=>readRuntime({NODE_ENV:'production',GRS_WORKFLOW_ENABLED:'true',FRONTEND_URL:'https://example.invalid',MONGO_URI:'mongodb://127.0.0.1:27017/synthetic',JWT_SECRET:randomBytes(32).toString('hex')}),/isolated/);
});
test('actual app leaves scoped pilot disabled without flag',async()=>{
 const previous=process.env.GRS_WORKFLOW_ENABLED;delete process.env.GRS_WORKFLOW_ENABLED;delete require.cache[require.resolve('../index')];
 const app=require('../index'),server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 try{const r=await fetch('http://127.0.0.1:'+server.address().port+'/api/v2/institutions/'+ids.institution+'/cases');assert.equal(r.status,404);assert.equal((await r.json()).error,'WORKFLOW_DISABLED');}
 finally{await new Promise(r=>server.close(r));if(previous===undefined)delete process.env.GRS_WORKFLOW_ENABLED;else process.env.GRS_WORKFLOW_ENABLED=previous;}
});
test('isolated enabled pilot blocks legacy cross-institution data surfaces',async()=>{
 const previous={...process.env};Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:randomBytes(32).toString('hex')});delete require.cache[require.resolve('../index')];
 const app=require('../index'),server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 try{
  const base='http://127.0.0.1:'+server.address().port;
  for(const path of ['/api/college','/api/complaint','/api/complaint-type','/api/forum/posts','/api/session','/api/user-logs','/api/student']){
   const r=await fetch(base+path);assert.equal(r.status,404,path);assert.equal((await r.json()).error,'LEGACY_DISABLED');
  }
  const unauthed=await fetch(base+'/api/v2/institutions/'+ids.institution+'/cases');assert.equal(unauthed.status,401);
 }finally{await new Promise(r=>server.close(r));for(const k of Object.keys(process.env))if(!(k in previous))delete process.env[k];Object.assign(process.env,previous);}
});
