'use strict';
// Only attach to the guarded canonical pilot HTTP runtime. No independent
// authentication, network listener, real provider, or public mount.
const {exact,id}=require('./policy');
const {states,priorities,MAX_CASE_EVENTS}=require('../workflow/policy');
const ROLES=['Student','Triage','Resolver','Supervisor'];
const SUBMIT_CATEGORIES=['academic','facilities','administration','technology','other'];
const ACTION_INPUTS=Object.freeze({
 triage:['priority'],assign:['assigneeId'],reassign:['assigneeId','note'],start:[],
 request_information:['note'],provide_information:['note'],propose_resolution:['note'],
 approve_resolution:['note'],return_for_work:['note'],reject:['note'],reopen:['note'],
 escalate:['note'],submit_feedback:['rating','note']
});
const STUDENT_MESSAGES=new Set(['request_information','provide_information','approve_resolution','reject','reopen']);
const SLA=['unknown','closed','escalated','overdue','on_track'];
const revision=n=>Number.isInteger(n)&&n>=0&&n<MAX_CASE_EVENTS;
const date=v=>v instanceof Date&&Number.isFinite(v.valueOf());
const clean=(v,max,empty=false)=>typeof v==='string'&&v.length<=max&&(empty||!!v.trim())&&!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(v);
const base='/api/pilot/grievances',cases=base+'/:institutionId/:kind/cases';
function attachCanonicalGrievanceHttp(app,{grievances,wrap,sessionToken,csrfToken,denied}={}){
 if(!app||!grievances||[wrap,sessionToken,csrfToken,denied,...['submit','list','read','transition','audit'].map(k=>grievances[k])].some(fn=>typeof fn!=='function'))throw Error('Grievance HTTP capabilities unavailable');
 const fail=()=>{throw denied();};
 const noQuery=req=>{if(Object.keys(req.query).length)fail();};
 const noBody=req=>{if(req.body!==undefined||req.get('transfer-encoding')||req.get('content-length')&&req.get('content-length')!=='0')fail();};
 const scope=req=>{const {institutionId,kind}=req.params;if(!id(institutionId)||!['student','staff'].includes(kind))fail();return {institutionId,kind};};
 const caseId=req=>{if(!id(req.params.caseId))fail();return req.params.caseId;};
 const query=req=>{
  noBody(req);const q=req.query;if(Object.keys(q).some(k=>!['limit','before'].includes(k)))fail();
  const o={};if(q.limit!==undefined){if(typeof q.limit!=='string'||!/^(?:[1-9]|[1-4][0-9]|50)$/.test(q.limit))fail();o.limit=Number(q.limit);}
  if(q.before!==undefined){if(!id(q.before))fail();o.before=q.before;}return o;
 };
 function submitBody(req){
  noQuery(req);const b=req.body;if(!exact(b,['title','description','category'])||!clean(b.title,160)||!clean(b.description,5000)||!SUBMIT_CATEGORIES.includes(b.category))fail();
  return {title:b.title,description:b.description,category:b.category};
 }
 function transitionBody(req){
  noQuery(req);const b=req.body;if(!exact(b,['action','expectedRevision','input'])||typeof b.action!=='string'||!Object.hasOwn(ACTION_INPUTS,b.action)||!revision(b.expectedRevision)||!exact(b.input,ACTION_INPUTS[b.action]))fail();
  const i=b.input;if(Object.hasOwn(i,'priority')&&!priorities.includes(i.priority)||Object.hasOwn(i,'assigneeId')&&!id(i.assigneeId)||
   Object.hasOwn(i,'note')&&!clean(i.note,2000,b.action==='submit_feedback')||Object.hasOwn(i,'rating')&&(!Number.isInteger(i.rating)||i.rating<1||i.rating>5))fail();
  return {action:b.action,expectedRevision:b.expectedRevision,input:{...i}};
 }
 function event(e,kind,{audit=false}={}){
  if(!e||typeof e.kind!=='string'||!(e.kind==='submitted'||Object.hasOwn(ACTION_INPUTS,e.kind))||!ROLES.includes(e.actorRole)||!states.includes(e.to)||!revision(e.revision)||!date(e.at)||
    (e.from!==undefined&&e.from!==null&&!states.includes(e.from))||(e.kind==='submitted'?e.revision!==0||e.from!==undefined&&e.from!==null:!states.includes(e.from)))fail();
  const r={kind:e.kind,actorRole:e.actorRole,to:e.to,revision:e.revision,at:e.at};
  if(audit)r.from=e.from??null;else if(e.from!==undefined)r.from=e.from;
  if(!audit&&kind==='staff'&&e.note!==undefined){if(!clean(e.note,2000))fail();r.note=e.note;}
  // Student-facing allowlist is enforced here as defense in depth, even when
  // a future service accidentally returns a staff-only note/property.
  if(!audit&&kind==='student'&&STUDENT_MESSAGES.has(e.kind)&&e.studentMessage!==undefined){
   if(!clean(e.studentMessage,2000))fail();r.studentMessage=e.studentMessage;
  }
  return r;
 }
 function timeline(events,expected,kind,opts){
  if(!Array.isArray(events)||events.length!==expected+1||events.length>MAX_CASE_EVENTS||events.some((e,i)=>e?.revision!==i))fail();
  return events.map(e=>event(e,kind,opts));
 }
 function metadata(r,kind){
  if(!r||!id(r.id)||!clean(r.title,160)||!SUBMIT_CATEGORIES.includes(r.category)||!states.includes(r.state)||!priorities.includes(r.priority)||!revision(r.revision)||!id(r.departmentId)||
   !date(r.dueAt)||!SLA.includes(r.slaState)||!Number.isInteger(r.slaTargetHours)||r.slaTargetHours<1||r.slaTargetHours>720||!date(r.createdAt)||!date(r.updatedAt))fail();
  const out={id:r.id,title:r.title,category:r.category,state:r.state,priority:r.priority,revision:r.revision,departmentId:r.departmentId,dueAt:r.dueAt,slaState:r.slaState,slaTargetHours:r.slaTargetHours,createdAt:r.createdAt,updatedAt:r.updatedAt};
  if(kind==='staff'&&r.assigneeId!==undefined){if(r.assigneeId!==null&&!id(r.assigneeId))fail();out.assigneeId=r.assigneeId;}
  return out;
 }
 function detail(r,kind){
  const out=metadata(r,kind);if(!clean(r.description,5000))fail();out.description=r.description;out.events=timeline(r.events,r.revision,kind);
  if(r.feedback!==undefined){if(r.feedback!==null&&(!Number.isInteger(r.feedback.rating)||r.feedback.rating<1||r.feedback.rating>5||!clean(r.feedback.note,2000,true)||!date(r.feedback.submittedAt)))fail();
   out.feedback=r.feedback===null?null:{rating:r.feedback.rating,note:r.feedback.note,submittedAt:r.feedback.submittedAt};}
  return out;
 }
 function receipt(r,kind){
  // Triage immediately loses scope after an assignment. A deliberately
  // minimal service receipt stays minimal instead of widening visibility.
  if(exact(r,['id','state','revision'])){if(kind!=='staff'||!id(r.id)||!states.includes(r.state)||!revision(r.revision))fail();return {id:r.id,state:r.state,revision:r.revision};}
  return detail(r,kind);
 }
 function listing(r,kind,limit){
  if(!r||!Array.isArray(r.items)||r.items.length>limit||(r.nextCursor!==null&&!id(r.nextCursor))||
   r.nextCursor!==null&&(r.items.length!==limit||r.items.at(-1)?.id!==r.nextCursor))fail();
  return {items:r.items.map(row=>metadata(row,kind)),nextCursor:r.nextCursor};
 }
 function audit(r,caseID){
  if(!r||r.id!==caseID||!revision(r.revision))fail();return {id:r.id,revision:r.revision,events:timeline(r.events,r.revision,'staff',{audit:true})};
 }
 // Express auto-routes HEAD to GET. Here even read calls write authorization
 // fences so refuse all non-declared verbs before invoking the private core.
 app.use(base,(req,res,next)=>{if(!['GET','POST'].includes(req.method))return res.status(405).json({error:'REQUEST_REFUSED'});next();});
 const auth=req=>[sessionToken(req),csrfToken(req)];
 app.post(cases,wrap(async(req,res)=>{const a=auth(req),s=scope(req),b=submitBody(req);if(s.kind!=='student')fail();res.status(201).json(detail(await grievances.submit(...a,s,b),s.kind));}));
 app.get(cases,wrap(async(req,res)=>{const a=auth(req),s=scope(req),q=query(req);res.json(listing(await grievances.list(...a,s,q),s.kind,q.limit??25));}));
 app.get(cases+'/:caseId',wrap(async(req,res)=>{const a=auth(req),s=scope(req),id=caseId(req);noBody(req);noQuery(req);const r=await grievances.read(...a,s,id);if(r?.id!==id)fail();res.json(detail(r,s.kind));}));
 app.post(cases+'/:caseId/transition',wrap(async(req,res)=>{const a=auth(req),s=scope(req),id=caseId(req),b=transitionBody(req),r=await grievances.transition(...a,s,id,b);if(r?.id!==id||r.revision!==b.expectedRevision+1)fail();res.json(receipt(r,s.kind));}));
 app.get(cases+'/:caseId/audit',wrap(async(req,res)=>{const a=auth(req),s=scope(req),id=caseId(req);noBody(req);noQuery(req);if(s.kind!=='staff')fail();res.json(audit(await grievances.audit(...a,s,id),id));}));
}
module.exports={attachCanonicalGrievanceHttp};
