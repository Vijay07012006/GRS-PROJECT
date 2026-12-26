'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),express=require('express'),http=require('node:http'),{randomBytes}=require('node:crypto');
const {attachCanonicalGrievanceHttp}=require('../identity/canonical-grievance-http');
const {COOKIE,cookieValue}=require('../identity/production-auth-http');
const id=n=>n.toString(16).padStart(24,'0');
const org=id(1),caseID=id(2),dept=id(3),assignee=id(4),date=new Date('2026-01-01T00:00:00Z');
const b=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url'),cookie=COOKIE.session+'='+b+'; '+COOKIE.csrf+'='+csrf;
const ev=(kind,actorRole,from,to,revision,extra={})=>({kind,actorRole,from,to,revision,at:date,...extra});
const events=[ev('submitted','Student',undefined,'submitted',0,{actorId:id(10),secret:'private'}),ev('triage','Triage','submitted','triaged',1),ev('assign','Triage','triaged','assigned',2,{assigneeId:assignee}),ev('start','Resolver','assigned','in_progress',3),ev('propose_resolution','Resolver','in_progress','resolution_proposed',4,{note:'INTERNAL_ONLY',studentMessage:'INTERNAL_ONLY',actorId:id(11)}),ev('approve_resolution','Supervisor','resolution_proposed','resolved',5,{note:'internal approval detail',studentMessage:'Approved.',actorId:id(12)})];
const metadata={id:caseID,title:'Example case',category:'academic',priority:'normal',state:'resolved',revision:5,departmentId:dept,dueAt:date,slaState:'closed',slaTargetHours:72,createdAt:date,updatedAt:date,assigneeId:assignee};
const detail={...metadata,description:'Example details',events,studentId:id(10),secret:'hidden',feedback:null};
const denied=()=>Object.assign(Error('REQUEST_REFUSED'),{code:'REQUEST_REFUSED'});
function fixture(){
 const calls=[],app=express();app.use(express.json({limit:'8kb'}));
 const sess=req=>{const t=cookieValue(req.get('cookie'),COOKIE.session);if(!t)throw denied();return t;};
 const anti=req=>{const t=cookieValue(req.get('cookie'),COOKIE.csrf);if(!t||req.get('x-grs-csrf')!==t)throw denied();return t;};
 const wrap=fn=>async(req,res)=>{try{await fn(req,res);}catch(e){res.status(e?.code==='REQUEST_REFUSED'?403:401).json({error:e?.code==='REQUEST_REFUSED'?'REQUEST_REFUSED':'AUTH_UNAVAILABLE'});}};
 const methods=Object.fromEntries(['submit','list','read','transition','audit'].map(k=>[k,async(...args)=>{calls.push({k,args});if(k==='list')return {items:[detail],nextCursor:null};if(k==='audit')return {id:caseID,revision:5,events};if(k==='transition')return {id:caseID,state:'assigned',revision:2};return detail;}]));
 attachCanonicalGrievanceHttp(app,{grievances:methods,wrap,sessionToken:sess,csrfToken:anti,denied});
 app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));app.use((err,_req,res,_next)=>res.status(err?.type==='entity.too.large'?413:400).json({error:'REQUEST_REFUSED'}));
 return {app,calls};
}
async function open(){
 const f=fixture(),server=http.createServer(f.app);await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r);});const origin='http://127.0.0.1:'+server.address().port;
 const root='/api/pilot/grievances/'+org;
 return {...f,close:()=>new Promise(r=>server.close(r)),call:(path,{method='GET',body,headers={}}={})=>new Promise((r,j)=>{
  const payload=body===undefined?undefined:JSON.stringify(body);
  const req=http.request(origin+root+path,{method,headers:{Cookie:cookie,'X-GRS-CSRF':csrf,...(payload?{'Content-Type':'application/json','Content-Length':Buffer.byteLength(payload)}:{}),...headers}},res=>{let text='';res.on('data',v=>text+=v);res.on('end',()=>r({status:res.statusCode,value:text?JSON.parse(text):null}));});req.on('error',j);req.end(payload);
 })};
}
test('strict route and body contract: GET csrf, cursor, exact inputs, malformed and HEAD never reach core',async()=>{
 const f=await open();
 try{
  const p='/student/cases';
  for(const [path,opts] of [[p,{headers:{Cookie:''}}],[p,{headers:{'X-GRS-CSRF':''}}],[p+'?limit=0',{}],[p+'?limit=01',{}],[p+'?limit=1&limit=2',{}],[p+'?before[]=x',{}],[p+'?role=Student',{}],[p+'?before=xxx',{}],['/admin/cases',{}],[p,{method:'POST',body:{title:'a',description:'b',category:'academic',studentId:id(1)}}],[p+'/'+caseID+'/transition',{method:'POST',body:{action:['triage'],expectedRevision:0,input:{priority:'normal'}}}],[p+'/'+caseID+'/transition',{method:'POST',body:{action:'triage',expectedRevision:0,input:{priority:'normal',actorRole:'Triage'}}}],[p+'/'+caseID+'/audit',{}]])assert.equal((await f.call(path,opts)).status,403);
  assert.equal((await f.call(p,{method:'HEAD'})).status,405);assert.equal(f.calls.length,0);
  const out=await f.call(p+'?limit=2&before='+id(99));assert.equal(out.status,200);assert.deepEqual(f.calls[0].args,[b,csrf,{institutionId:org,kind:'student'},{limit:2,before:id(99)}]);assert(!('description' in out.value.items[0]));assert(!('assigneeId' in out.value.items[0]));
 }finally{await f.close();}
});
test('positive route DTOs allowlist fields, student hides notes, audit output removes identities',async()=>{
 const f=await open();
 try{
  const p='/student/cases',staff='/staff/cases';
  const created=await f.call(p,{method:'POST',body:{title:'a',description:'b',category:'academic'}});assert.equal(created.status,201);assert(!JSON.stringify(created.value).includes('INTERNAL_ONLY'));assert(!JSON.stringify(created.value).includes('internal approval detail'));assert.equal(created.value.events.at(-1).studentMessage,'Approved.');assert(!('assigneeId' in created.value));assert(!('studentId' in created.value));assert(!('secret' in created.value));
  const read=await f.call(staff+'/'+caseID);assert.equal(read.status,200);assert.equal(read.value.events[4].note,'INTERNAL_ONLY');assert(!('actorId' in read.value.events[4]));assert(!('studentMessage' in read.value.events[4]));assert.equal(read.value.assigneeId,assignee);
  const change=await f.call(staff+'/'+caseID+'/transition',{method:'POST',body:{action:'assign',expectedRevision:1,input:{assigneeId:assignee}}});assert.deepEqual(change,{status:200,value:{id:caseID,state:'assigned',revision:2}});
  const audit=await f.call(staff+'/'+caseID+'/audit');assert.equal(audit.status,200);assert.equal(audit.value.events.length,6);assert(audit.value.events.every(e=>!('note' in e)&&!('actorId' in e)&&!('studentMessage' in e)&&!('assigneeId' in e)));
 }finally{await f.close();}
});
