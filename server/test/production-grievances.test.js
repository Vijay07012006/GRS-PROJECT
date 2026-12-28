'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createPilotGrievances}=require('../identity/production-grievances');
const {TTL_MS}=require('../identity/email-challenge');
const I=n=>n.toString(16).padStart(24,'0'), B=n=>Buffer.alloc(32,n).toString('base64url');
const D=n=>new Date(n), base=1700000000000;
const clone=structuredClone, at=(r,k)=>k.split('.').reduce((v,p)=>v?.[p],r);
const eq=(a,b)=>a instanceof Date||b instanceof Date?a?.valueOf()===b?.valueOf():a===b;
function match(r,q){return Object.entries(q).every(([k,v])=>{
 if(k==='$or')return v.some(x=>match(r,x));
 const a=at(r,k);if(v&&typeof v==='object'&&!(v instanceof Date))return Object.entries(v).every(([op,b])=>op==='$exists'?(a!==undefined)===b:op==='$lt'?a<b:op==='$lte'?a<=b:op==='$gt'?a>b:op==='$eq'?eq(a,b):op==='$in'?b.includes(a):false);
 return eq(a,v);
});}
function harness(){
 let data={},seq=100,now=base,activeSchools=new Set([I(1),I(2)]),activeDepartments=new Set([I(3),I(4)]),failAudit=false,seen=new Set();
 function collection(n){
  data[n]??=[];const rows=data[n];
  const change=(r,u)=>{Object.assign(r,u.$set);for(const [k,v] of Object.entries(u.$inc??{}))r[k]=(r[k]??0)+v;for(const [k,v] of Object.entries(u.$push??{}))r[k].push(v);};
  const get=(q,opts)=>{assert.ok(opts.session);return rows.find(r=>match(r,q));};
  const project=(r,p)=>{if(!p)return clone(r);const keep=Object.entries(p).filter(([,v])=>v===1);if(keep.length)return Object.fromEntries(keep.map(([k])=>[k,clone(r[k])]));return Object.fromEntries(Object.entries(r).filter(([k])=>p[k]!==0).map(([k,v])=>[k,clone(v)]));};
  return {async findOne(q,o){const r=get(q,o);return r?project(r,o.projection):null;},async findOneAndUpdate(q,u,o){const r=get(q,o);if(!r)return null;change(r,u);return clone(r);},async updateOne(q,u,o){const r=get(q,o);if(!r)return {modifiedCount:0};change(r,u);return {modifiedCount:1};},async insertOne(r,o){assert.ok(o.session);if(n==='grievance_events'&&failAudit)throw Error('audit failed');rows.push(clone(r));},find(q,o){assert.ok(o.session);let items=rows.filter(r=>match(r,q));return {sort(spec){const [k,d]=Object.entries(spec)[0];items.sort((a,b)=>a[k]<b[k]?-d:a[k]>b[k]?d:0);return this;},limit(n){items=items.slice(0,n);return this;},async toArray(){return items.map(r=>project(r,o.projection));}};}};
 }
 const add=(n,r)=>{(data[n]??=[]).push(r);};
 const deny=()=>{throw Error('AUTH_UNAVAILABLE');};
 const caps={collection,registry:{async school(s,org,n,write){assert.ok(s&&write===true&&n===now);seen.add('school');if(!activeSchools.has(org))deny();},async department(s,org,dept,n,write){assert.ok(s&&write===true&&n===now);seen.add('department');if(!activeSchools.has(org)||!activeDepartments.has(dept))deny();}},ready:async()=>{},time:()=>now,txn:async fn=>{const before=clone(data);try{return await fn({transaction:true});}catch(e){data=before;throw e;}},session:async (s,b,csrf,n)=>{assert.ok(s&&n===now);const row=data.sessions.find(r=>r.tokenDigest===b&&r.csrfDigest===csrf&&r.revokedAt===null&&r.expiresAt>n),a=row&&data.accounts.find(a=>a._id===row.identityId&&a.sessionVersion===row.sessionVersion&&!a.disabled);if(!a)deny();return {row:clone(row),a:clone(a)};},currentAccount:(a)=>!!a&&!a.disabled,deny,oid:()=>I(++seq),objectId:v=>v};
 const person=(n,org,role,dept=I(3))=>{
  const identityId=I(n),relationId=I(n+30),sourceId=I(n+60),verifiedAt=D(base-500);
  add('accounts',{_id:identityId,disabled:false,sessionVersion:1,emailRevision:1,fence:0});add('credentials',{identityId,active:true});add('sessions',{_id:I(n+90),identityId,sessionVersion:1,tokenDigest:B(n),csrfDigest:B(n+1),expiresAt:D(base+10*86400000),revokedAt:null});
  const rel={_id:relationId,institutionId:org,identityId,verifiedAt,active:true,revokedAt:null,revision:0,fence:0};
  if(role==='Student'){
   const review={reviewerId:I(90),authorityGrantId:I(91),reviewerMembershipId:I(92),actorRole:'InstitutionAdmin',decision:'approve',reason:'enrollment_verified',reviewedRevision:2,reviewedEmailVerifiedAt:D(base-1500),decidedAt:D(base-1000)};
   add('enrollments',{...rel,departmentId:dept,sourcePendingId:sourceId,reviewerId:review.reviewerId,reviewAuthorityGrantId:review.authorityGrantId,reviewerMembershipId:review.reviewerMembershipId,approvedRevision:3});
   add('pending',{_id:sourceId,institutionId:org,departmentId:dept,identityId,email:'student@example.invalid',state:'enrollment_activated',revision:4,emailVerifiedAt:D(base-1500),challenge:{challengeId:'a'.repeat(48),issuedAt:base-2000,expiresAt:base-2000+TTL_MS,consumedAt:base-1500,attempts:1},review,activationReceipt:{identityId,enrollmentId:relationId,approvedRevision:3,activatedAt:verifiedAt}});
  }else{
   const issuer={issuerGrantId:I(93),issuerMembershipId:I(94),issuerGrantRevision:1,issuerMembershipRevision:1};
   add('memberships',{...rel,...issuer,role,sourceInvitationId:sourceId});add('invites',{_id:sourceId,institutionId:org,state:'accepted',targetIdentityId:identityId,role,open:false,revision:3,...issuer,acceptanceReceipt:{identityId,membershipId:relationId,acceptedAt:verifiedAt,acceptedRevision:2}});
  }
  const args=[B(n),B(n+1),{institutionId:org,kind:role==='Student'?'student':'staff'}];return {args,id:identityId};
 };
 return {api:createPilotGrievances(caps),person,rows:n=>data[n]??[],advance:n=>now+=n,schoolOff:id=>activeSchools.delete(id),deptOff:id=>activeDepartments.delete(id),auditFail:v=>{failAudit=v;},seen};
}
const submit={title:'Synthetic academic case',description:'Synthetic assessment concern.',category:'academic'};
const action=(action,expectedRevision,input={})=>({action,expectedRevision,input});
test('transaction-bound submit/triage/assign/resolve/feedback, deterministic SLA and redacted audit',async()=>{
 const h=harness(),org=I(1),st=h.person(10,org,'Student'),tr=h.person(11,org,'Triage'),res=h.person(12,org,'Resolver'),sup=h.person(13,org,'Supervisor'),aud=h.person(14,org,'Auditor');
 const x=await h.api.submit(...st.args,submit);assert.equal(x.state,'submitted');assert.equal(x.dueAt.valueOf(),base+72*3600000);assert.deepEqual([...h.seen],['school','department']);
 const id=x.id,t=(p,a,n,input)=>h.api.transition(...p.args,id,action(a,n,input));
 assert.equal((await h.api.list(...st.args)).items.length,1);
 assert.equal((await t(tr,'triage',0,{priority:'urgent'})).dueAt.valueOf(),base+8*3600000);
 const assigned=await t(tr,'assign',1,{assigneeId:res.id});assert.deepEqual(assigned,{id,state:'assigned',revision:2});await assert.rejects(h.api.read(...tr.args,id));
 await t(res,'start',2);await t(res,'request_information',3,{note:'Provide more context'});await t(st,'provide_information',4,{note:'Here is context'});await t(res,'propose_resolution',5,{note:'Resolved by team'});
 await assert.rejects(t(res,'approve_resolution',6,{note:'Cannot self approve'}));
 await t(sup,'approve_resolution',6,{note:'Approved independently'});await t(st,'submit_feedback',7,{rating:5,note:''});
 const view=await h.api.read(...st.args,id);
 assert.equal(view.events.find(e=>e.kind==='request_information').studentMessage,'Provide more context');
 assert.equal(view.events.find(e=>e.kind==='approve_resolution').studentMessage,'Approved independently');
 assert(!JSON.stringify(view).includes('Resolved by team'));
 assert(view.events.every(e=>!('note' in e)&&!('actorId' in e)&&!('assigneeId' in e)));
 const audit=await h.api.audit(...aud.args,id);assert.equal(audit.events.length,9);assert.equal(audit.events[0].from,null);assert(audit.events.every(e=>!('note' in e)&&!('actorId' in e)&&!('description' in e)));await assert.rejects(h.api.read(...aud.args,id));
 assert.equal(h.rows('grievances')[0].revision,8);assert(h.rows('sessions').every(s=>s.workflowFence>0));
});
test('cross-school and cross-student scope, wrong/absent proof, revoked roles, stale revision and audit failure all fail closed',async()=>{
 const h=harness(),st=h.person(20,I(1),'Student'),other=h.person(21,I(1),'Student'),tri=h.person(22,I(1),'Triage'),foreign=h.person(23,I(2),'Resolver'),resolver=h.person(24,I(1),'Resolver'),foreignSup=h.person(25,I(2),'Supervisor');
 await assert.rejects(h.api.submit(...tri.args,submit));await assert.rejects(h.api.submit(st.args[0],B(88),st.args[2],submit));await assert.rejects(h.api.submit(...st.args,{...submit,role:'Student'}));
 const x=await h.api.submit(...st.args,submit),t=(p,a,n,input)=>h.api.transition(...p.args,x.id,action(a,n,input));
 await assert.rejects(h.api.read(...other.args,x.id));await assert.rejects(h.api.read(...foreignSup.args,x.id));await assert.rejects(h.api.audit(...foreignSup.args,x.id));
 await t(tri,'triage',0,{priority:'high'});await assert.rejects(t(tri,'assign',1,{assigneeId:foreign.id}));await assert.rejects(t(tri,'assign',0,{assigneeId:resolver.id}));
 h.rows('memberships').find(r=>r.identityId===resolver.id).active=false;
 await assert.rejects(t(tri,'assign',1,{assigneeId:resolver.id}));h.rows('memberships').find(r=>r.identityId===resolver.id).active=true;
 h.auditFail(true);await assert.rejects(t(tri,'assign',1,{assigneeId:resolver.id}));assert.equal(h.rows('grievances')[0].revision,1);assert.equal(h.rows('grievance_events').length,2);h.auditFail(false);
 await t(tri,'assign',1,{assigneeId:resolver.id});h.rows('memberships').find(r=>r.identityId===resolver.id).active=false;await assert.rejects(t(resolver,'start',2));
 h.rows('enrollments').find(r=>r.identityId===st.id).active=false;await assert.rejects(h.api.submit(...st.args,submit));await assert.rejects(h.api.read(...st.args,x.id));
 h.rows('enrollments').find(r=>r.identityId===st.id).active=true;h.deptOff(I(3));await assert.rejects(h.api.read(...st.args,x.id));
 h.schoolOff(I(1));await assert.rejects(h.api.list(...tri.args));
});
test('overdue escalation and reopen use deterministic server clock; corrupt receipts deny',async()=>{
 const h=harness(),st=h.person(30,I(1),'Student'),sup=h.person(31,I(1),'Supervisor');
 const x=await h.api.submit(...st.args,submit),t=(p,a,n,input)=>h.api.transition(...p.args,x.id,action(a,n,input));
 await assert.rejects(t(sup,'escalate',0,{note:'Too soon'}));h.advance(72*3600000);assert.equal((await t(sup,'escalate',0,{note:'Overdue'})).slaState,'escalated');
 await t(sup,'triage',1,{priority:'high'});await t(sup,'reject',2,{note:'Decision'});const reopened=await t(st,'reopen',3,{note:'New information'});assert.equal(reopened.dueAt.valueOf(),base+96*3600000);assert.equal(reopened.slaState,'on_track');
 h.rows('pending')[0].activationReceipt.enrollmentId=I(777);await assert.rejects(h.api.submit(...st.args,submit));
});
