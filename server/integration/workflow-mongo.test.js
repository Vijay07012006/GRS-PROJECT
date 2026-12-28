const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const mongoose=require('mongoose');
const Admin=require('../model/Admin');
const Student=require('../model/student');
const College=require('../model/collage');
const Membership=require('../model/WorkflowMembership');
const Case=require('../model/WorkflowCase');
const Unit=require('../model/InstitutionUnit'),InstitutionEvent=require('../model/InstitutionEvent');
const Owner=require('../model/InstitutionOwner'),Invite=require('../model/StaffInvitation'),MembershipEvent=require('../model/MembershipEvent');
const ProvisionEvent=require('../model/IdentityProvisionEvent');
const Recovery=require('../model/StaffRecovery'),RecoveryEvent=require('../model/RecoveryEvent');
const MfaChallenge=require('../model/StaffMfaChallenge'),MfaEvent=require('../model/StaffMfaEvent');
const StudentSecurityEvent=require('../model/StudentSecurityEvent');
const InstitutionSlaPolicy=require('../model/InstitutionSlaPolicy');
const CaseEvidence=require('../model/CaseEvidence');
const RateLimitBucket=require('../model/RateLimitBucket');
const StudentMfaChallenge=require('../model/StudentMfaChallenge'),StudentMfaEvent=require('../model/StudentMfaEvent');
const StudentRecovery=require('../model/StudentRecovery'),StudentRecoveryEvent=require('../model/StudentRecoveryEvent');
const {createSlaPolicyService}=require('../institution/sla-policy-service'),{createSlaPolicyRepository}=require('../institution/sla-policy-repository');
const {createStudentEnrollmentService}=require('../identity/student-enrollment-service'),{createStudentEnrollmentRepository}=require('../identity/student-enrollment-repository');
const {createHash}=require('node:crypto');
const {totp,decryptSecret,encodeBase32}=require('../identity/mfa-crypto');
const {createStudentRecoveryService}=require('../identity/student-recovery-service'),{createStudentRecoveryRepository}=require('../identity/student-recovery-repository');
const {createRecoveryService}=require('../identity/recovery-service'),{createRecoveryRepository}=require('../identity/recovery-repository');
const {createIdentityService}=require('../identity/service'),{createIdentityRepository}=require('../identity/repository'),{runOperator}=require('../identity/operator');
const {createMembershipService}=require('../institution/membership-service'),{createMembershipRepository}=require('../institution/membership-repository');
const {createInstitutionService}=require('../institution/service'),{createInstitutionRepository}=require('../institution/repository');
const {makeService}=require('../workflow/service');
const {createRepository}=require('../workflow/repository');
const id=()=>String(new mongoose.Types.ObjectId());
const auth=(id,role)=>({id,role,sessionVersion:0});
// Deliberately fixed loopback host, test-only port, exact replica set and
// random namespace. Never consumes a project MONGO_URI or production credential.
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
test('isolated real replica-set workflow, scope, revision and revocation',async()=>{
 const name='grs_test_'+randomBytes(12).toString('hex');
 const marker=randomBytes(16).toString('hex');
 let owned=false;
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  const hello=await mongoose.connection.db.admin().command({hello:1});
  assert.equal(hello.setName,'grsrs');
  assert.equal(mongoose.connection.name,name);
  const existing=await mongoose.connection.db.listCollections().toArray();
  assert.equal(existing.length,0,'Random isolated DB must be empty');
  await mongoose.connection.db.createCollection('grs_test_owner');
  await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});
  owned=true;
  for(const model of [Admin,Student,College,Membership,Case,Unit,InstitutionEvent,Owner,Invite,MembershipEvent,ProvisionEvent,Recovery,RecoveryEvent,MfaChallenge,MfaEvent,StudentSecurityEvent,InstitutionSlaPolicy,CaseEvidence,StudentRecovery,StudentRecoveryEvent,StudentMfaChallenge,StudentMfaEvent,RateLimitBucket]){await model.createCollection();await model.createIndexes();}
  // Two independent instances using the real Mongo counter store must share
  // one normalized source budget; no raw client source or secret is persisted.
  const {MongoRateLimitStore,assertRateLimitIndexes}=require('../middleware/mongoRateLimitStore');
  const rateSecret=randomBytes(32).toString('hex'),fixedRateTime=Date.now(),source='2001:db8::/56';
  const storeFor=scope=>{const store=new MongoRateLimitStore({scope,secret:rateSecret,clock:()=>fixedRateTime});store.init({windowMs:60000,limit:8});return store;};
  const limiterA=storeFor('auth'),limiterB=storeFor('auth'),apiLimiter=storeFor('api');
  const rateResults=await Promise.all(Array.from({length:12},(_,i)=>(i%2?limiterA:limiterB).increment(source)));
  assert.equal(rateResults.filter(r=>r.totalHits<=8).length,8);assert.equal(rateResults.filter(r=>r.totalHits===9).length,4);
  assert.equal((await apiLimiter.increment(source)).totalHits,1);assert.equal(await RateLimitBucket.countDocuments(),2);
  const buckets=await RateLimitBucket.find().lean();assert(buckets.every(b=>/^[a-f0-9]{64}$/.test(b.keyHash)&&!JSON.stringify(b).includes(source)&&!JSON.stringify(b).includes(rateSecret)));
  await assertRateLimitIndexes();
  const {createDailyProbeReservation}=require('../notifications/hosted-email-probe');
  const probeA=createDailyProbeReservation({signingSecret:rateSecret,clock:()=>fixedRateTime});
  const probeB=createDailyProbeReservation({signingSecret:rateSecret,clock:()=>fixedRateTime});
  const probeRace=await Promise.all(Array.from({length:12},(_,i)=>(i%2?probeA:probeB)()));
  assert.equal(probeRace.filter(Boolean).length,3,'Three shared daily sandbox attempts across processes');
  assert.equal(await RateLimitBucket.countDocuments(),3);
  // Actual independent HTTP middleware shares budget and returns 429 rather
  // than fallback. Fixed injected clock avoids wall-clock boundary flakiness.
  const express=require('express'),{rateLimit}=require('express-rate-limit');
  const makeRateApp=()=>{const app=express();app.use(rateLimit({windowMs:60000,limit:8,store:storeFor('auth'),passOnStoreError:false,standardHeaders:true,legacyHeaders:false}));app.get('/limited',(_q,r)=>r.sendStatus(200));return app.listen(0,'127.0.0.1');};
  const rateA=makeRateApp(),rateB=makeRateApp();
  try{
   await Promise.all([rateA,rateB].map(server=>new Promise(resolve=>server.once('listening',resolve))));
   const requests=await Promise.all(Array.from({length:10},(_,i)=>fetch('http://127.0.0.1:'+(i%2?rateA:rateB).address().port+'/limited')));
   assert.equal(requests.filter(r=>r.status===200).length,8);assert.equal(requests.filter(r=>r.status===429).length,2);
  }finally{await Promise.all([rateA,rateB].map(server=>new Promise(r=>server.close(r))));}
  const org=id(),otherOrg=id(),owner=id(),otherStudent=id(),unverified=id(),triage=id(),resolver=id(),supervisor=id(),auditor=id(),otherResolver=id(),institutionAdmin=id();
  await College.insertMany([{_id:org,name:'Synthetic A',code:'S-A'},{_id:otherOrg,name:'Synthetic B',code:'S-B'}]);
  const baseCampus=id(),baseDept=id(),otherCampus=id(),otherDept=id();
  await Unit.insertMany([{_id:baseCampus,institutionId:org,kind:'campus',code:'BASE',name:'Synthetic base campus'},{_id:baseDept,institutionId:org,kind:'department',code:'CORE',name:'Synthetic core',parentCampusId:baseCampus},{_id:otherCampus,institutionId:otherOrg,kind:'campus',code:'BASE',name:'Other synthetic campus'},{_id:otherDept,institutionId:otherOrg,kind:'department',code:'CORE',name:'Other synthetic dept',parentCampusId:otherCampus}]);
  const student=(sid,oid,verified=true)=>({_id:sid,collageId:oid,departmentId:oid===org?baseDept:otherDept,verifiedEnrollmentAt:verified?new Date():null,name:'Synthetic student',email:sid+'@example.invalid',loginKey:sid+'@example.invalid',password:randomBytes(32).toString('hex')});
  await Student.insertMany([student(owner,org),student(otherStudent,otherOrg),student(unverified,org,false)]);
  const memberships=[[triage,'Triage',org],[resolver,'Resolver',org],[supervisor,'Supervisor',org],[auditor,'Auditor',org],[otherResolver,'Resolver',otherOrg],[institutionAdmin,'InstitutionAdmin',org]];
  await Admin.insertMany(memberships.map(([id])=>({_id:id,email:id+'@example.invalid',loginKey:id+'@example.invalid',password:randomBytes(32).toString('hex')})));
  await Membership.insertMany(memberships.map(([adminId,role,institutionId])=>({adminId,role,institutionId,active:true,verifiedAt:new Date()})));
  const service=makeService(createRepository());
  const studentAuth=auth(owner,'Student'),triageAuth=auth(triage,'Admin'),resolverAuth=auth(resolver,'Admin'),supervisorAuth=auth(supervisor,'Admin'),auditorAuth=auth(auditor,'Admin');
  const body={title:'Synthetic issue',description:'Synthetic details',category:'technology'};
  await assert.rejects(service.create(auth(unverified,'Student'),org,body),/FORBIDDEN/);
  await assert.rejects(service.create(studentAuth,otherOrg,body),/FORBIDDEN/);
  const c=await service.create(studentAuth,org,body);
  assert.equal(c.slaState,'on_track');assert.equal(c.notificationPreview.delivery,'preview_only_not_sent');
  assert.equal(c.department.id,baseDept);assert.equal(c.department.code,'CORE');
  await assert.rejects(service.create(studentAuth,org,{...body,departmentId:otherDept}),/INVALID_INPUT/);
  assert.deepEqual((await service.departments(studentAuth,org,{})).items,[{id:baseDept,code:'CORE',name:'Synthetic core',active:true}]);
  await assert.rejects(service.departments(auditorAuth,org,{}),/FORBIDDEN/);
  const cross=await service.create(auth(otherStudent,'Student'),otherOrg,{...body,title:'Synthetic issue'});assert.equal(cross.department.id,otherDept);
  const found=await service.list(studentAuth,org,{q:'Synthetic issue',department:baseDept});assert.equal(found.items.length,1);assert.equal(found.items[0].id,c.id);
  assert.equal((await service.list(studentAuth,org,{q:cross.id})).items.length,0);assert.equal((await service.list(supervisorAuth,org,{department:otherDept})).items.length,0);
  const now=new Date();const historical=await Case.create({institutionId:org,studentId:owner,title:'Historical fixture',description:'Synthetic unlinked record',category:'other',priority:'normal',state:'submitted',slaStartedAt:now,dueAt:new Date(now.valueOf()+10000),revision:0,events:[{kind:'submitted',actorId:owner,actorRole:'Student',to:'submitted',revision:0,at:now}]});
  const historicalRows=await service.list(studentAuth,org,{department:'unlinked'});assert.equal(historicalRows.items[0].id,String(historical._id));assert.equal(historicalRows.items[0].department,null);assert.equal((await service.list(studentAuth,org,{q:String(historical._id)})).items.length,1);
  await assert.rejects(service.listAudit(auditorAuth,org,{q:'Synthetic issue'}),/INVALID_INPUT/);
  const firstPage=await service.list(studentAuth,org,{limit:'1'});assert(firstPage.nextCursor);const secondPage=await service.list(studentAuth,org,{limit:'1',before:firstPage.nextCursor});assert.notEqual(firstPage.items[0].id,secondPage.items[0].id);

  assert.deepEqual((await service.contexts(studentAuth)).items,[{institutionId:org,name:'Synthetic A',role:'Student'}]);
  const options=(await service.resolverOptions(triageAuth,org)).items;
  assert.deepEqual(options.map(x=>x.id),[resolver]);
  await assert.rejects(service.resolverOptions(studentAuth,org),/FORBIDDEN/);
  const overdue=await service.create(studentAuth,org,{...body,title:'Synthetic overdue case'});
  assert.equal(c.slaPolicyVersion,0);assert.equal(c.slaTargetHours,72);
  const slaAdmin=auth(institutionAdmin,'Admin'),slaPolicy=createSlaPolicyService(createSlaPolicyRepository(createRepository()));const custom={low:96,normal:36,high:12,urgent:4};
  assert.equal((await slaPolicy.current(slaAdmin,org)).version,0);await assert.rejects(slaPolicy.publish(supervisorAuth,org,{expectedVersion:0,hours:custom}),/FORBIDDEN/);await assert.rejects(slaPolicy.publish(slaAdmin,otherOrg,{expectedVersion:0,hours:custom}),/FORBIDDEN/);
  const filedPolicy=await slaPolicy.publish(slaAdmin,org,{expectedVersion:0,hours:custom});assert.equal(filedPolicy.version,1);assert.equal(filedPolicy.actorId,undefined);
  const customCase=await service.create(studentAuth,org,{...body,title:'Synthetic custom SLA case'});assert.equal(customCase.slaPolicyVersion,1);assert.equal(customCase.slaTargetHours,36);
  const concurrent=await Promise.allSettled([slaPolicy.publish(slaAdmin,org,{expectedVersion:1,hours:{...custom,urgent:3}}),slaPolicy.publish(slaAdmin,org,{expectedVersion:1,hours:{...custom,urgent:2}})]);assert.equal(concurrent.filter(x=>x.status==='fulfilled').length,1);assert.equal((await slaPolicy.current(slaAdmin,org)).version,2);
  assert.equal((await service.read(studentAuth,org,c.id)).slaPolicyVersion,0);assert.equal((await service.read(studentAuth,org,customCase.id)).slaPolicyVersion,1);
  const urgentCase=await service.transition(triageAuth,org,customCase.id,{action:'triage',expectedRevision:0,input:{priority:'urgent'}});assert.equal(urgentCase.slaTargetHours,4);const customStored=await Case.findById(customCase.id).lean();assert.equal(customStored.dueAt.valueOf()-customStored.slaStartedAt.valueOf(),4*60*60*1000);
  const hist=await slaPolicy.history(auditorAuth,org,{limit:'1'});assert.equal(hist.items[0].version,2);assert.equal(hist.items[0].actorId,undefined);assert.equal((await slaPolicy.history(auditorAuth,org,{before:hist.nextCursor})).items[0].version,1);

  const evidenceCase=await service.create(studentAuth,org,{...body,title:'Synthetic evidence case'});
  const attachment={expectedRevision:0,filename:'fixture.txt',text:'Synthetic evidence only'};
  const evidenceRace=await Promise.allSettled([service.addEvidence(studentAuth,org,evidenceCase.id,attachment),service.addEvidence(studentAuth,org,evidenceCase.id,attachment)]);
  assert.equal(evidenceRace.filter(x=>x.status==='fulfilled').length,1);
  const evidenceList=await service.listEvidence(studentAuth,org,evidenceCase.id);assert.equal(evidenceList.items.length,1);
  assert.equal(evidenceList.items[0].text,undefined);assert.equal(evidenceList.items[0].uploaderId,undefined);
  const evidenceId=evidenceList.items[0].id;
  assert.deepEqual(await service.downloadEvidence(studentAuth,org,evidenceCase.id,evidenceId),{filename:attachment.filename,text:attachment.text});
  await assert.rejects(service.downloadEvidence(auditorAuth,org,evidenceCase.id,evidenceId),/FORBIDDEN/);
  await assert.rejects(service.downloadEvidence(auth(institutionAdmin,'Admin'),org,evidenceCase.id,evidenceId),/FORBIDDEN/);
  await assert.rejects(service.downloadEvidence(auth(otherStudent,'Student'),otherOrg,evidenceCase.id,evidenceId),/NOT_FOUND/);
  await assert.rejects(service.downloadEvidence(studentAuth,org,c.id,evidenceId),/NOT_FOUND/);
  await assert.rejects(service.addEvidence(triageAuth,org,evidenceCase.id,{...attachment,expectedRevision:1}),/FORBIDDEN/);
  const evidenceAudit=await service.audit(auditorAuth,org,evidenceCase.id);
  assert.equal(evidenceAudit.events[1].kind,'evidence_added');assert.equal(evidenceAudit.events[1].filename,undefined);
  for(let r=1;r<5;r++)await service.addEvidence(studentAuth,org,evidenceCase.id,{...attachment,expectedRevision:r});
  await assert.rejects(service.addEvidence(studentAuth,org,evidenceCase.id,{...attachment,expectedRevision:5}),/EVIDENCE_LIMIT/);
  await service.transition(triageAuth,org,evidenceCase.id,{action:'triage',expectedRevision:5,input:{priority:'normal'}});
  await service.transition(triageAuth,org,evidenceCase.id,{action:'assign',expectedRevision:6,input:{assigneeId:resolver}});
  await assert.rejects(service.listEvidence(triageAuth,org,evidenceCase.id),/NOT_FOUND/);
  assert.equal((await service.listEvidence(resolverAuth,org,evidenceCase.id)).items.length,5);
  assert.equal(await CaseEvidence.countDocuments({caseId:evidenceCase.id}),5);
  await Case.updateOne({_id:overdue.id,institutionId:org},{$set:{dueAt:new Date(Date.now()-60000)}});
  const escalated=await service.transition(supervisorAuth,org,overdue.id,{action:'escalate',expectedRevision:0,input:{note:'Synthetic escalation'}});
  assert.equal(escalated.slaState,'escalated');
  await assert.rejects(service.transition(supervisorAuth,org,overdue.id,{action:'escalate',expectedRevision:1,input:{note:'Duplicate'}}),/INVALID_TRANSITION/);
  await assert.rejects(service.read(auth(otherStudent,'Student'),otherOrg,c.id),/NOT_FOUND/);
  await assert.rejects(service.list(auth(institutionAdmin,'Admin'),org,{}),/FORBIDDEN/);
  const transition=(a,action,expectedRevision,input)=>service.transition(a,org,c.id,{action,expectedRevision,input});
  await transition(triageAuth,'triage',0,{priority:'high'});
  const oldPolicyCase=await Case.findById(c.id).lean();assert.equal(oldPolicyCase.slaPolicyVersion,0);assert.equal(oldPolicyCase.dueAt.valueOf()-oldPolicyCase.slaStartedAt.valueOf(),24*60*60*1000);

  await assert.rejects(transition(triageAuth,'assign',1,{assigneeId:otherResolver}),/INVALID_ASSIGNEE/);
  await transition(triageAuth,'assign',1,{assigneeId:resolver});
  assert.equal((await service.list(resolverAuth,org,{department:baseDept,priority:'high'})).items[0].id,c.id);
  const supReport=await service.report(supervisorAuth,org,{days:'7'});
  assert.equal(supReport.total,await Case.countDocuments({institutionId:org}));assert.equal(supReport.basis,'created_in_window_current_scope');
  assert.equal(supReport.states.reduce((sum,x)=>sum+x.count,0),supReport.total);
  assert.equal(supReport.sla.escalated,1);
  const myReport=await service.report(studentAuth,org,{days:'7'});assert.equal(myReport.total,supReport.total);
  const resolverReport=await service.report(resolverAuth,org,{days:'7'});assert.equal(resolverReport.total,2);
  assert.equal((await service.report(triageAuth,org,{days:'7'})).total,await Case.countDocuments({institutionId:org,state:{$in:['submitted','triaged','reopened']}}));
  const auditReport=await service.report(auditorAuth,org,{days:'7'});assert.equal(auditReport.total,supReport.total);assert.equal(auditReport.sla,undefined);assert(!JSON.stringify(auditReport).includes(owner));assert(!JSON.stringify(auditReport).includes('Synthetic issue'));
  assert.equal((await service.report(auth(otherStudent,'Student'),otherOrg,{days:'7'})).total,1);
  await assert.rejects(service.report(studentAuth,otherOrg,{days:'7'}),/FORBIDDEN/);
  await assert.rejects(service.report(auth(institutionAdmin,'Admin'),org,{days:'7'}),/FORBIDDEN/);
  await assert.rejects(service.report(supervisorAuth,org,{days:'999'}),/INVALID_INPUT/);
  await Case.collection.updateOne({_id:historical._id},{$set:{createdAt:new Date(Date.now()-9*86400000)}});
  assert.equal((await service.report(supervisorAuth,org,{days:'7'})).total,supReport.total-1);
  assert.equal((await service.report(supervisorAuth,org,{days:'30'})).total,supReport.total);


  // Both callers use revision 2. A transaction retry must re-read the revision.
  const racing=await Promise.allSettled([transition(resolverAuth,'start',2,{}),transition(resolverAuth,'start',2,{})]);
  assert.equal(racing.filter(x=>x.status==='fulfilled').length,1);
  assert.equal((await service.read(resolverAuth,org,c.id)).revision,3);
  await transition(resolverAuth,'propose_resolution',3,{note:'Synthetic resolution'});
  // Same actor changes staff role, but may not approve their own proposal.
  await Membership.updateOne({institutionId:org,adminId:resolver},{$set:{role:'Supervisor'}});
  await assert.rejects(transition(resolverAuth,'approve_resolution',4,{note:'Self-approval'}),/FORBIDDEN/);
  await Membership.updateOne({institutionId:org,adminId:resolver},{$set:{role:'Resolver'}});
  await transition(supervisorAuth,'approve_resolution',4,{note:'Synthetic approval'});
  assert.equal((await service.list(triageAuth,org,{state:'resolved'})).items.length,0);assert.equal((await service.list(supervisorAuth,org,{state:'resolved',department:baseDept})).items[0].id,c.id);

  const feedback=await transition(studentAuth,'submit_feedback',5,{rating:4,note:'Synthetic feedback'});assert.equal(feedback.feedback.rating,4);
  assert.equal((await service.read(resolverAuth,org,c.id)).feedback,undefined);
  const auditList=await service.listAudit(auditorAuth,org,{limit:'10'});assert(auditList.items.some(x=>x.id===c.id));assert(auditList.items.every(x=>x.title===undefined));
  const audit=await service.audit(auditorAuth,org,c.id);
  assert.equal(audit.events.length,7);assert(audit.events.every(x=>x.note===undefined&&x.actorId===undefined));
  await Membership.updateOne({institutionId:org,adminId:resolver},{$set:{active:false}});
  await assert.rejects(service.read(resolverAuth,org,c.id),/FORBIDDEN/);
  await assert.rejects(service.downloadEvidence(resolverAuth,org,evidenceCase.id,evidenceId),/FORBIDDEN/);
  await assert.rejects(service.report(resolverAuth,org,{}),/FORBIDDEN/);
  await transition(studentAuth,'reopen',6,{note:'Synthetic follow-up'});
  await transition(triageAuth,'triage',7,{priority:'normal'});
  await assert.rejects(transition(triageAuth,'assign',8,{assigneeId:resolver}),/INVALID_ASSIGNEE/);
  const row=await Case.findOne({_id:c.id,institutionId:org}).lean();assert.equal(row.revision,8);assert.equal(row.events.length,9);
  // Administrative writes and redacted audit use the same verified tenant and transaction fence.
  const control=createInstitutionService(createInstitutionRepository()),ownerAuth=auth(institutionAdmin,'Admin');
  const campusBody={kind:'campus',code:'NORTH',name:'Synthetic North',parentCampusId:null};
  await assert.rejects(control.create(supervisorAuth,org,campusBody),/FORBIDDEN/);
  const campus=await control.create(ownerAuth,org,campusBody);
  await assert.rejects(control.create(ownerAuth,org,campusBody),/CONFLICT/);
  await assert.rejects(control.units(ownerAuth,otherOrg,{}),/FORBIDDEN/);
  const dept=await control.create(ownerAuth,org,{kind:'department',code:'IT',name:'Synthetic IT',parentCampusId:campus.id});
  await assert.rejects(control.change(ownerAuth,org,campus.id,{action:'archive',expectedRevision:0}),/ACTIVE_DEPARTMENTS/);
  const races=await Promise.allSettled(['IT Services','Computing'].map(name=>control.change(ownerAuth,org,dept.id,{action:'rename',expectedRevision:0,name})));
  assert.equal(races.filter(r=>r.status==='fulfilled').length,1);
  await control.change(ownerAuth,org,dept.id,{action:'archive',expectedRevision:1});
  await control.change(ownerAuth,org,campus.id,{action:'archive',expectedRevision:0});
  await assert.rejects(control.create(ownerAuth,org,{kind:'department',code:'CS',name:'Synthetic CS',parentCampusId:campus.id}),/INVALID_PARENT/);
  const history=await control.events(auditorAuth,org,{});assert.equal(history.items.length,5);assert(history.items.every(x=>x.actorId===undefined));
  const directory=await control.memberships(ownerAuth,org,{});assert.equal(directory.items.length,5);assert(directory.items.every(x=>x.password===undefined&&x.email===undefined));
  const actual=await InstitutionEvent.find({institutionId:org}).lean();assert(actual.every(x=>String(x.actorId)===institutionAdmin));
  // Exercise the actual app, same-origin gate, cookie and router against the real DB.
  const savedEnv={...process.env};let httpServer;
  try{
   Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});
   const {signSession}=require('../middleware/auth');
   httpServer=require('../index').listen(0,'127.0.0.1');await new Promise(r=>httpServer.once('listening',r));
   const base='http://127.0.0.1:'+httpServer.address().port+'/api/v2/institutions/';
   const cookie=(account,role)=>'grs_dev_session='+signSession({_id:account,sessionVersion:0},role);
   const req=(tenant,path,account,role,options={})=>fetch(base+tenant+'/administration'+path,{...options,headers:{...(account?{Cookie:cookie(account,role)}:{}),...options.headers}});
   assert.equal((await req(org,'/units')).status,401);
   assert.equal((await req(org,'/units',owner,'Student')).status,403);
   assert.equal((await req(otherOrg,'/units',institutionAdmin,'Admin')).status,403);
   assert.equal((await req(org,'/units',institutionAdmin,'Admin',{method:'POST',headers:{Origin:'https://hostile.example.invalid','Content-Type':'application/json'},body:JSON.stringify(campusBody)})).status,403);
   const listed=await req(org,'/units',institutionAdmin,'Admin');assert.equal(listed.status,200);assert.equal((await listed.json()).items.length,4);
   const redactedAudit=await req(org,'/events',auditor,'Admin');assert.equal(redactedAudit.status,200);assert.equal((await redactedAudit.json()).items.length,5);
   assert.equal((await req(org,'/memberships',auditor,'Admin')).status,403);
   const slaUrl='http://127.0.0.1:'+httpServer.address().port+'/api/v2/institutions/'+org+'/sla-policy';
   const currentSla=await fetch(slaUrl+'/current',{headers:{Cookie:cookie(institutionAdmin,'Admin')}});assert.equal(currentSla.status,200);assert.equal((await currentSla.json()).version,2);
   assert.equal((await fetch(slaUrl+'/current',{headers:{Cookie:cookie(owner,'Student')}})).status,403);
   const redactedSla=await fetch(slaUrl+'/history',{headers:{Cookie:cookie(auditor,'Admin')}});assert.equal(redactedSla.status,200);assert((await redactedSla.json()).items.every(x=>x.actorId===undefined));

   const post=await req(org,'/units',institutionAdmin,'Admin',{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify({...campusBody,code:'SOUTH'})});assert.equal(post.status,201);
  }finally{if(httpServer)await new Promise(r=>httpServer.close(r));for(const k of Object.keys(process.env))if(!(k in savedEnv))delete process.env[k];Object.assign(process.env,savedEnv);}

  // A department with active verified students cannot be archived.
  await assert.rejects(control.change(ownerAuth,org,baseDept,{action:'archive',expectedRevision:0}),/ACTIVE_ENROLLMENTS/);
  // Governance requires both a verified InstitutionAdmin membership and the
  // separately bootstrapped owner grant. Only pre-provisioned test identities are used.
  const staffA=id(),staffB=id(),ordinaryAdmin=id();
  await Admin.insertMany([staffA,staffB,ordinaryAdmin].map(id=>({_id:id,email:id+'@example.invalid',loginKey:id+'@example.invalid',password:randomBytes(32).toString('hex')})));
  await Membership.create({institutionId:org,adminId:ordinaryAdmin,role:'InstitutionAdmin',active:true,verifiedAt:new Date()});
  await Owner.create({institutionId:org,adminId:institutionAdmin,active:true,verifiedAt:new Date()});
  const governance=createMembershipService(createMembershipRepository());
  const inviteBody={targetAccountId:staffA,role:'Resolver'};
  await assert.rejects(governance.issue(auth(ordinaryAdmin,'Admin'),org,inviteBody),/FORBIDDEN/);
  await assert.rejects(governance.issue(ownerAuth,otherOrg,inviteBody),/FORBIDDEN/);
  await assert.rejects(governance.issue(ownerAuth,org,{...inviteBody,role:'InstitutionAdmin'}),/INVALID_INPUT/);
  let invited;
  const envBefore={...process.env};let govHttp;
  try{
   Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});
   delete require.cache[require.resolve('../index')];
   const {signSession}=require('../middleware/auth');govHttp=require('../index').listen(0,'127.0.0.1');await new Promise(r=>govHttp.once('listening',r));
   const base='http://127.0.0.1:'+govHttp.address().port+'/api/v2',gov=base+'/institutions/'+org+'/governance';
   const headers=(aid,role='Admin',origin=process.env.FRONTEND_URL)=>({'Content-Type':'application/json',Origin:origin,Cookie:'grs_dev_session='+signSession({_id:aid,sessionVersion:0},role)});
   assert.equal((await fetch(gov+'/capability')).status,401);
   assert.equal((await fetch(gov+'/capability',{headers:headers(ordinaryAdmin)})).status,403);
   assert.equal((await fetch(gov+'/capability',{headers:headers(institutionAdmin)})).status,200);
   assert.equal((await fetch(gov+'/invitations',{method:'POST',headers:headers(institutionAdmin,'Admin','https://hostile.example.invalid'),body:JSON.stringify(inviteBody)})).status,403);
   const issued=await fetch(gov+'/invitations',{method:'POST',headers:headers(institutionAdmin),body:JSON.stringify(inviteBody)});assert.equal(issued.status,201);assert.equal(issued.headers.get('cache-control'),'no-store');invited=await issued.json();
   assert.equal((await fetch(base+'/invitations/accept',{method:'POST',headers:headers(staffB),body:JSON.stringify({token:invited.token})})).status,409);
   const listed=await fetch(gov+'/invitations',{headers:headers(institutionAdmin)});assert.equal(listed.status,200);assert((await listed.json()).items.every(x=>x.token===undefined&&x.tokenHash===undefined));
  }finally{if(govHttp)await new Promise(r=>govHttp.close(r));for(const k of Object.keys(process.env))if(!(k in envBefore))delete process.env[k];Object.assign(process.env,envBefore);}
  assert.match(invited.token,/^[A-Za-z0-9_-]{43}$/);
  const rowInvite=await Invite.findById(invited.id).select('+tokenHash').lean();assert.notEqual(rowInvite.tokenHash,invited.token);assert.match(rowInvite.tokenHash,/^[a-f0-9]{64}$/);assert.equal(rowInvite.token,undefined);
  await assert.rejects(governance.issue(ownerAuth,org,inviteBody),/INVITE_UNAVAILABLE/);
  await assert.rejects(governance.accept(auth(staffB,'Admin'),{token:invited.token}),/INVITE_UNAVAILABLE/);
  const acceptRace=await Promise.allSettled([governance.accept(auth(staffA,'Admin'),{token:invited.token}),governance.accept(auth(staffA,'Admin'),{token:invited.token})]);
  assert.equal(acceptRace.filter(x=>x.status==='fulfilled').length,1);
  assert.equal(await Membership.countDocuments({institutionId:org,adminId:staffA}),1);
  const member=await Membership.findOne({institutionId:org,adminId:staffA}).lean();assert.equal(member.role,'Resolver');
  assert.equal((await service.contexts(auth(staffA,'Admin'))).items[0].role,'Resolver');
  await assert.rejects(governance.accept(auth(staffA,'Admin'),{token:invited.token}),/INVITE_UNAVAILABLE/);
  const ownerMembership=await Membership.findOne({institutionId:org,adminId:institutionAdmin}).lean();await assert.rejects(governance.revokeMembership(ownerAuth,org,String(ownerMembership._id)),/NOT_FOUND/);
  await governance.revokeMembership(ownerAuth,org,String(member._id));assert.deepEqual((await service.contexts(auth(staffA,'Admin'))).items,[]);
  await assert.rejects(governance.issue(ownerAuth,org,inviteBody),/INVITE_UNAVAILABLE/);
  const expired=await governance.issue(ownerAuth,org,{targetAccountId:staffB,role:'Auditor'});
  // Direct fixture-only expiry simulation, not an application route.
  await Invite.collection.updateOne({_id:new mongoose.Types.ObjectId(expired.id)},{$set:{expiresAt:new Date(0)}});
  await assert.rejects(governance.accept(auth(staffB,'Admin'),{token:expired.token}),/INVITE_UNAVAILABLE/);
  const replacement=await governance.issue(ownerAuth,org,{targetAccountId:staffB,role:'Auditor'});await governance.revokeInvite(ownerAuth,org,replacement.id);await assert.rejects(governance.accept(auth(staffB,'Admin'),{token:replacement.token}),/INVITE_UNAVAILABLE/);
  const ownerRevoked=await governance.issue(ownerAuth,org,{targetAccountId:staffB,role:'Auditor'});
  await Owner.updateOne({institutionId:org},{$set:{active:false}});await assert.rejects(governance.accept(auth(staffB,'Admin'),{token:ownerRevoked.token}),/INVITE_UNAVAILABLE/);
  const governanceAudit=await governance.events(auditorAuth,org,{});assert(governanceAudit.items.every(x=>x.actorId===undefined&&x.targetAdminId===undefined&&x.tokenHash===undefined));assert(governanceAudit.items.some(x=>x.kind==='membership_revoked'));
  // Initial-owner and managed login provisioning exercise the real operator
  // guard, marked isolated DB, canonical unique index and transactional audit.
  const provision=createIdentityService(createIdentityRepository());
  const op=(mode,input)=>runOperator({config:{mode,name,marker},connection:mongoose.connection,service:provision,input});
  const createdOrg=await op('create-institution',{name:'Synthetic operator institution',code:'OP-SYNTH'});
  assert.equal(createdOrg.status,'created');assert.equal((await op('create-institution',{name:'Synthetic operator institution',code:'OP-SYNTH'})).status,'already_exists');
  const password=randomBytes(24).toString('base64url');
  const managed=await op('provision-staff',{email:'Managed.Owner@EXAMPLE.INVALID',password});assert.equal(managed.status,'created');
  const storedManaged=await Admin.findById(managed.accountId).lean();assert.equal(storedManaged.loginKey,'managed.owner@example.invalid');assert.notEqual(storedManaged.password,password);
  assert.equal((await op('provision-staff',{email:'managed.owner@example.invalid',password:randomBytes(24).toString('base64url')})).status,'already_exists');assert.equal((await Admin.findById(managed.accountId).lean()).password,storedManaged.password);
  const g=await op('bootstrap-owner',{institutionId:createdOrg.institutionId,accountId:managed.accountId});assert.equal(g.status,'created');assert.equal((await op('bootstrap-owner',{institutionId:createdOrg.institutionId,accountId:managed.accountId})).status,'already_exists');
  const otherManaged=await op('provision-staff',{email:'secondary@example.invalid',password:randomBytes(24).toString('base64url')});await assert.rejects(op('bootstrap-owner',{institutionId:createdOrg.institutionId,accountId:otherManaged.accountId}),/OWNER_EXISTS/);
  await Admin.create({email:'Legacy.Collision@EXAMPLE.INVALID',password:randomBytes(32).toString('hex')});await assert.rejects(op('provision-staff',{email:'legacy.collision@example.invalid',password:randomBytes(24).toString('base64url')}),/LEGACY_IDENTITY_CONFLICT/);
  assert.equal(await ProvisionEvent.countDocuments(),4);assert.equal((await service.contexts(auth(managed.accountId,'Admin'))).items[0].role,'InstitutionAdmin');
  const loginEnv={...process.env};let loginHttp;
  try{
   Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});delete require.cache[require.resolve('../index')];loginHttp=require('../index').listen(0,'127.0.0.1');await new Promise(r=>loginHttp.once('listening',r));
   const endpoint='http://127.0.0.1:'+loginHttp.address().port+'/api/admin/login';const login=(email,password)=>fetch(endpoint,{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify({email,password})});
   const ok=await login('MANAGED.OWNER@Example.Invalid',password);assert.equal(ok.status,200);assert(ok.headers.get('set-cookie').includes('HttpOnly'));assert.equal((await ok.json()).id,managed.accountId);
   const bad=await login('managed.owner@example.invalid',randomBytes(24).toString('base64url'));assert.equal(bad.status,401);
   const recovery=createRecoveryService(createRecoveryRepository());const recoveryOp=(mode,input)=>runOperator({config:{mode,name,marker},connection:mongoose.connection,service:{issueRecovery:recovery.issue,revokeRecovery:recovery.revoke},input});
   const revoked=await recoveryOp('issue-recovery',{accountId:managed.accountId});await recoveryOp('revoke-recovery',{accountId:managed.accountId,requestId:revoked.requestId});await assert.rejects(recovery.reset({email:'managed.owner@example.invalid',token:revoked.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   const expired=await recoveryOp('issue-recovery',{accountId:managed.accountId});await Recovery.collection.updateOne({_id:new mongoose.Types.ObjectId(expired.requestId)},{$set:{expiresAt:new Date(0)}});await assert.rejects(recovery.reset({email:'managed.owner@example.invalid',token:expired.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   const resetRequest=await recoveryOp('issue-recovery',{accountId:managed.accountId});const tokenRecord=await Recovery.findById(resetRequest.requestId).select('+tokenHash').lean();assert.notEqual(tokenRecord.tokenHash,resetRequest.token);assert.equal(tokenRecord.token,undefined);
   const nextPassword=randomBytes(24).toString('base64url'),base='http://127.0.0.1:'+loginHttp.address().port;
   const reset=(origin,email)=>fetch(base+'/api/v2/recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email,token:resetRequest.token,newPassword:nextPassword})});
   assert.equal((await reset('https://hostile.example.invalid','managed.owner@example.invalid')).status,403);
   assert.equal((await reset(process.env.FRONTEND_URL,'secondary@example.invalid')).status,409);
   const racingReset=await Promise.all([reset(process.env.FRONTEND_URL,'managed.owner@example.invalid'),reset(process.env.FRONTEND_URL,'managed.owner@example.invalid')]);assert.equal(racingReset.filter(r=>r.status===200).length,1);assert.equal(racingReset.filter(r=>r.status===409).length,1);
   const success=racingReset.find(r=>r.status===200);assert.deepEqual(await success.json(),{status:'password_updated_sign_in_required'});assert.match(success.headers.get('set-cookie'),/Expires=Thu, 01 Jan 1970/);
   const staleCookie=ok.headers.get('set-cookie').split(';')[0];assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:staleCookie}})).status,401);
   const updatedAccount=await Admin.findById(managed.accountId).lean();assert.equal(updatedAccount.sessionVersion,storedManaged.sessionVersion+1);assert.notEqual(updatedAccount.password,nextPassword);
   assert.equal((await login('managed.owner@example.invalid',password)).status,401);assert.equal((await login('managed.owner@example.invalid',nextPassword)).status,200);
   const recoveryAudit=await RecoveryEvent.find({accountId:managed.accountId}).lean();assert.equal(recoveryAudit.filter(x=>x.kind==='consumed').length,1);assert(recoveryAudit.every(x=>x.password===undefined&&x.tokenHash===undefined));

  }finally{if(loginHttp)await new Promise(r=>loginHttp.close(r));for(const k of Object.keys(process.env))if(!(k in loginEnv))delete process.env[k];Object.assign(process.env,loginEnv);}
  // Actual mandatory-MFA HTTP flow on a separately provisioned synthetic account.
  const mfaPassword=randomBytes(24).toString('base64url'),mfaEmail='mfa-staff@example.invalid',mfaStaff=await op('provision-staff',{email:mfaEmail,password:mfaPassword});
  const key=randomBytes(32),mfaEnv={...process.env};let mfaHttp;
  try{
   Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_REQUIRE_STAFF_MFA:'true',GRS_MFA_ENCRYPTION_KEY:key.toString('base64url'),JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});delete require.cache[require.resolve('../index')];mfaHttp=require('../index').listen(0,'127.0.0.1');await new Promise(r=>mfaHttp.once('listening',r));
   const {signSession}=require('../middleware/auth'),base='http://127.0.0.1:'+mfaHttp.address().port;
   const post=(path,body)=>fetch(base+path,{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify(body)});
   const signIn=p=>post('/api/admin/login',{email:mfaEmail,password:p});const confirm=(challenge,code)=>post('/api/v2/mfa/confirm',{challenge,code});
   const preMfa='grs_dev_session='+signSession({_id:mfaStaff.accountId,sessionVersion:0},'Admin');assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:preMfa}})).status,401);
   const initial=await signIn(mfaPassword);assert.equal(initial.status,202);assert.match(initial.headers.get('set-cookie'),/Expires=Thu, 01 Jan 1970/);const enrollment=await initial.json();assert.equal(enrollment.enrollmentRequired,true);assert.match(enrollment.setupKey,/^[A-Z2-7]{32}$/);
   const tokenHash=createHash('sha256').update(enrollment.challenge).digest('hex'),challengeDoc=await MfaChallenge.findOne({tokenHash}).select('+enrollmentCipher +tokenHash').lean();const secret=decryptSecret(challengeDoc.enrollmentCipher,key,mfaStaff.accountId);assert.equal(encodeBase32(secret),enrollment.setupKey);assert.equal(challengeDoc.challenge,undefined);
   const initialStep=Math.floor(Date.now()/30000),firstCode=totp(secret,initialStep);const competing=await Promise.all([confirm(enrollment.challenge,firstCode),confirm(enrollment.challenge,firstCode)]);assert.equal(competing.filter(r=>r.status===200).length,1);assert.equal(competing.filter(r=>r.status===401).length,1);
   const cookie=competing.find(r=>r.status===200).headers.get('set-cookie').split(';')[0];assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:cookie}})).status,200);assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:preMfa}})).status,401);
   const enrolled=await Admin.findById(mfaStaff.accountId).select('+mfaCipher').lean();assert.equal(enrolled.mfaEnabled,true);assert.equal(enrolled.sessionVersion,1);assert.notEqual(enrolled.mfaCipher,enrollment.setupKey);assert.equal((await MfaChallenge.findById(challengeDoc._id).select('+enrollmentCipher').lean()).enrollmentCipher,undefined);
   const again=await signIn(mfaPassword);assert.equal(again.status,202);const verify=await again.json();assert.equal(verify.enrollmentRequired,false);assert.equal(verify.setupKey,undefined);assert.equal((await confirm(verify.challenge,firstCode)).status,401);
   const nextStep=Math.max(enrolled.mfaLastStep+1,Math.floor(Date.now()/30000));const allowed=await confirm(verify.challenge,totp(secret,nextStep));assert.equal(allowed.status,200);const nextCookie=allowed.headers.get('set-cookie').split(';')[0];assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:nextCookie}})).status,200);
   // Recovery changes only the password/session version, not the authenticator.
   const recovery=createRecoveryService(createRecoveryRepository()),issued=await recovery.issue({accountId:mfaStaff.accountId});const newPassword=randomBytes(24).toString('base64url');await recovery.reset({email:mfaEmail,token:issued.token,newPassword});const recovered=await Admin.findById(mfaStaff.accountId).select('+mfaCipher').lean();assert.equal(recovered.mfaEnabled,true);assert.equal(recovered.mfaCipher,enrolled.mfaCipher);assert.equal(recovered.sessionVersion,2);assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:nextCookie}})).status,401);
   process.env.GRS_REQUIRE_STAFF_MFA='false';const stillMfa=await signIn(newPassword);assert.equal(stillMfa.status,202);assert.equal((await stillMfa.json()).enrollmentRequired,false);
   delete process.env.GRS_MFA_ENCRYPTION_KEY;assert.equal((await signIn(newPassword)).status,503);assert.equal(await MfaEvent.countDocuments({accountId:mfaStaff.accountId,kind:'enrolled'}),1);assert.equal(await MfaEvent.countDocuments({accountId:mfaStaff.accountId,kind:'verified'}),1);secret.fill(0);
  }finally{if(mfaHttp)await new Promise(r=>mfaHttp.close(r));for(const k of Object.keys(process.env))if(!(k in mfaEnv))delete process.env[k];Object.assign(process.env,mfaEnv);}
  // Student enrollment uses a minimal managed identity in an active, scoped
  // department and an explicit operator proof. Cross-tenant and archive gates remain enforced.
  const students=createStudentEnrollmentService(createStudentEnrollmentRepository());const studentOp=(mode,input)=>runOperator({config:{mode,name,marker},connection:mongoose.connection,service:{provisionStudent:students.provision,revokeStudent:students.revoke},input});
  const studentPassword=randomBytes(24).toString('base64url'),newStudentEmail='verified.student@example.invalid',enrollBody={institutionId:org,departmentId:baseDept,email:newStudentEmail,displayName:'Synthetic verified student',password:studentPassword};
  await assert.rejects(studentOp('provision-student',{...enrollBody,departmentId:otherDept}),/INVALID_DEPARTMENT/);await assert.rejects(studentOp('provision-student',{...enrollBody,departmentId:dept.id}),/INVALID_DEPARTMENT/);
  const enrollment=await studentOp('provision-student',enrollBody);assert.equal(enrollment.status,'created');assert.equal((await studentOp('provision-student',{...enrollBody,password:randomBytes(24).toString('base64url')})).status,'already_exists');
  const enrolledStudent=await Student.findById(enrollment.accountId).lean();assert.equal(enrolledStudent.departmentId.toString(),baseDept);assert.equal(enrolledStudent.fatherName,undefined);assert.equal(enrolledStudent.mobile,undefined);assert.equal(enrolledStudent.address,undefined);assert.equal(enrolledStudent.dob,undefined);assert.notEqual(enrolledStudent.password,studentPassword);
  const enrolledAuth=auth(enrollment.accountId,'Student');assert.equal((await service.contexts(enrolledAuth)).items[0].institutionId,org);await assert.rejects(service.create(enrolledAuth,otherOrg,body),/FORBIDDEN/);
  const studentCase=await service.create(enrolledAuth,org,{...body,title:'Synthetic enrolled student case'});assert(studentCase.id);
  await assert.rejects(studentOp('revoke-student',{institutionId:otherOrg,accountId:enrollment.accountId}),/NOT_FOUND/);
  const sEnv={...process.env};let studentHttp;
  try{Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});delete require.cache[require.resolve('../index')];studentHttp=require('../index').listen(0,'127.0.0.1');await new Promise(r=>studentHttp.once('listening',r));const base='http://127.0.0.1:'+studentHttp.address().port;
   const login=()=>fetch(base+'/api/student/login',{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify({email:newStudentEmail.toUpperCase(),password:studentPassword})});const logged=await login();assert.equal(logged.status,200);const data=await logged.json();assert.equal(data.studentId,enrollment.accountId);assert.equal(data.email,undefined);const cookie=logged.headers.get('set-cookie').split(';')[0];assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:cookie}})).status,200);
   const recovery=createStudentRecoveryService(createStudentRecoveryRepository()),scope={institutionId:org,accountId:enrollment.accountId};
   const recoveryOp=(mode,input)=>runOperator({config:{mode,name,marker},connection:mongoose.connection,service:{issueStudentRecovery:recovery.issue,revokeStudentRecovery:recovery.revoke},input});
   await assert.rejects(recoveryOp('issue-student-recovery',{...scope,institutionId:otherOrg}),/RECOVERY_UNAVAILABLE/);
   await assert.rejects(recoveryOp('issue-student-recovery',{...scope,accountId:managed.accountId}),/RECOVERY_UNAVAILABLE/);
   const revoked=await recoveryOp('issue-student-recovery',scope);
   await assert.rejects(recoveryOp('revoke-student-recovery',{...scope,institutionId:otherOrg,requestId:revoked.requestId}),/RECOVERY_UNAVAILABLE/);
   await recoveryOp('revoke-student-recovery',{...scope,requestId:revoked.requestId});
   await assert.rejects(recovery.reset({email:newStudentEmail,token:revoked.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   const expired=await recoveryOp('issue-student-recovery',scope);await StudentRecovery.collection.updateOne({_id:new mongoose.Types.ObjectId(expired.requestId)},{$set:{expiresAt:new Date(0)}});
   await assert.rejects(recovery.reset({email:newStudentEmail,token:expired.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   const request=await recoveryOp('issue-student-recovery',scope),stored=await StudentRecovery.findById(request.requestId).select('+tokenHash').lean();
   assert.equal(stored.tokenHash,createHash('sha256').update(request.token).digest('hex'));assert.equal(stored.token,undefined);
   const staffService=createRecoveryService(createRecoveryRepository());await assert.rejects(staffService.reset({email:newStudentEmail,token:request.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   const staffToken=await staffService.issue({accountId:managed.accountId});await assert.rejects(recovery.reset({email:newStudentEmail,token:staffToken.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);await staffService.revoke({accountId:managed.accountId,requestId:staffToken.requestId});
   const nextPassword=randomBytes(24).toString('base64url');
   const reset=(origin,email)=>fetch(base+'/api/v2/student-recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email,token:request.token,newPassword:nextPassword})});
   assert.equal((await reset('https://hostile.example.invalid',newStudentEmail)).status,403);
   assert.equal((await reset(process.env.FRONTEND_URL,'wrong@example.invalid')).status,409);
   const race=await Promise.all([reset(process.env.FRONTEND_URL,newStudentEmail),reset(process.env.FRONTEND_URL,newStudentEmail)]);assert.equal(race.filter(r=>r.status===200).length,1);assert.equal(race.filter(r=>r.status===409).length,1);
   assert.match(race.find(r=>r.status===200).headers.get('set-cookie'),/Expires=Thu, 01 Jan 1970/);
   assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:cookie}})).status,401);assert.equal((await login()).status,401);
   const fresh=await fetch(base+'/api/student/login',{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify({email:newStudentEmail,password:nextPassword})});assert.equal(fresh.status,200);
   const freshCookie=fresh.headers.get('set-cookie').split(';')[0];assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:freshCookie}})).status,200);
   const events=await StudentRecoveryEvent.find(scope).lean();assert.equal(events.filter(e=>e.kind==='consumed').length,1);assert(events.every(e=>e.token===undefined&&e.tokenHash===undefined&&e.password===undefined));
   const pending=await recoveryOp('issue-student-recovery',scope);
   await studentOp('revoke-student',scope);assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:freshCookie}})).status,401);assert.equal((await login()).status,401);
   await assert.rejects(recovery.reset({email:newStudentEmail,token:pending.token,newPassword:randomBytes(24).toString('base64url')}),/RECOVERY_UNAVAILABLE/);
   assert.equal(await StudentSecurityEvent.countDocuments({accountId:enrollment.accountId,kind:'login'}),2);

  }finally{if(studentHttp)await new Promise(r=>studentHttp.close(r));for(const k of Object.keys(process.env))if(!(k in sEnv))delete process.env[k];Object.assign(process.env,sEnv);}
  await assert.rejects(service.read(enrolledAuth,org,studentCase.id),/FORBIDDEN/);assert.equal(await Case.countDocuments({_id:studentCase.id,institutionId:org}),1);assert.equal(await ProvisionEvent.countDocuments({subjectId:enrollment.accountId}),2);
  // Student MFA: separate role, key, challenge store and enrollment scope.
  const mfaStudentPassword=randomBytes(24).toString('base64url'),mfaStudentEmail='mfa-student@example.invalid';
  const mfaStudent=await studentOp('provision-student',{...enrollBody,email:mfaStudentEmail,password:mfaStudentPassword});
  const studentKey=randomBytes(32),staffKey=randomBytes(32),studentMfaEnv={...process.env};let studentMfaHttp;
  try{
   Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_REQUIRE_STUDENT_MFA:'true',GRS_STUDENT_MFA_ENCRYPTION_KEY:studentKey.toString('base64url'),GRS_MFA_ENCRYPTION_KEY:staffKey.toString('base64url'),JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'http://127.0.0.1:43198'});delete require.cache[require.resolve('../index')];studentMfaHttp=require('../index').listen(0,'127.0.0.1');await new Promise(r=>studentMfaHttp.once('listening',r));
   const {signSession}=require('../middleware/auth'),base='http://127.0.0.1:'+studentMfaHttp.address().port;
   const post=(path,body)=>fetch(base+path,{method:'POST',headers:{Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:JSON.stringify(body)});
   const signIn=p=>post('/api/student/login',{email:mfaStudentEmail,password:p}),confirm=(challenge,code)=>post('/api/v2/student-mfa/confirm',{challenge,code});
   const passwordOnly='grs_dev_session='+signSession({_id:mfaStudent.accountId,sessionVersion:0},'Student');
   assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:passwordOnly}})).status,401);
   const first=await signIn(mfaStudentPassword);assert.equal(first.status,202);assert.match(first.headers.get('set-cookie'),/Expires=Thu, 01 Jan 1970/);const enrollment=await first.json();assert.equal(enrollment.enrollmentRequired,true);
   const tokenHash=createHash('sha256').update(enrollment.challenge).digest('hex'),challenge=await StudentMfaChallenge.findOne({tokenHash}).select('+enrollmentCipher +tokenHash').lean();const secret=decryptSecret(challenge.enrollmentCipher,studentKey,mfaStudent.accountId,org);assert.equal(encodeBase32(secret),enrollment.setupKey);
   assert.throws(()=>decryptSecret(challenge.enrollmentCipher,studentKey,mfaStudent.accountId));assert.throws(()=>decryptSecret(challenge.enrollmentCipher,studentKey,mfaStudent.accountId,otherOrg));
   const code=totp(secret,Math.floor(Date.now()/30000));const staffService=require('../identity/mfa-service').createMfaService(require('../identity/mfa-repository').createMfaRepository());await assert.rejects(staffService.finish({challenge:enrollment.challenge,code}),/MFA_INVALID/);
   const racing=await Promise.all([confirm(enrollment.challenge,code),confirm(enrollment.challenge,code)]);assert.equal(racing.filter(r=>r.status===200).length,1);assert.equal(racing.filter(r=>r.status===401).length,1);
   const success=racing.find(r=>r.status===200),cookie=success.headers.get('set-cookie').split(';')[0];assert.equal((await success.json()).role,'Student');assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:cookie}})).status,200);
   const enrolled=await Student.findById(mfaStudent.accountId).select('+mfaCipher').lean();assert.equal(enrolled.mfaEnabled,true);assert.equal(enrolled.sessionVersion,1);assert.notEqual(enrolled.mfaCipher,enrollment.setupKey);assert.equal((await StudentMfaChallenge.findById(challenge._id).select('+enrollmentCipher').lean()).enrollmentCipher,undefined);
   const again=await signIn(mfaStudentPassword);assert.equal(again.status,202);const verified=await again.json();assert.equal(verified.enrollmentRequired,false);assert.equal(verified.setupKey,undefined);assert.equal((await confirm(verified.challenge,code)).status,401);
   const step=Math.max(enrolled.mfaLastStep+1,Math.floor(Date.now()/30000));const next=await confirm(verified.challenge,totp(secret,step));assert.equal(next.status,200);const verifiedCookie=next.headers.get('set-cookie').split(';')[0];
   const recovery=createStudentRecoveryService(createStudentRecoveryRepository()),scope={institutionId:org,accountId:mfaStudent.accountId};const issued=await recovery.issue(scope),newPassword=randomBytes(24).toString('base64url');await recovery.reset({email:mfaStudentEmail,token:issued.token,newPassword});const changed=await Student.findById(mfaStudent.accountId).select('+mfaCipher').lean();assert.equal(changed.mfaEnabled,true);assert.equal(changed.mfaCipher,enrolled.mfaCipher);assert.equal(changed.sessionVersion,2);assert.equal((await fetch(base+'/api/auth/session',{headers:{Cookie:verifiedCookie}})).status,401);
   process.env.GRS_REQUIRE_STUDENT_MFA='false';const stillMfa=await signIn(newPassword);assert.equal(stillMfa.status,202);assert.equal((await stillMfa.json()).enrollmentRequired,false);
   delete process.env.GRS_STUDENT_MFA_ENCRYPTION_KEY;assert.equal((await signIn(newPassword)).status,503);
   assert.equal(await StudentMfaEvent.countDocuments({accountId:mfaStudent.accountId,kind:'enrolled'}),1);assert.equal(await StudentMfaEvent.countDocuments({accountId:mfaStudent.accountId,kind:'verified'}),1);assert.equal(await StudentSecurityEvent.countDocuments({accountId:mfaStudent.accountId,kind:'login'}),2);secret.fill(0);
  }finally{if(studentMfaHttp)await new Promise(r=>studentMfaHttp.close(r));for(const k of Object.keys(process.env))if(!(k in studentMfaEnv))delete process.env[k];Object.assign(process.env,studentMfaEnv);}
  // Self-service credential rotation against the actual isolated replica;
  // concurrent password checks may pass, but only one atomic update can win.
  const {createAccountSecurityService}=require('../identity/account-security-service'),{createAccountSecurityRepository}=require('../identity/account-security-repository');
  const {encryptSecret}=require('../identity/mfa-crypto'),bcrypt=require('bcrypt');
  const accountTime=new Date(),accountStep=Math.floor(accountTime.valueOf()/30000),staffMaterial=randomBytes(32),studentMaterial=randomBytes(32);
  const accountSecurity=createAccountSecurityService(createAccountSecurityRepository(),{clock:()=>accountTime,keyProvider:r=>r==='Student'?studentMaterial:staffMaterial,required:()=>true});
  for(const role of ['Admin','Student']){
   const student=role==='Student',Model=student?Student:Admin,accountId=id(),loginKey=accountId+'@example.invalid',secret=randomBytes(20),prior=randomBytes(24).toString('base64url'),next=randomBytes(24).toString('base64url'),another=randomBytes(24).toString('base64url');
   await Model.create({_id:accountId,email:loginKey,loginKey,password:await bcrypt.hash(prior,4),mfaEnabled:true,mfaEnabledAt:new Date(accountTime.valueOf()-60000),mfaLastStep:accountStep-1,mfaCipher:encryptSecret(secret,student?studentMaterial:staffMaterial,accountId,student?org:undefined),...(student?{name:'Synthetic account security student',collageId:org,departmentId:baseDept,verifiedEnrollmentAt:new Date(accountTime.valueOf()-60000)}:{})});
   const a=auth(accountId,role),body={currentPassword:prior,newPassword:next,code:totp(secret,accountStep)};
   assert.equal((await accountSecurity.status(a)).canChangePassword,true);
   await assert.rejects(accountSecurity.changePassword(a,{...body,accountId:owner}),/INVALID_INPUT/);
   await assert.rejects(accountSecurity.changePassword(a,{...body,code:totp(secret,accountStep-1)}),/ACCOUNT_VERIFICATION_FAILED/);
   const results=await Promise.allSettled([accountSecurity.changePassword(a,body),accountSecurity.changePassword(a,{...body,newPassword:another})]);assert.equal(results.filter(r=>r.status==='fulfilled').length,1);assert.equal(results.filter(r=>r.status==='rejected').length,1);
   const changed=await Model.findById(accountId).select('+mfaCipher').lean();assert.equal(changed.sessionVersion,1);assert.equal(changed.mfaLastStep,accountStep);assert.equal(changed.mfaEnabled,true);assert.equal(await bcrypt.compare(prior,changed.password),false);assert(await bcrypt.compare(next,changed.password)||await bcrypt.compare(another,changed.password));assert.equal(changed.accountSecurityEvents.length,1);assert.deepEqual(Object.keys(changed.accountSecurityEvents[0]).sort(),['at','kind']);
   await assert.rejects(accountSecurity.status(a),/SESSION_CHANGED/);const dto=await accountSecurity.status({...a,sessionVersion:1});assert.equal(dto.securityEvents[0].kind,'password_changed');assert(!JSON.stringify(dto).includes(changed.password));assert(!JSON.stringify(dto).includes(changed.mfaCipher));secret.fill(0);
  }
  // Embedded passkey state uses the existing isolated collections and account
  // fences. Both account classes exercise actual Mongo transaction/CAS and
  // randomized ES256 credentials; no external authenticator or mailbox.
  const {createPasskeyService}=require('../identity/passkey-service'),{createPasskeyRepository}=require('../identity/passkey-repository');
  const {createAuthenticator}=require('../test/helpers/webauthn-fixture');
  const passkeyOrigin='http://localhost:43198',passkeyRp='localhost';
  for(const role of ['Admin','Student']){
   const isStudent=role==='Student',Model=isStudent?Student:Admin,accountId=id(),loginKey=accountId+'@example.invalid',secret=randomBytes(20),password=randomBytes(24).toString('base64url');
   let at=new Date(),step=Math.floor(at.valueOf()/30000);
   const material=isStudent?studentMaterial:staffMaterial;
   await Model.create({_id:accountId,email:loginKey,loginKey,password:await bcrypt.hash(password,4),mfaEnabled:true,mfaEnabledAt:new Date(at.valueOf()-60000),mfaLastStep:step-1,mfaCipher:encryptSecret(secret,material,accountId,isStudent?org:undefined),...(isStudent?{name:'Synthetic passkey student',collageId:org,departmentId:baseDept,verifiedEnrollmentAt:new Date(at.valueOf()-60000)}:{})});
   if(!isStudent)await Membership.create({institutionId:org,adminId:accountId,role:'Resolver',active:true,verifiedAt:new Date(at.valueOf()-60000)});
   let a=auth(accountId,role);
   const passkeys=createPasskeyService(createPasskeyRepository(),{clock:()=>at,keyProvider:()=>material,config:()=>({origin:passkeyOrigin,rpID:passkeyRp})}),device=createAuthenticator();
   assert.deepEqual(await passkeys.list(a),{items:[]});
   await assert.rejects(passkeys.registerOptions(a,{currentPassword:password,code:totp(secret,step-1),label:'Invalid'}),/PASSKEY_VERIFICATION_FAILED/);
   const {options}=await passkeys.registerOptions(a,{currentPassword:password,code:totp(secret,step),label:'Isolated device'});
   const pending=await Model.findById(accountId).select('+passkeyRegistration +passkeyHandle').lean();
   assert.equal(pending.passkeyRegistration.digest,createHash('sha256').update(options.challenge).digest('hex'));assert.equal(pending.mfaLastStep,step);assert.equal(options.user.id,pending.passkeyHandle);
   const response=device.register(options,passkeyOrigin);
   const regRace=await Promise.allSettled([passkeys.registerVerify(a,{response}),passkeys.registerVerify(a,{response})]);assert.equal(regRace.filter(x=>x.status==='fulfilled').length,1);
   const registered=await Model.findById(accountId).select('+passkeys +passkeyRegistration').lean();assert.equal(registered.passkeys.length,1);assert.equal(registered.passkeyRegistration,undefined);
   const listed=(await passkeys.list(a)).items[0];assert.deepEqual(Object.keys(listed).sort(),['createdAt','id','label','lastUsedAt']);
   const defaultProjection=await Model.findById(accountId).lean();assert.equal(defaultProjection.passkeys,undefined);assert.equal(defaultProjection.passkeyHandle,undefined);
   const login=(await passkeys.loginOptions({role,email:loginKey})).options,assertion=device.assertion(login,passkeyOrigin,pending.passkeyHandle);
   const loginRace=await Promise.allSettled([passkeys.loginVerify({role,email:loginKey,response:assertion}),passkeys.loginVerify({role,email:loginKey,response:assertion})]);assert.equal(loginRace.filter(x=>x.status==='fulfilled').length,1);assert.equal(loginRace.find(x=>x.status==='fulfilled').value._id,accountId);
   const logged=await Model.findById(accountId).select('+passkeys +passkeyLoginChallenges').lean();assert.equal(logged.passkeys[0].counter,1);assert.equal(logged.passkeyLoginChallenges.length,0);
   const lowCounter=(await passkeys.loginOptions({role,email:loginKey})).options;await assert.rejects(passkeys.loginVerify({role,email:loginKey,response:device.assertion(lowCounter,passkeyOrigin,pending.passkeyHandle,1)}),/PASSKEY_INVALID/);
   const stale=(await passkeys.loginOptions({role,email:loginKey})).options;await Model.updateOne({_id:accountId},{$inc:{sessionVersion:1}});
   await assert.rejects(passkeys.loginVerify({role,email:loginKey,response:device.assertion(stale,passkeyOrigin,pending.passkeyHandle,2)}),/PASSKEY_INVALID/);
   a={...a,sessionVersion:1};
   const unavailable=(await passkeys.loginOptions({role,email:loginKey})).options;
   if(isStudent)await Student.updateOne({_id:accountId},{$set:{disabled:true}});else await Membership.updateOne({adminId:accountId,institutionId:org},{$set:{active:false}});
   await assert.rejects(passkeys.loginVerify({role,email:loginKey,response:device.assertion(unavailable,passkeyOrigin,pending.passkeyHandle,2)}),/PASSKEY_INVALID/);
   if(isStudent)await Student.updateOne({_id:accountId},{$set:{disabled:false}});else await Membership.updateOne({adminId:accountId,institutionId:org},{$set:{active:true}});
   at=new Date(at.valueOf()+30000);step=Math.floor(at.valueOf()/30000);const removeBody={id:listed.id,currentPassword:password,code:totp(secret,step)};
   await assert.deepEqual(await passkeys.remove(a,removeBody),{removed:true});
   const removed=await Model.findById(accountId).select('+passkeys +passkeyLoginChallenges').lean();assert.equal(removed.sessionVersion,2);assert.equal(removed.passkeys.length,0);assert.equal(removed.mfaEnabled,true);assert.equal(removed.passkeyLoginChallenges,undefined);assert.equal(removed.accountSecurityEvents.at(-1).kind,'passkey_removed');
   await assert.rejects(passkeys.list(a),/PASSKEY_SESSION_CHANGED/);secret.fill(0);
  }
  await Membership.updateOne({institutionId:org,adminId:institutionAdmin},{$set:{active:false}});
  await assert.rejects(control.units(ownerAuth,org,{}),/FORBIDDEN/);

 }finally{
  // Only remove the fresh random DB whose unique ownership marker we created.
  if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)){
   const row=await mongoose.connection.db.collection('grs_test_owner').findOne({marker});
   if(row)await mongoose.connection.dropDatabase();
  }
  await mongoose.disconnect();
 }
});

// Only the isolated CI container uses the fixed staging DB name. The real
// initializer cannot use the loopback URI: the test's connection wrapper
// supplies synthetic Atlas SRV metadata, while all writes are actual MongoDB
// transactions in the disposable CI replica set. No external DB or secret.
test('hosted staging bootstrap and six MFA-backed roles on isolated CI replica', {skip:process.env.GITHUB_ACTIONS!=='true'},async()=>{
 const {databaseConfig,assertHostedTarget,DATABASE,USER}=require('../config/hosted-staging');
 const {accounts,email,initializeHostedStaging}=require('../identity/hosted-bootstrap');
 const host='cluster-test.example.mongodb.net',key=()=>randomBytes(32).toString('base64url');
 const env={NODE_ENV:'production',GRS_HOSTED_STAGING_ENABLED:'true',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_DISTRIBUTED_RATE_LIMIT:'true',GRS_REQUIRE_STAFF_MFA:'true',GRS_REQUIRE_STUDENT_MFA:'true',RENDER:'true',TRUST_PROXY:'1',FRONTEND_URL:'https://grs-staging-test.onrender.com',RENDER_EXTERNAL_URL:'https://grs-staging-test.onrender.com',GRS_MFA_ENCRYPTION_KEY:key(),GRS_STUDENT_MFA_ENCRYPTION_KEY:key(),JWT_SECRET:randomBytes(32).toString('hex'),GRS_STAGING_MARKER:randomBytes(32).toString('hex'),GRS_STAGING_ACCESS_KEY:randomBytes(32).toString('hex'),GRS_STAGING_ATLAS_HOST:host,MONGO_URI:`mongodb+srv://${USER}:${randomBytes(24).toString('hex')}@${host}/${DATABASE}?retryWrites=true&w=majority`};
 const saved={...process.env},passwords=Object.fromEntries(accounts.map(([label])=>[label,randomBytes(24).toString('hex')]));let server;
 try{
  await mongoose.connect(uri,{dbName:DATABASE,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  const c={name:mongoose.connection.name,db:mongoose.connection.db,getClient:()=>({options:{srvHost:host}}),transaction:mongoose.connection.transaction.bind(mongoose.connection)},target=databaseConfig(env);
  const init=await initializeHostedStaging(c,target,passwords);assert.equal(init.accounts.length,6);await assertHostedTarget(c,target);await assert.rejects(initializeHostedStaging(c,target,passwords),/empty/);
  assert.equal(await Admin.countDocuments(),5);assert.equal(await Student.countDocuments(),1);assert.equal(await Membership.countDocuments(),5);assert.equal(await Owner.countDocuments(),1);assert.equal(await Unit.countDocuments(),2);
  Object.assign(process.env,env);delete require.cache[require.resolve('../index')];server=require('../index').listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const base='http://127.0.0.1:'+server.address().port;
  assert.equal((await fetch(base+'/api/auth/session')).status,403);
  const opened=await fetch(base+'/staging-access',{method:'POST',body:new URLSearchParams({key:env.GRS_STAGING_ACCESS_KEY}),headers:{origin:env.FRONTEND_URL},redirect:'manual'});assert.equal(opened.status,303);const gate=opened.headers.get('set-cookie').split(';')[0];assert.match(opened.headers.get('set-cookie'),/Secure/i);
  const cookies={},org=String((await College.findOne({code:'GRS-STAGING'}))._id);
  const post=(path,body,cookie=gate)=>fetch(base+path,{method:'POST',headers:{origin:env.FRONTEND_URL,'content-type':'application/json',cookie},body:JSON.stringify(body)});
  for(const [label,role] of accounts){
   const student=role==='Student';const login=await post(student?'/api/student/login':'/api/admin/login',{email:email(label),password:passwords[label]});assert.equal(login.status,202);const ch=await login.json();assert.equal(ch.enrollmentRequired,true);
   const tokenHash=createHash('sha256').update(ch.challenge).digest('hex');const record=await (student?StudentMfaChallenge:MfaChallenge).findOne({tokenHash}).select('+enrollmentCipher +tokenHash').lean();const account=await (student?Student:Admin).findOne({loginKey:email(label)});const secret=decryptSecret(record.enrollmentCipher,Buffer.from(student?env.GRS_STUDENT_MFA_ENCRYPTION_KEY:env.GRS_MFA_ENCRYPTION_KEY,'base64url'),String(account._id),...(student?[org]:[]));
   const code=totp(secret,Math.floor(Date.now()/30000));secret.fill(0);const finish=await post(student?'/api/v2/student-mfa/confirm':'/api/v2/mfa/confirm',{challenge:ch.challenge,code});assert.equal(finish.status,200);const session=finish.headers.get('set-cookie');assert(session.startsWith('__Host-grs_session='));assert.match(session,/Secure/i);cookies[role]=gate+'; '+session.split(';')[0];
   const scope=await fetch(base+'/api/v2/institutions/'+org+'/context',{headers:{cookie:cookies[role]}});assert.equal(scope.status,200);assert.equal((await scope.json()).role,role);
   const accountStatus=await fetch(base+'/api/v2/account/security',{headers:{cookie:cookies[role]}});assert.equal(accountStatus.status,200);const dto=await accountStatus.json();assert.equal(dto.email,email(label));assert.equal(dto.mfaRequired,true);assert.equal(dto.canChangePassword,true);assert.equal(dto.password,undefined);assert.equal(dto.mfaCipher,undefined);
  }
  // Exercise controlled ownership test with a fake transport, never external mail.
  const {createControlledEmailTestService}=require('../notifications/controlled-email-test-service');
  const {createControlledEmailTestRepository}=require('../notifications/controlled-email-test-repository');
  const admin=await Admin.findOne({loginKey:email('institution-admin')}).select('+mfaCipher').lean();
  const notOwner=await Admin.findOne({loginKey:email('triage')}).lean();
  const ownerActor={...auth(String(admin._id),'Admin'),sessionVersion:admin.sessionVersion},otherActor={...auth(String(notOwner._id),'Admin'),sessionVersion:notOwner.sessionVersion};
  assert.ok(ownerActor.sessionVersion>0,'MFA enrollment invalidates the initial session version');
  const staffKey=Buffer.from(env.GRS_MFA_ENCRYPTION_KEY,'base64url'),staffSecret=decryptSecret(admin.mfaCipher,staffKey,ownerActor.id);
  let testTime=Date.now()+30000, delivered; const testKey=randomBytes(32),testEmail='fixture@grs-fixture.net';
  const fakeSender={send:async body=>{assert.equal(body.email,testEmail);assert.equal(body.purpose,'staging-email-test');delivered=body.otp;return {status:'accepted'};}};
  const testService=createControlledEmailTestService(createControlledEmailTestRepository(),{clock:()=>testTime,keyProvider:()=>staffKey,config:()=>({email:testEmail,key:testKey,sender:fakeSender})});
  await assert.rejects(testService.status(otherActor,org),/FORBIDDEN/);
  await assert.rejects(testService.status({...ownerActor,sessionVersion:ownerActor.sessionVersion-1},org),/FORBIDDEN/);
  const baseTest='/api/v2/institutions/'+org+'/administration/email-test';
  assert.equal((await fetch(base+baseTest,{headers:{cookie:cookies.InstitutionAdmin}})).status,404,'Actual delivery route not mounted in normal staging');
  const bodyTest={currentPassword:passwords['institution-admin'],authenticatorCode:totp(staffSecret,Math.floor(testTime/30000)),confirm:true};
  assert.equal((await testService.start(ownerActor,org,bodyTest)).state,'awaiting_code');
  assert.equal((await testService.status(ownerActor,org)).attemptsRemaining,5);
  const wrong=String((Number(delivered)+1)%1000000).padStart(6,'0');await assert.rejects(testService.verify(ownerActor,org,{code:wrong}),/EMAIL_CODE_INVALID/);
  assert.equal((await testService.status(ownerActor,org)).attemptsRemaining,4);
  const proofRace=await Promise.allSettled([testService.verify(ownerActor,org,{code:delivered}),testService.verify(ownerActor,org,{code:delivered})]);
  assert.equal(proofRace.filter(x=>x.status==='fulfilled').length,1);
  const safeResult=await Admin.findById(ownerActor.id).select('+emailDeliveryTest').lean();assert.equal(safeResult.emailDeliveryTest.state,'verified');assert.equal(safeResult.emailDeliveryTest.digest,undefined);assert.equal(safeResult.sessionVersion,ownerActor.sessionVersion);assert.equal(await Admin.countDocuments(),5);assert.equal(await Student.countDocuments(),1);
  staffSecret.fill(0);staffKey.fill(0);testKey.fill(0);
  const route='/api/v2/institutions/'+org+'/cases',created=await post(route,{title:'Staging verification case',description:'Synthetic case lifecycle',category:'technology'},cookies.Student);assert.equal(created.status,201);const caseId=(await created.json()).id;assert(caseId);assert.equal(await Case.countDocuments(),1);
  assert.equal((await fetch(base+route,{headers:{cookie:cookies.InstitutionAdmin}})).status,403);assert.equal((await fetch(base+'/api/v2/institutions/'+org+'/audit/'+caseId,{headers:{cookie:cookies.Auditor}})).status,200);
  assert.equal((await fetch(base+'/api/college',{headers:{cookie:cookies.Student}})).status,404);assert.equal((await fetch(base+route,{headers:{cookie:gate}})).status,401);
  assert.equal((await fetch(base+'/api/v2/account/security',{headers:{cookie:gate}})).status,401);
  assert.equal((await post('/api/student/change-password',{},cookies.Student)).status,404);assert.equal((await post('/api/admin/change-password',{},cookies.InstitutionAdmin)).status,404);
  await post('/api/student/logout',{userId:String((await Student.findOne({loginKey:email('student')}))._id)},cookies.Student);assert.equal((await fetch(base+'/api/auth/session',{headers:{cookie:cookies.Student}})).status,401);
 }finally{if(server)await new Promise(r=>server.close(r));await mongoose.disconnect();for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});
