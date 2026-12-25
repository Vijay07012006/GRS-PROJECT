const test=require('node:test');
const assert=require('node:assert/strict');
const {createInstitutionService}=require('../institution/service');
const {PolicyError}=require('../workflow/policy');
const id=c=>c.repeat(24),org=id('a'),other=id('b'),admin=id('c'),auditor=id('d'),student=id('e'),campus=id('f'),department=id('1');
function fixture(){
 let activeEnrollment=false;const rows=[],events=[],members=[{_id:id('2'),institutionId:org,adminId:admin,role:'InstitutionAdmin',active:true,verifiedAt:new Date(),password:require('node:crypto').randomBytes(32).toString('hex')},{_id:id('3'),institutionId:other,adminId:id('4'),role:'Resolver',active:true}];
 let n=5;
 const find=(o,i)=>rows.find(x=>x.institutionId===o&&x._id===i),page=(list,o,limit,before)=>list.filter(x=>x.institutionId===o&&(!before||x._id<before)).sort((a,b)=>b._id.localeCompare(a._id)).slice(0,limit);
 const repo={assertReady:async()=>{},transaction:fn=>fn('test'),checkActor:async(a,o,s,write)=>{assert.equal(s,'test');if(a.org!==o||!a.verified)throw new PolicyError('FORBIDDEN');if(write)assert(a.role!=='Auditor'||a.id===auditor);return {id:a.id,role:a.role,institutionId:o,verified:a.verified};},
 units:(o,l,b)=>page(rows,o,l,b),memberships:(o,l,b)=>page(members,o,l,b),events:(o,l,b)=>page(events,o,l,b),
 unit:find,fenceCampus:(o,i)=>{const row=find(o,i);return row?.active&&row.kind==='campus';},activeEnrollments:async()=>activeEnrollment,activeChildren:(o,i)=>rows.some(x=>x.institutionId===o&&x.parentCampusId===i&&x.active),
 create:async data=>{if(rows.some(x=>x.institutionId===data.institutionId&&x.kind===data.kind&&x.code===data.code))throw new PolicyError('CONFLICT');const row={...data,_id:data.kind==='campus'?campus:department,updatedAt:new Date()};rows.push(row);return row;},
 change:(o,i,r,patch)=>{const row=find(o,i);if(!row||row.revision!==r||!row.active)return null;Object.assign(row,patch,{revision:r+1});return row;},event:data=>events.push({...data,_id:id(String(n++)),hidden:'redacted'})};
 return {service:createInstitutionService(repo),rows,events,setEnrollment:v=>{activeEnrollment=v;}};
}
const auth=(id,role,orgId=org,verified=true)=>({id,role,org:orgId,verified});
const owner=auth(admin,'InstitutionAdmin'),readOnly=auth(auditor,'Auditor'),learner=auth(student,'Student');
const campusBody={kind:'campus',code:'NORTH',name:'North Campus',parentCampusId:null};
test('tenant administration validates roles, closed payloads, parent references and revision',async()=>{
 const {service,rows,events,setEnrollment}=fixture();
 await assert.rejects(service.create(learner,org,campusBody),/FORBIDDEN/);
 await assert.rejects(service.create(readOnly,org,campusBody),/FORBIDDEN/);
 await assert.rejects(service.create(owner,other,campusBody),/FORBIDDEN/);
 await assert.rejects(service.create(owner,org,{...campusBody,active:false}),/INVALID_INPUT/);
 await assert.rejects(service.create(owner,org,{...campusBody,code:{$ne:null}}),/INVALID_INPUT/);
 await assert.rejects(service.create(owner,org,{...campusBody,name:'bad\nname'}),/INVALID_INPUT/);
 await assert.rejects(service.create(owner,org,{kind:'department',code:'IT',name:'IT',parentCampusId:campus}),/INVALID_PARENT/);
 const c=await service.create(owner,org,campusBody);assert.equal(c.id,campus);assert.equal(c.revision,0);assert.equal(c.institutionId,undefined);
 await assert.rejects(service.create(owner,org,campusBody),/CONFLICT/);
 const d=await service.create(owner,org,{kind:'department',code:'IT',name:'IT',parentCampusId:campus});assert.equal(d.parentCampusId,campus);
 await assert.rejects(service.change(owner,org,campus,{action:'archive',expectedRevision:0}),/ACTIVE_DEPARTMENTS/);
 await assert.rejects(service.change(owner,org,department,{action:'rename',expectedRevision:1,name:'New'}),/CONFLICT/);
 await assert.rejects(service.change(owner,org,department,{action:'rename',expectedRevision:0,name:'New',role:'Supervisor'}),/INVALID_INPUT/);
 const renamed=await service.change(owner,org,department,{action:'rename',expectedRevision:0,name:'Computing'});assert.equal(renamed.revision,1);
 setEnrollment(true);await assert.rejects(service.change(owner,org,department,{action:'archive',expectedRevision:1}),/ACTIVE_ENROLLMENTS/);setEnrollment(false);
 await service.change(owner,org,department,{action:'archive',expectedRevision:1});
 await service.change(owner,org,campus,{action:'archive',expectedRevision:0});
 await assert.rejects(service.create(owner,org,{kind:'department',code:'CS',name:'CS',parentCampusId:campus}),/INVALID_PARENT/);
 await assert.rejects(service.change(owner,org,campus,{action:'rename',expectedRevision:1,name:'Reactivated'}),/CONFLICT/);
 assert.equal(rows.length,2);assert.equal(events.length,5);
});
test('directory and audit pagination enforce role, tenant, metadata allowlists',async()=>{
 const {service,rows}=fixture();await service.create(owner,org,campusBody);
 rows.push({_id:id('9'),institutionId:other,kind:'campus',code:'PRIVATE',name:'Other tenant',active:true,revision:0});
 const units=await service.units(owner,org,{limit:'1'});assert.equal(units.items.length,1);assert.equal(units.items[0].id,campus);assert.equal(units.nextCursor,null);
 await assert.rejects(service.units(readOnly,org,{}),/FORBIDDEN/);await assert.rejects(service.units(owner,other,{}),/FORBIDDEN/);await assert.rejects(service.memberships(owner,org,{limit:'51'}),/INVALID_INPUT/);await assert.rejects(service.memberships(owner,org,{before:{$ne:null}}),/INVALID_INPUT/);
 const m=await service.memberships(owner,org,{});assert.equal(m.items.length,1);assert.equal(m.items[0].accountId,admin);assert.equal(m.items[0].password,undefined);assert.equal(m.items[0].institutionId,undefined);
 await assert.rejects(service.memberships(readOnly,org,{}),/FORBIDDEN/);
 const e=await service.events(readOnly,org,{});assert.equal(e.items.length,1);assert.equal(e.items[0].actorId,undefined);assert.equal(e.items[0].hidden,undefined);
 await assert.rejects(service.events(learner,org,{}),/FORBIDDEN/);await assert.rejects(service.events(readOnly,other,{}),/FORBIDDEN/);
});

test('administration router rejects missing/student sessions and returns closed DTOs',async()=>{
 const express=require('express'),{randomBytes}=require('node:crypto');
 const Admin=require('../model/Admin');const {signSession}=require('../middleware/auth');
 const {createInstitutionRouter}=require('../routes/institutionRoute');
 const saved={...process.env},oldFind=Admin.findById;
 Object.assign(process.env,{NODE_ENV:'test',JWT_SECRET:randomBytes(32).toString('hex')});
 Admin.findById=()=>({select:async()=>({sessionVersion:0})});
 const {service}=fixture();const wrapped={};
 for(const method of ['units','memberships','events','create','change'])wrapped[method]=(a,...rest)=>service[method](auth(a.id,a.id===admin?'InstitutionAdmin':a.id===auditor?'Auditor':'Resolver'),...rest);
 const app=express();app.use(express.json());app.use('/api/v2',createInstitutionRouter(wrapped));
 const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const base='http://127.0.0.1:'+server.address().port+'/api/v2/institutions/';
 const request=(actor,role,tenant,path,body)=>fetch(base+tenant+'/administration'+path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json',...(actor?{Cookie:'grs_dev_session='+signSession({_id:actor,sessionVersion:0},role)}:{})},...(body?{body:JSON.stringify(body)}:{})});
 try{
  assert.equal((await request(null,'Admin',org,'/units')).status,401);
  assert.equal((await request(student,'Student',org,'/units')).status,403);
  assert.equal((await request(admin,'Admin',other,'/units')).status,403);
  assert.equal((await request(auditor,'Admin',org,'/units',campusBody)).status,403);
  const created=await request(admin,'Admin',org,'/units',campusBody);assert.equal(created.status,201);assert.equal(created.headers.get('cache-control'),'no-store');assert.equal((await created.json()).id,campus);
  assert.equal((await request(admin,'Admin',org,'/units',{...campusBody,role:'InstitutionAdmin'})).status,400);
  const audit=await request(auditor,'Admin',org,'/events');assert.equal(audit.status,200);assert.equal((await audit.json()).items[0].actorId,undefined);
  assert.equal((await request(auditor,'Admin',org,'/memberships')).status,403);
 }finally{await new Promise(r=>server.close(r));Admin.findById=oldFind;for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});
