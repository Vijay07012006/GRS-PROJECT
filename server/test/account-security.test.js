const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto'),bcrypt=require('bcrypt');
const {createAccountSecurityService}=require('../identity/account-security-service');
const {createAccountSecurityRouter}=require('../routes/accountSecurityRoute');
const {encryptSecret,totp}=require('../identity/mfa-crypto');
const {signSession}=require('../middleware/auth');
const Admin=require('../model/Admin'),Student=require('../model/student');
const at=new Date('2026-01-01T00:00:05Z'),step=Math.floor(at.valueOf()/30000);
const pid='a'.repeat(24),other='b'.repeat(24),org='c'.repeat(24);
const key=randomBytes(32),password=()=>randomBytes(24).toString('base64url');
function validWrong(secret){const candidates=new Set([-1,0,1].map(n=>totp(secret,step+n)));return Array.from({length:10},(_,i)=>String(i).padStart(6,'0')).find(c=>!candidates.has(c));}
async function fixture(role){
 const secret=randomBytes(20),old=password(),next=password(),oldHash=await bcrypt.hash(old,4);
 const auth={id:pid,role,sessionVersion:2};
 const row={_id:pid,email:'identity@example.invalid',loginKey:'identity@example.invalid',name:'Synthetic person',disabled:false,sessionVersion:2,password:oldHash,mfaEnabled:true,mfaLastStep:step-2,mfaEnabledAt:new Date(at.valueOf()-60000),mfaCipher:encryptSecret(secret,key,pid,role==='Student'?org:undefined),...(role==='Student'?{collageId:org,verifiedEnrollmentAt:new Date(at.valueOf()-60000)}:{}),accountSecurityEvents:[]};
 const changes=[];
 const repo={read:async a=>a.id===pid&&a.role===role&&a.sessionVersion===row.sessionVersion?{...row}:null,activity:async()=>[{kind:'login',at:new Date(at.valueOf()-60000),accountId:pid,private:'not in DTO'},{kind:'unknown',at}],change:async(a,prior,hash,nextStep,time)=>{
  if(a.id!==pid||a.role!==role||a.sessionVersion!==row.sessionVersion||row.disabled||prior.password!==row.password||prior.mfaCipher!==row.mfaCipher||prior.mfaLastStep!==row.mfaLastStep||nextStep<=row.mfaLastStep)return null;
  row.password=hash;row.mfaLastStep=nextStep;row.sessionVersion++;row.accountSecurityEvents.push({kind:'password_changed',at:time});changes.push(hash);return {_id:pid};
 }};
 const service=createAccountSecurityService(repo,{clock:()=>at,keyProvider:()=>key,required:()=>true,passwords:{compare:bcrypt.compare,hash:v=>bcrypt.hash(v,4)}});
 return {service,row,auth,secret,old,next,changes,body:{currentPassword:old,newPassword:next,code:totp(secret,step)}};
}
for(const role of ['Admin','Student']){
 test(role+' account status is self-scoped, redacted, and indicates mandatory MFA',async()=>{
  const f=await fixture(role),dto=await f.service.status(f.auth);
  assert.deepEqual(Object.keys(dto).sort(),['name','email','role','mfaEnabled','mfaRequired','canChangePassword','sessionPolicy','securityEvents'].sort());assert.equal(dto.role,role);assert.equal(dto.mfaEnabled,true);assert.equal(dto.mfaRequired,true);assert.equal(dto.canChangePassword,true);assert.deepEqual(dto.securityEvents.map(x=>x.kind).sort(),['login','mfa_enrolled']);assert(dto.securityEvents.every(e=>Object.keys(e).length===2));
  assert(!JSON.stringify(dto).includes(f.row.password));assert(!JSON.stringify(dto).includes(f.row.mfaCipher));
  await assert.rejects(f.service.status({...f.auth,id:other}),/SESSION_CHANGED/);
  f.row.mfaEnabled=false;assert.equal((await f.service.status(f.auth)).canChangePassword,false);
 });
 test(role+' password change requires both current password and a fresh code; wins exactly one CAS',async()=>{
  const f=await fixture(role),{service,row,auth,body}=f;
  for(const bad of [{...body,accountId:other},{...body,newPassword:body.currentPassword},{...body,newPassword:'short'},{...body,code:'abc123'},{...body,newPassword:'😊'.repeat(25)}])await assert.rejects(service.changePassword(auth,bad),/INVALID_INPUT/);
  await assert.rejects(service.changePassword(auth,{...body,currentPassword:password()}),/ACCOUNT_VERIFICATION_FAILED/);await assert.rejects(service.changePassword(auth,{...body,code:validWrong(f.secret)}),/ACCOUNT_VERIFICATION_FAILED/);
  row.mfaLastStep=step;await assert.rejects(service.changePassword(auth,body),/ACCOUNT_VERIFICATION_FAILED/);row.mfaLastStep=step-2;
  const results=await Promise.allSettled([service.changePassword(auth,body),service.changePassword(auth,{...body,newPassword:password()})]);
  assert.equal(results.filter(r=>r.status==='fulfilled').length,1);assert.equal(results.find(r=>r.status==='rejected').reason.code,'SESSION_CHANGED');assert.equal(f.changes.length,1);
  assert.equal(row.sessionVersion,3);assert.equal(row.mfaLastStep,step);assert.equal(row.mfaEnabled,true);assert.equal(row.accountSecurityEvents.length,1);assert.equal(await bcrypt.compare(body.currentPassword,row.password),false);
  await assert.rejects(service.status(auth),/SESSION_CHANGED/);await assert.rejects(service.changePassword(auth,body),/SESSION_CHANGED/);
  const dto=await service.status({...auth,sessionVersion:3});assert.equal(dto.securityEvents[0].kind,'password_changed');
 });
}
test('actual router requires verified own session and clears cookie after password change',async()=>{
 const express=require('express'),a=await fixture('Admin'),s=await fixture('Student'),saved={...process.env},oldAdmin=Admin.findById,oldStudent=Student.findById;
 Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',JWT_SECRET:password(),GRS_REQUIRE_STAFF_MFA:'true',GRS_REQUIRE_STUDENT_MFA:'true',GRS_MFA_ENCRYPTION_KEY:key.toString('base64url'),GRS_STUDENT_MFA_ENCRYPTION_KEY:randomBytes(32).toString('base64url')});
 Admin.findById=id=>({select:async()=>id===pid?a.row:null});Student.findById=id=>({select:async()=>id===pid?s.row:null});
 const app=express();app.use(express.json());app.use('/api/v2',createAccountSecurityRouter({status:auth=>(auth.role==='Admin'?a:s).service.status(auth),changePassword:(auth,body)=>(auth.role==='Admin'?a:s).service.changePassword(auth,body)}));
 const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const base='http://127.0.0.1:'+server.address().port+'/api/v2/account/';
 const cookie=(f,assured=true)=>'grs_dev_session='+signSession(f.row,f.auth.role,{mfaVerified:assured});
 async function request(path,jar,body){return fetch(base+path,{method:body?'POST':'GET',headers:{...(jar?{Cookie:jar}:{}),...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});}
 try{
  assert.equal((await request('security')).status,401);assert.equal((await request('security',cookie(a,false))).status,401);
  for(const f of [a,s]){
   const original=cookie(f);assert.equal((await request('security',original)).status,200);assert.equal((await request('security?accountId='+other,original)).status,400);
   assert.equal((await request('password',original,{...f.body,studentId:other})).status,400);assert.equal((await request('password',original,{...f.body,code:validWrong(f.secret)})).status,401);
   const response=await request('password',original,f.body);assert.equal(response.status,200);assert.match(response.headers.get('set-cookie'),/grs_dev_session=;/);assert.deepEqual(await response.json(),{status:'password_changed',reauthenticate:true});
   assert.equal((await request('security',original)).status,401);assert.equal((await request('security',cookie(f))).status,200);
  }
 }finally{await new Promise(r=>server.close(r));Admin.findById=oldAdmin;Student.findById=oldStudent;for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});
test('Mongo repository fences mutation by authenticated role, identity, enrollment, hash, epoch, and previous TOTP step',async()=>{
 const {createAccountSecurityRepository}=require('../identity/account-security-repository');
 const calls=[];const stub=role=>({findOne(filter){calls.push({role,filter});return {select(projection){calls.at(-1).projection=projection;return this;},lean:async()=>({})};},findOneAndUpdate(filter,update,options){calls.push({role,filter,update,options});return {select(projection){calls.at(-1).projection=projection;return this;},lean:async()=>({_id:pid})};}});
 const repository=createAccountSecurityRepository({AdminModel:stub('Admin'),StudentModel:stub('Student')});
 const enrollmentAt=new Date(at.valueOf()-60000),a={id:pid,role:'Student',sessionVersion:3},row={loginKey:'test@example.invalid',email:'test@example.invalid',password:password(),mfaCipher:password(),mfaLastStep:step-1,collageId:org,verifiedEnrollmentAt:enrollmentAt};
 await repository.read(a,false);assert.equal(calls[0].filter._id,pid);assert(!/password|mfaCipher|mfaLastStep/.test(calls[0].projection));
 await repository.read(a,true);assert.match(calls[1].projection,/password \+mfaCipher mfaLastStep/);
 const replacement=password();await repository.change(a,row,replacement,step,at);const call=calls[2];assert.equal(call.role,'Student');assert.equal(call.filter._id,pid);assert.equal(call.filter.sessionVersion,3);assert.equal(call.filter.password,row.password);assert.equal(call.filter.mfaCipher,row.mfaCipher);assert.equal(call.filter.mfaLastStep,step-1);assert.equal(call.filter.mfaEnabled,true);assert.equal(call.filter.collageId,org);assert.equal(call.filter.verifiedEnrollmentAt,enrollmentAt);assert.deepEqual(call.update.$inc,{sessionVersion:1,workflowFence:1});assert.deepEqual(call.update.$set,{password:replacement,mfaLastStep:step});assert.deepEqual(call.update.$push.accountSecurityEvents,{$each:[{kind:'password_changed',at}],$slice:-20});assert.equal(call.options.writeConcern.w,'majority');
 await repository.change({...a,role:'Admin'},row,replacement,step,at);assert.equal(calls[3].role,'Admin');assert.equal(calls[3].filter.collageId,undefined);
});
