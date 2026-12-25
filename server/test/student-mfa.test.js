const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,createHash}=require('node:crypto');
const {studentMfaKey,requiresStudentMfa,totp,encryptSecret,decryptSecret,encodeBase32}=require('../identity/mfa-crypto');
const {createStudentMfaService}=require('../identity/student-mfa-service');
const id=x=>x.repeat(24),accountId=id('a'),institutionId=id('b'),key=randomBytes(32);
function fixture(){
 const rows=[],events=[],logins=[];let clock=new Date('2026-01-01T00:00:05Z'),required=true,material=key;
 const account={_id:accountId,collageId:institutionId,loginKey:'student@example.invalid',email:'student@example.invalid',sessionVersion:0,password:randomBytes(32).toString('hex'),mfaEnabled:false,mfaLastStep:-1};
 const match=(s,r)=>s.accountId===r.accountId&&s.institutionId===r.institutionId,valid=s=>match(s,{accountId,institutionId})&&!account.disabled;
 const pending=(s,i,h,n,at)=>rows.find(r=>match(s,r)&&r._id===i&&r.tokenHash===h&&r.attempts===n&&r.state==='pending'&&r.expiresAt>at);
 const repo={transaction:f=>f('session'),assertReady:async()=>{},startAccount:async(s,k,v,p)=>valid(s)&&k===account.loginKey&&v===account.sessionVersion&&p===account.password?account:null,
 revokePending:async(s)=>{const r=rows.find(r=>match(s,r)&&r.state==='pending');if(r){r.state='revoked';delete r.enrollmentCipher;}return r;},
 create:async d=>{const r={...d,_id:String(rows.length+1).padStart(24,'0')};rows.push(r);return r;},findPending:async(h,at)=>rows.find(r=>r.tokenHash===h&&r.state==='pending'&&r.expiresAt>at&&r.attempts<5),
 currentAccount:async(s,v)=>valid(s)&&v===account.sessionVersion?account:null,
 failAttempt:async(s,i,h,n,at)=>{const r=pending(s,i,h,n,at);if(r){r.attempts++;if(r.attempts===5){r.state='locked';delete r.enrollmentCipher;}}return r;},
 acceptAccount:async(s,v,enroll,cipher,step)=>{if(!valid(s)||v!==account.sessionVersion||enroll===account.mfaEnabled||(!enroll&&step<=account.mfaLastStep))return null;if(enroll){account.mfaEnabled=true;account.mfaCipher=cipher;account.sessionVersion++;}account.mfaLastStep=step;return account;},
 consume:async(s,i,h,n,at)=>{const r=pending(s,i,h,n,at);if(r){r.state='consumed';delete r.enrollmentCipher;}return r;},event:async d=>events.push(d),loginEvent:async i=>logins.push(i)};
 return {service:createStudentMfaService(repo,{clock:()=>clock,keyProvider:()=>material,required:()=>required}),account,rows,events,logins,clock:()=>clock,disablePolicy:()=>required=false,disableKey:()=>material=null,setClock:v=>clock=v};
}
const step=f=>Math.floor(f.clock().valueOf()/30000);
test('student key and authenticated context are distinct from staff and other tenants',()=>{
 const encoded=key.toString('base64url');assert.deepEqual(studentMfaKey({GRS_STUDENT_MFA_ENCRYPTION_KEY:encoded}),key);assert.equal(studentMfaKey({GRS_STUDENT_MFA_ENCRYPTION_KEY:encoded,GRS_MFA_ENCRYPTION_KEY:encoded}),null);assert.equal(requiresStudentMfa({}),false);assert.equal(requiresStudentMfa({GRS_REQUIRE_STUDENT_MFA:'true'}),true);
 const secret=randomBytes(20),student=encryptSecret(secret,key,accountId,institutionId),staff=encryptSecret(secret,key,accountId);
 assert.deepEqual(decryptSecret(student,key,accountId,institutionId),secret);assert.throws(()=>decryptSecret(student,key,accountId));assert.throws(()=>decryptSecret(staff,key,accountId,institutionId));assert.throws(()=>decryptSecret(student,key,accountId,id('c')));
});
test('student MFA enroll/verify requires scope, hashed challenge and non-replayed timestep',async()=>{
 const f=fixture(),{service,account,rows,events,logins}=f;
 await assert.rejects(service.start({...account,collageId:id('c')}),/MFA_UNAVAILABLE/);
 const issued=await service.start(account),secret=decryptSecret(rows[0].enrollmentCipher,key,accountId,institutionId);assert.equal(encodeBase32(secret),issued.setupKey);assert.equal(rows[0].tokenHash,createHash('sha256').update(issued.challenge).digest('hex'));
 const code=totp(secret,step(f));await assert.rejects(service.finish({challenge:issued.challenge,code:code+'\n'}),/MFA_INVALID/);assert.equal((await service.finish({challenge:issued.challenge,code})).mfaVerified,true);assert.equal(account.sessionVersion,1);assert.equal(rows[0].enrollmentCipher,undefined);
 f.disablePolicy();const next=await service.start(account);assert.equal(next.enrollmentRequired,false);assert.equal(next.setupKey,undefined);await assert.rejects(service.finish({challenge:next.challenge,code}),/MFA_INVALID/);assert.equal((await service.finish({challenge:next.challenge,code:totp(secret,step(f)+1)})).mfaVerified,true);assert.equal(logins.length,2);assert(events.every(e=>e.setupKey===undefined&&e.tokenHash===undefined&&e.institutionId===institutionId));f.disableKey();await assert.rejects(service.start(account),/MFA_UNAVAILABLE/);
});
test('student MFA replacement, attempt lock, expiry and revoked session fail closed',async()=>{
 const f=fixture(),{service,account,rows}=f,a=await service.start(account),b=await service.start(account);assert.equal(rows[0].state,'revoked');assert.equal(rows[0].enrollmentCipher,undefined);const secret=decryptSecret(rows[1].enrollmentCipher,key,accountId,institutionId),codes=new Set([-1,0,1].map(i=>totp(secret,step(f)+i)));let bad;for(let i=0;i<10;i++){const v=String(i).padStart(6,'0');if(!codes.has(v)){bad=v;break;}}
 await assert.rejects(service.finish({challenge:a.challenge,code:bad}),/MFA_INVALID/);for(let i=0;i<5;i++)await assert.rejects(service.finish({challenge:b.challenge,code:bad}),/MFA_INVALID/);assert.equal(rows[1].state,'locked');assert.equal(rows[1].enrollmentCipher,undefined);
 const c=await service.start(account),cSecret=decryptSecret(rows[2].enrollmentCipher,key,accountId,institutionId);account.sessionVersion++;await assert.rejects(service.finish({challenge:c.challenge,code:totp(cSecret,step(f))}),/MFA_INVALID/);
 const d=await service.start(account),dSecret=decryptSecret(rows[3].enrollmentCipher,key,accountId,institutionId);f.setClock(new Date(f.clock().valueOf()+360000));await assert.rejects(service.finish({challenge:d.challenge,code:totp(dSecret,step(f))}),/MFA_INVALID/);
});
test('student MFA assurance cannot fall back to legacy or staff session role',async()=>{
 const express=require('express'),Student=require('../model/student'),{signSession,requireRole}=require('../middleware/auth'),{readRuntime}=require('../config/runtime');
 const saved={...process.env},old=Student.findById,row={_id:accountId,sessionVersion:1,disabled:false,loginKey:'student@example.invalid',email:'student@example.invalid',verifiedEnrollmentAt:new Date(0),mfaEnabled:true};
 Student.findById=()=>({select:async()=>row});
 Object.assign(process.env,{NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_REQUIRE_STUDENT_MFA:'true',GRS_STUDENT_MFA_ENCRYPTION_KEY:key.toString('base64url'),JWT_SECRET:randomBytes(32).toString('hex')});delete process.env.GRS_MFA_ENCRYPTION_KEY;
 const app=express();app.get('/private',requireRole('Student'),(_q,r)=>r.sendStatus(200));const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const url='http://127.0.0.1:'+server.address().port+'/private';const request=(assured,role='Student')=>fetch(url,{headers:{Cookie:'grs_dev_session='+signSession(row,role,{mfaVerified:assured})}});
 try{assert.equal((await request(false)).status,401);assert.equal((await request(true)).status,200);assert.equal((await request(true,'Admin')).status,403);row.mfaEnabled=false;assert.equal((await request(true)).status,401);row.mfaEnabled=true;process.env.GRS_REQUIRE_STUDENT_MFA='false';assert.equal((await request(false)).status,401);assert.equal((await request(true)).status,200);delete process.env.GRS_STUDENT_MFA_ENCRYPTION_KEY;assert.equal((await request(true)).status,503);process.env.GRS_WORKFLOW_ENABLED='false';assert.equal((await request(true)).status,403);assert.throws(()=>readRuntime({...process.env,GRS_WORKFLOW_ENABLED:'true',GRS_REQUIRE_STUDENT_MFA:'true',MONGO_URI:'mongodb://127.0.0.1:27029/test',FRONTEND_URL:'http://127.0.0.1:5000'}),/student MFA/);}
 finally{await new Promise(r=>server.close(r));Student.findById=old;for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});
