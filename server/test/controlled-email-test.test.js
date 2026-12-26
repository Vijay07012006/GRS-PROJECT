'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {createControlledEmailTestService}=require('../notifications/controlled-email-test-service');
const {createControlledEmailTestRouter}=require('../routes/controlledEmailTestRoute');
const {totp,encryptSecret}=require('../identity/mfa-crypto');
const {PolicyError}=require('../workflow/policy');
const id=()=>randomBytes(12).toString('hex');
function harness(){
 const a={id:id(),role:'Admin',sessionVersion:0},org=id(),key=randomBytes(32),secret=randomBytes(20),pass=randomBytes(24).toString('base64url');let time=Date.now(),allowed=true,sends=0,deliveryStatus='accepted',latestOtp;
 const row={password:pass,mfaCipher:encryptSecret(secret,key,a.id),mfaLastStep:Math.floor(time/30000)-1};
 const can=(x,o)=>{if(!allowed||x.id!==a.id||x.role!==a.role||x.sessionVersion!==a.sessionVersion||o!==org)throw new PolicyError('FORBIDDEN');};
 const repo={read:async(x,o)=>{can(x,o);return structuredClone(row);},begin:async(x,o,snap,step,r,now)=>{can(x,o);if(row.mfaLastStep!==snap.mfaLastStep)throw new PolicyError('TEST_PROOF_FAILED');if(row.emailDeliveryTest?.expiresAt>now&&['sending','accepted'].includes(row.emailDeliveryTest.state))throw new PolicyError('TEST_ALREADY_PENDING');row.mfaLastStep=step;row.emailDeliveryTest={...r,institutionId:o,sessionVersion:x.sessionVersion,state:'sending'};},settle:async(x,o,cid,status)=>{can(x,o);const r=row.emailDeliveryTest;if(r.challengeId!==cid||r.state!=='sending')return false;r.state=status==='accepted'?'accepted':'failed';if(r.state==='failed')delete r.digest;return true;},verify:async(x,o,now,check)=>{can(x,o);const r=row.emailDeliveryTest;if(!r||r.expiresAt<=now||r.state!=='accepted'||r.attempts>=5)return false;const yes=check(r);r.attempts++;if(yes){r.state='verified';r.consumedAt=now;delete r.digest;}else if(r.attempts===5){r.state='locked';delete r.digest;}return yes;}};
 const config={email:'mock@example.invalid',key:randomBytes(32),sender:{send:async msg=>{sends++;assert.equal(msg.purpose,'staging-email-test');assert.equal(msg.email,'mock@example.invalid');latestOtp=msg.otp;return {status:deliveryStatus};}}};
 const service=createControlledEmailTestService(repo,{config:()=>config,clock:()=>time,keyProvider:()=>key,passwords:{compare:async(x,y)=>x===y}});
 const input=()=>({currentPassword:pass,authenticatorCode:totp(secret,Math.floor(time/30000)),confirm:true});
 return {a,org,pass,row,service,input,next:()=>{time+=30000;},expire:()=>{time+=601000;},deny:()=>{allowed=false;},enable:()=>{allowed=true;},sends:()=>sends,otp:()=>latestOtp,failDelivery:()=>{deliveryStatus='unknown';}};
}
test('owner controlled test explicit consent, fresh proof, one fixed mailbox, no login effect and one consumption',async()=>{
 const h=harness(),{a,org,service}=h;assert.deepEqual(await service.status(a,org),{state:'ready'});
 for(const change of [{confirm:false},{email:'outsider@example.invalid'},{authenticatorCode:'x'},{currentPassword:'incorrect'}]) await assert.rejects(service.start(a,org,{...h.input(),...change}));
 assert.equal(h.sends(),0);await assert.rejects(service.start(a,id(),h.input()),/FORBIDDEN/);
 assert.equal((await service.start(a,org,h.input())).state,'awaiting_code');assert.equal(h.sends(),1);assert.equal(Object.hasOwn(h.row.emailDeliveryTest,'otp'),false);assert(!JSON.stringify(await service.status(a,org)).includes(h.otp()));
 await assert.rejects(service.start(a,org,h.input()),/TEST_PROOF_FAILED/);h.next();await assert.rejects(service.start(a,org,h.input()),/TEST_ALREADY_PENDING/);assert.equal(h.sends(),1);
 const wrong=String((Number(h.otp())+1)%1000000).padStart(6,'0');await assert.rejects(service.verify(a,org,{code:wrong}),/EMAIL_CODE_INVALID/);assert.equal((await service.status(a,org)).attemptsRemaining,4);
 const concurrent=await Promise.allSettled([service.verify(a,org,{code:h.otp()}),service.verify(a,org,{code:h.otp()})]);assert.equal(concurrent.filter(x=>x.status==='fulfilled').length,1);assert.equal((await service.status(a,org)).state,'verified');assert.equal(h.row.emailDeliveryTest.digest,undefined);assert.equal(a.sessionVersion,0);
 await assert.rejects(service.verify(a,org,{code:h.otp()}),/EMAIL_CODE_INVALID/);
});
test('expiry, repeated failures, revoked owner, unknown provider outcome and invalid config fail closed',async()=>{
 let h=harness();await h.service.start(h.a,h.org,h.input());let wrong=String((Number(h.otp())+1)%1000000).padStart(6,'0');for(let i=0;i<5;i++)await assert.rejects(h.service.verify(h.a,h.org,{code:wrong}),/EMAIL_CODE_INVALID/);assert.equal((await h.service.status(h.a,h.org)).state,'locked');await assert.rejects(h.service.verify(h.a,h.org,{code:h.otp()}),/EMAIL_CODE_INVALID/);
 h=harness();await h.service.start(h.a,h.org,h.input());h.expire();await assert.rejects(h.service.verify(h.a,h.org,{code:h.otp()}),/EMAIL_CODE_INVALID/);assert.equal((await h.service.status(h.a,h.org)).state,'expired');h.deny();await assert.rejects(h.service.status(h.a,h.org),/FORBIDDEN/);
 h=harness();h.failDelivery();assert.equal((await h.service.start(h.a,h.org,h.input())).state,'failed');assert.equal(h.sends(),1);await assert.rejects(h.service.verify(h.a,h.org,{code:h.otp()}),/EMAIL_CODE_INVALID/);
 const disabled=createControlledEmailTestService({read:()=>assert.fail('Unexpected repository')},{config:()=>null});await assert.rejects(disabled.status(h.a,h.org),/TEST_DISABLED/);
});
test('all controlled email test routes require staff session before calling service',async()=>{
 const express=require('express'),app=express();const saved=process.env.JWT_SECRET;process.env.JWT_SECRET=randomBytes(32).toString('hex');app.use(express.json());app.use('/api/v2',createControlledEmailTestRouter({status:()=>assert.fail('Unauthorized service access'),start:()=>assert.fail('Unauthorized send'),verify:()=>assert.fail('Unauthorized verify')}));const server=app.listen(0,'127.0.0.1');try{await new Promise(r=>server.once('listening',r));const base='http://127.0.0.1:'+server.address().port+'/api/v2/institutions/'+id()+'/administration/email-test';assert.equal((await fetch(base)).status,401);for(const action of ['start','verify'])assert.equal((await fetch(base+'/'+action,{method:'POST',headers:{'content-type':'application/json'},body:'{}'})).status,401);}finally{await new Promise(r=>server.close(r));if(saved===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=saved;}
});

test('stored proof comparison rejects changes to each proof field separately and never coerces',()=>{
 const {sameStoredProof}=require('../notifications/controlled-email-test-repository');
 const row=Object.fromEntries([['password',randomBytes(24).toString('hex')],['mfaCipher',randomBytes(24).toString('hex')],['mfaLastStep',123]]);
 assert.equal(sameStoredProof(row,{...row}),true);assert.equal(sameStoredProof(row,null),false);
 for(const field of Object.keys(row))assert.equal(sameStoredProof(row,{...row,[field]:randomBytes(24).toString('hex')}),false);
 assert.equal(sameStoredProof(row,{...row,mfaLastStep:String(row.mfaLastStep)}),false);
});
