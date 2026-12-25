const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,createHash}=require('node:crypto');
const {createStudentRecoveryService}=require('../identity/student-recovery-service');
const {PolicyError}=require('../workflow/policy');
const id=x=>x.repeat(24),scope={institutionId:id('a'),accountId:id('b')},pw=()=>randomBytes(24).toString('base64url');
function setup(){
 const account={loginKey:'student@example.invalid',email:'student@example.invalid',sessionVersion:0,disabled:false,mfaEnabled:true},rows=[],events=[];
 const match=(s,r)=>s.institutionId===r.institutionId&&s.accountId===r.accountId;
 const usable=s=>match(s,scope)&&!account.disabled;
 const repo={transaction:f=>f('session'),assertReady:async()=>{},currentAccount:async s=>usable(s)?account:null,expirePending:async(s,at)=>{const row=rows.find(r=>match(s,r)&&r.state==='pending'&&r.expiresAt<=at);if(row)row.state='expired';return row;},create:async d=>{if(rows.some(r=>r.accountId===d.accountId&&r.state==='pending'))throw new PolicyError('RECOVERY_UNAVAILABLE');const row={...d,_id:String(rows.length+1).padStart(24,'0')};rows.push(row);return row;},findPending:async(h,at)=>rows.find(r=>r.tokenHash===h&&r.state==='pending'&&r.expiresAt>at),changePassword:async(s,k,v)=>{if(!usable(s)||k!==account.loginKey||v!==account.sessionVersion)return null;account.sessionVersion++;return account;},consume:async(s,i,h,at)=>{const r=rows.find(r=>match(s,r)&&r._id===i&&r.tokenHash===h&&r.state==='pending'&&r.expiresAt>at);if(r)r.state='consumed';return r;},revoke:async(s,i)=>{const r=rows.find(r=>match(s,r)&&r._id===i&&r.state==='pending');if(r)r.state='revoked';return r;},event:async d=>events.push(d)};
 return {service:createStudentRecoveryService(repo,async()=> 'synthetic-hash'),account,rows,events};
}
test('student recovery is explicitly tenant-bound; no credentials or MFA change in receipt/audit',async()=>{
 const {service,account,rows,events}=setup();
 await assert.rejects(service.issue({accountId:scope.accountId}),/INVALID_INPUT/);
 await assert.rejects(service.issue({...scope,institutionId:id('c')}),/RECOVERY_UNAVAILABLE/);
 const r=await service.issue(scope);assert.equal(rows[0].tokenHash,createHash('sha256').update(r.token).digest('hex'));assert.equal(rows[0].token,undefined);
 await assert.rejects(service.revoke({...scope,institutionId:id('c'),requestId:r.requestId}),/RECOVERY_UNAVAILABLE/);
 await assert.rejects(service.reset({email:account.email,token:r.token+'\n',newPassword:pw()}),/RECOVERY_UNAVAILABLE/);
 await assert.rejects(service.reset({email:'other@example.invalid',token:r.token,newPassword:pw()}),/RECOVERY_UNAVAILABLE/);
 const received=await service.reset({email:account.email,token:r.token,newPassword:pw()});assert.deepEqual(received,{status:'password_updated_sign_in_required'});assert.equal(account.sessionVersion,1);assert.equal(account.mfaEnabled,true);assert.equal(rows[0].state,'consumed');assert.equal(events.length,2);assert(events.every(e=>e.tokenHash===undefined&&e.token===undefined&&e.password===undefined&&e.institutionId===scope.institutionId));
 await assert.rejects(service.reset({email:account.email,token:r.token,newPassword:pw()}),/RECOVERY_UNAVAILABLE/);
});
test('revocation/expiry and changed session version refuse recovery',async()=>{
 const {service,account,rows}=setup();const first=await service.issue(scope);rows[0].expiresAt=new Date(0);await assert.rejects(service.reset({email:account.email,token:first.token,newPassword:pw()}),/RECOVERY_UNAVAILABLE/);
 const r=await service.issue(scope);account.sessionVersion++;await assert.rejects(service.reset({email:account.email,token:r.token,newPassword:pw()}),/RECOVERY_UNAVAILABLE/);
 await service.revoke({...scope,requestId:r.requestId});account.disabled=true;await assert.rejects(service.issue(scope),/RECOVERY_UNAVAILABLE/);
});
