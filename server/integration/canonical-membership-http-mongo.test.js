'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {provisioningPayload,createProvisioningCapture,TTL}=require('../identity/production-account-provisioning');
const {createMembershipCapture,eligibilityPayload}=require('../identity/production-memberships');
const {ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy');
const {totp}=require('../identity/mfa-crypto');
const {TTL_MS}=require('../identity/email-challenge');
const oid=()=>String(new mongoose.Types.ObjectId());
function seedFromBase32(v){let acc=0,n=0;const bytes=[];for(const c of v){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);}
const freshBody=(actor,code,extra={})=>({...extra,currentPassword:actor.password,authenticatorCode:code});
async function openHttp(core){
 let app;const server=http.createServer((req,res)=>app(req,res));
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 function client(){
  const jar=new Map();
  return {jar,call(path,body,headers={}){
   return new Promise((resolve,reject)=>{
    const method=body===undefined?'GET':'POST',payload=body===undefined?undefined:JSON.stringify(body),cookie=[...jar].map(([k,v])=>k+'='+v).join('; ');
    const req=http.request(origin+'/api/pilot/'+path,{method,headers:{'X-GRS-Pilot':'1',...(method==='POST'?{Origin:origin,'Content-Type':'application/json','Content-Length':Buffer.byteLength(payload)}:{}),...(cookie?{Cookie:cookie}:{}),...(jar.has(COOKIE.csrf)?{'X-GRS-CSRF':jar.get(COOKIE.csrf)}:{}),...(jar.has(COOKIE.accountCsrf)?{'X-GRS-Account-CSRF':jar.get(COOKIE.accountCsrf)}:{}),...headers}},res=>{
     let text='';res.on('data',c=>text+=c);res.on('end',()=>{
      const cookies=res.headers['set-cookie']||[];
      for(const line of cookies){const pair=line.split(';')[0],i=pair.indexOf('='),key=pair.slice(0,i),value=pair.slice(i+1);if(value)jar.set(key,value);else jar.delete(key);}
      assert.equal(res.headers['cache-control'],'no-store');resolve({status:res.statusCode,value:JSON.parse(text),cookies});
     });});req.on('error',reject);req.end(payload);
   });
  }};
 }
 return {client,close:()=>new Promise(r=>server.close(r))};
}
test('canonical API v6 actual nonowner provisioning, staff invite, student review/activation, status isolation and revoke',async()=>{
 const fixture=await openDisposable();let core,live;const seeds=[];
 try{
  const {connection,marker,db}=fixture;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519'),records=generateKeyPairSync('ed25519');
  const provisionCodes=new Map(),membershipCodes=new Map();
  core=await createCanonicalPilotAuth({connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,provisioningMaterial:randomBytes(32),provisioningDelivery:createProvisioningCapture(m=>{provisionCodes.set(m.email,m.otp);return true;}),membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(m=>{membershipCodes.set(m.purpose+':'+m.email,m.otp);return true;}),clock:()=>now});
  live=await openHttp(core);
  const institutionId=oid(),otherSchool=oid(),departmentId=oid(),foreignOwner=generateKeyPairSync('ed25519');
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,provisioning:registrar.publicKey,eligibility:records.publicKey,departmentIds:[departmentId],now});
  await registerFixtureSchool(core,{platform,institutionId:otherSchool,owner:foreignOwner.publicKey,now});
  const fresh=actor=>{now+=30000;return totp(actor.seed,Math.floor(now/30000));};
  async function createOwner(inst,email){
   const setup=await core.prepareOwner({institutionId:inst,email}),seed=seedFromBase32(setup.setupKey),password=randomBytes(24).toString('base64url');seeds.push(seed);
   const receipt=(key,purpose)=>{const payload={institutionId:inst,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL,purpose};return {payload,signature:sign(null,proofPayload(payload),key.privateKey).toString('base64url')};};
   const value=await core.bootstrapOwner(setup.handle,{approval:receipt(inst===otherSchool?foreignOwner:school,'institution-owner-approval'),possession:receipt(mail,'mailbox-owner-possession'),password,authenticatorCode:totp(seed,Math.floor(now/30000))});
   const actor={email,seed,password,identityId:value.identityId,client:live.client()};
   assert.equal((await actor.client.call('login',{email,password,authenticatorCode:fresh(actor)})).status,200);return actor;
  }
  const owner=await createOwner(institutionId,'http-owner@example.invalid'),foreign=await createOwner(otherSchool,'http-foreign@example.invalid');
  async function account(email,purpose){
   const client=live.client(),payload={purpose,institutionId,email,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL};
   const approval={payload,signature:sign(null,provisioningPayload(payload),registrar.privateKey).toString('base64url')};
   const prepared=await client.call('account/prepare',{approval});assert.equal(prepared.status,201);assert.equal(prepared.value.state,'awaiting_code');assert(!Object.hasOwn(prepared.value,'handle'));assert(!Object.hasOwn(prepared.value,'csrf'));
   assert(prepared.cookies.some(c=>c.startsWith(COOKIE.account+'=')&&/HttpOnly/i.test(c)&&/Secure/i.test(c)&&/SameSite=Strict/i.test(c)));
   const code=provisionCodes.get(email);assert.match(code,/^\d{6}$/);
   assert.equal((await client.call('account/verify',{code},{'X-GRS-Account-CSRF':randomBytes(32).toString('base64url')})).status,403);
   const verified=await client.call('account/verify',{code});assert.equal(verified.status,200);assert.equal(verified.value.state,'verified');const seed=seedFromBase32(verified.value.setupKey),password=randomBytes(24).toString('base64url');seeds.push(seed);
   const created=await client.call('account/complete',{password,authenticatorCode:totp(seed,Math.floor(now/30000))});assert.equal(created.status,201);assert.equal(created.value.purpose,purpose);assert(!Object.hasOwn(created.value,'role'));assert(!client.jar.has(COOKIE.account));
   assert.equal((await client.call('session')).status,403);
   const actor={email,seed,password,identityId:created.value.identityId,client};assert.equal((await client.call('login',{email,password,authenticatorCode:fresh(actor)})).status,200);return actor;
  }
  const staff=await account('http-staff@example.invalid','staff-account'),student=await account('http-student@example.invalid','student-account');
  assert.equal(await db.collection('pilot_memberships').countDocuments(),0);assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);
  assert.equal((await staff.client.call('memberships/context/'+institutionId+'/staff')).status,401);
  assert.equal((await student.client.call('memberships/context/'+institutionId+'/student')).status,401);
  // Foreign owner and forged actor/CSRF cannot issue an invitation.
  const issue={institutionId,targetEmail:staff.email,role:'Resolver'};
  assert.equal((await foreign.client.call('memberships/staff/issue',freshBody(foreign,fresh(foreign),issue))).status,401);
  assert.equal((await owner.client.call('memberships/staff/issue',{...freshBody(owner,fresh(owner),issue),actorId:owner.identityId})).status,403);
  let issued=await owner.client.call('memberships/staff/issue',freshBody(owner,fresh(owner),issue));assert.equal(issued.status,200);assert.equal(issued.value.state,'awaiting_code');assert(!Object.hasOwn(issued.value,'email'));assert(!Object.hasOwn(issued.value,'challenge'));
  let invitationId=issued.value.invitationId,invitePath='memberships/staff/status/'+institutionId+'/'+invitationId;
  assert.equal((await foreign.client.call(invitePath)).status,401);assert.equal((await student.client.call(invitePath)).status,401);
  const initialStatus=(await staff.client.call(invitePath)).value;assert.equal(initialStatus.state,'awaiting_code');assert.equal(initialStatus.mailboxCodeUsable,true);assert.equal(initialStatus.invitationExpired,false);assert(Date.parse(initialStatus.mailboxExpiresAt)<Date.parse(initialStatus.expiresAt));assert(!Object.hasOwn(initialStatus,'challenge'));
  const oldId=invitationId,oldCode=membershipCodes.get('staff-invite-email-verification:'+staff.email);now+=TTL_MS+1;
  assert.equal((await owner.client.call('logout',{})).status,200);assert.equal((await owner.client.call('login',{email:owner.email,password:owner.password,authenticatorCode:fresh(owner)})).status,200);
  const expired=(await owner.client.call(invitePath)).value;assert.equal(expired.state,'awaiting_code');assert.equal(expired.mailboxCodeUsable,false);assert.equal(expired.invitationExpired,false);assert.equal(expired.revision,initialStatus.revision);assert.equal((await staff.client.call(invitePath)).value.mailboxCodeUsable,false);
  assert.equal((await staff.client.call('memberships/staff/verify',freshBody(staff,fresh(staff),{institutionId,invitationId,code:oldCode}))).status,401);
  assert.equal((await owner.client.call('memberships/staff/issue',freshBody(owner,fresh(owner),issue))).status,401);
  const revoke=await owner.client.call('memberships/staff/revoke-invite',freshBody(owner,fresh(owner),{institutionId,invitationId,expectedRevision:expired.revision}));assert.equal(revoke.status,200);assert.equal(revoke.value.state,'revoked');
  assert.equal((await owner.client.call(invitePath)).value.state,'revoked');
  issued=await owner.client.call('memberships/staff/issue',freshBody(owner,fresh(owner),issue));assert.equal(issued.status,200);invitationId=issued.value.invitationId;assert.notEqual(invitationId,oldId);invitePath='memberships/staff/status/'+institutionId+'/'+invitationId;
  assert.equal((await staff.client.call(invitePath)).value.mailboxCodeUsable,true);
  const staffCode=membershipCodes.get('staff-invite-email-verification:'+staff.email),verify={institutionId,invitationId,code:staffCode};
  assert.match(staffCode,/^\d{6}$/);
  assert.equal((await staff.client.call('memberships/staff/verify',freshBody(staff,fresh(staff),verify),{'X-GRS-CSRF':randomBytes(32).toString('base64url')})).status,403);
  const verified=await staff.client.call('memberships/staff/verify',freshBody(staff,fresh(staff),verify));assert.equal(verified.status,200);assert.equal(verified.value.state,'email_verified');
  const accepted=await staff.client.call('memberships/staff/accept',freshBody(staff,fresh(staff),{institutionId,invitationId,expectedRevision:verified.value.revision}));assert.equal(accepted.status,200);assert.equal(accepted.value.state,'accepted');
  const staffContext=await staff.client.call('memberships/context/'+institutionId+'/staff');assert.equal(staffContext.value.role,'Resolver');assert.equal(staffContext.value.membershipId,accepted.value.membershipId);
  assert.equal((await staff.client.call('memberships/context/'+otherSchool+'/staff')).status,401);
  // Student request/OTP/independent eligibility receipt and owner review.
  const begun=await student.client.call('memberships/student/begin',freshBody(student,fresh(student),{institutionId,departmentId}));assert.equal(begun.status,200);assert.equal(begun.value.state,'awaiting_code');
  const pendingId=begun.value.pendingId,pendingPath='memberships/student/status/'+institutionId+'/'+departmentId+'/'+pendingId;
  assert.equal((await foreign.client.call(pendingPath)).status,401);assert.equal((await staff.client.call(pendingPath)).status,401);
  assert.equal((await owner.client.call(pendingPath)).value.state,'awaiting_code');
  const studentCode=membershipCodes.get('student-email-verification:'+student.email);assert.match(studentCode,/^\d{6}$/);
  const studentVerified=await student.client.call('memberships/student/verify',freshBody(student,fresh(student),{institutionId,departmentId,pendingId,code:studentCode}));assert.equal(studentVerified.status,200);assert.equal(studentVerified.value.state,'email_verified');
  const row=await db.collection('pilot_accounts').findOne({_id:new mongoose.Types.ObjectId(student.identityId)});
  const payload={institutionId,departmentId,pendingId,identityId:student.identityId,email:student.email,emailRevision:row.emailRevision,sessionVersion:row.sessionVersion,expectedRevision:studentVerified.value.revision,decision:'approve',reason:'enrollment_verified',issuedAt:now,expiresAt:now+ACTIVATION_WINDOW_MS};
  const eligibility={payload,signature:sign(null,eligibilityPayload(payload),records.privateKey).toString('base64url')};
  const review={institutionId,departmentId,pendingId,expectedRevision:studentVerified.value.revision,eligibility};
  assert.equal((await foreign.client.call('memberships/student/review',freshBody(foreign,fresh(foreign),review))).status,401);
  const approved=await owner.client.call('memberships/student/review',freshBody(owner,fresh(owner),review));assert.equal(approved.status,200);assert.equal(approved.value.state,'review_approved');assert(!Object.hasOwn(approved.value,'eligibility'));
  const status=await student.client.call(pendingPath);assert.equal(status.value.revision,approved.value.revision);assert.equal(status.value.state,'review_approved');
  const active=await student.client.call('memberships/student/activate',freshBody(student,fresh(student),{...review,expectedRevision:approved.value.revision}));assert.equal(active.status,200);assert.equal(active.value.state,'enrollment_activated');assert.match(active.value.enrollmentId,/^[a-f0-9]{24}$/);
  const studentContext=await student.client.call('memberships/context/'+institutionId+'/student');assert.equal(studentContext.value.role,'Student');assert.equal(studentContext.value.enrollmentId,active.value.enrollmentId);
  assert.equal((await student.client.call('memberships/context/'+otherSchool+'/student')).status,401);
  for(const [kind,actor,relationId] of [['staff',staff,staffContext.value.membershipId],['student',student,studentContext.value.enrollmentId]]){
   const revoked=await owner.client.call('memberships/revoke',freshBody(owner,fresh(owner),{institutionId,kind,relationId,expectedRevision:0}));assert.equal(revoked.status,200);
   assert.equal((await actor.client.call('memberships/context/'+institutionId+'/'+kind)).status,401);
  }
  const staleCookie=[...student.client.jar].map(([k,v])=>k+'='+v).join('; ');assert.equal((await student.client.call('logout',{})).status,200);
  assert.equal((await student.client.call(pendingPath,undefined,{Cookie:staleCookie})).status,401);
  const audits=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());
  for(const privateValue of [owner.password,staff.password,student.password,eligibility.signature,staff.email,student.email])assert(!audits.includes(privateValue));
 }finally{if(live)await live.close();core?.dispose();seeds.forEach(s=>s.fill(0));await closeDisposable(fixture,{drop:true});}
});
