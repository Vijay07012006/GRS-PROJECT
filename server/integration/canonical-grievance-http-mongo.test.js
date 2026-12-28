'use strict';
// Disposable integration only: fixed local replica with marker-owned scratch DB.
// The fixture creates valid synthetic identity/receipt specimens directly; the
// production membership/provisioning suite separately proves actual ceremonies.
const test=require('node:test'),assert=require('node:assert/strict'),http=require('node:http');
const {randomBytes,generateKeyPairSync,sign,createCipheriv}=require('node:crypto');
const bcrypt=require('bcrypt'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {createMembershipCapture}=require('../identity/production-memberships');
const {governancePayload,COMMAND_TTL}=require('../identity/production-registry');
const {totp}=require('../identity/mfa-crypto');
const {TTL_MS}=require('../identity/email-challenge');
const {INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
const oid=()=>new mongoose.Types.ObjectId();
async function openHttp(core){
 let app;const server=http.createServer((req,res)=>app(req,res));await new Promise((r,j)=>{server.once('error',j);server.listen(0,'127.0.0.1',r);});
 const origin='http://127.0.0.1:'+server.address().port;app=createCanonicalPilotHttp({core,origin});
 return {close:()=>new Promise(r=>server.close(r)),call(path,{method='GET',body,headers={}}={}){
  return new Promise((r,j)=>{const json=body===undefined?undefined:JSON.stringify(body);const req=http.request(origin+'/api/pilot/'+path,{method,headers:{'X-GRS-Pilot':'1',...(method==='POST'?{Origin:origin,'Content-Type':'application/json'}:{}),...(json?{'Content-Length':Buffer.byteLength(json)}:{}),...headers}},res=>{let text='';res.on('data',x=>text+=x);res.on('end',()=>{assert.equal(res.headers['cache-control'],'no-store');r({status:res.statusCode,value:text?JSON.parse(text):null,cookies:res.headers['set-cookie']||[]});});});req.on('error',j);req.end(json);});
 }};
}
function authFromLogin(result){
 assert.equal(result.status,200);const session=result.cookies.find(c=>c.startsWith(COOKIE.session+'=')),csrf=result.cookies.find(c=>c.startsWith(COOKIE.csrf+'='));
 assert(session&&csrf);assert.match(session,/HttpOnly/i);assert.match(session,/Secure/i);assert.match(csrf,/SameSite=Strict/i);
 const pair=c=>c.split(';')[0];return {Cookie:pair(session)+'; '+pair(csrf),'X-GRS-CSRF':pair(csrf).split('=')[1]};
}
const envelope=(seed,key,identity)=>{const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from('grs:canonical-pilot-totp:v1:'+identity));const encrypted=Buffer.concat([cipher.update(seed),cipher.final()]);return ['v1',iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),encrypted.toString('base64url')].join('.');};
test('owned canonical grievance HTTP and Mongo: session, CSRF, assignment, lifecycle, redaction and tenant revocation',async()=>{
 const f=await openDisposable();let core,other,live,liveOther;const seeds=[];
 try{
  const {db,connection,marker}=f;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(async()=>true),clock:()=>now};
  core=await createCanonicalPilotAuth(config);other=await createCanonicalPilotAuth(config);live=await openHttp(core);liveOther=await openHttp(other);
  const org=oid(),foreign=oid(),dept=oid(),foreignDept=oid(),issuer=oid(),grant=oid(),membership=oid();
  async function command(action,institutionId,departmentId,label,expectedRevision=null){
   const payload={action,institutionId:String(institutionId),departmentId:departmentId?String(departmentId):null,purpose:null,publicKey:null,label,expectedRevision,commandId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+COMMAND_TTL};
   return core.registry.apply({payload,signature:sign(null,governancePayload(payload),platform.privateKey).toString('base64url')});
  }
  await command('register-school',org,null,'Synthetic School A');await command('register-school',foreign,null,'Synthetic School B');
  await command('register-department',org,dept,'Synthetic Department A');await command('register-department',foreign,foreignDept,'Synthetic Department B');
  const c=n=>db.collection('pilot_'+n);
  async function specimen(name,school,role,departmentId=dept){
   const identityId=oid(),relationId=oid(),source=oid(),email=name+'@example.invalid',seed=randomBytes(20),password=randomBytes(24).toString('base64url');
   seeds.push(seed);const verifiedAt=new Date(now),issuedAt=new Date(now-2000),emailVerifiedAt=new Date(now-1000),stamp={createdAt:verifiedAt,updatedAt:verifiedAt};
   await c('accounts').insertOne({_id:identityId,canonicalEmail:email,emailVerifiedAt:verifiedAt,emailRevision:0,sessionVersion:0,disabled:false,fence:0,...stamp});
   await c('credentials').insertOne({_id:oid(),identityId,active:true,passwordHash:await bcrypt.hash(password,12),mfaCipher:envelope(seed,config.mfaKey,String(identityId)),mfaKeyVersion:1,lastStep:-1,passwordChangedAt:verifiedAt,mfaConfiguredAt:verifiedAt,passkeyHandle:randomBytes(32).toString('base64url'),...stamp});
   const relation={_id:relationId,institutionId:school,identityId,active:true,verifiedAt,revision:0,fence:0,revokedAt:null,...stamp};
   const challenge={challengeId:randomBytes(24).toString('hex'),issuedAt:issuedAt.valueOf(),expiresAt:issuedAt.valueOf()+TTL_MS,attempts:1,consumedAt:emailVerifiedAt.valueOf()};
   if(role==='Student'){
    const review={reviewerId:issuer,authorityGrantId:grant,authorityGrantVerifiedAt:issuedAt,authorityGrantRevision:0,reviewerMembershipId:membership,reviewerMembershipVerifiedAt:issuedAt,reviewerMembershipRevision:0,reviewerSessionVersion:0,actorRole:'InstitutionAdmin',decision:'approve',reason:'enrollment_verified',reviewedRevision:2,reviewedEmailVerifiedAt:emailVerifiedAt,decidedAt:verifiedAt,eligibilityProofDigest:randomBytes(32).toString('hex'),eligibilitySignerId:oid(),eligibilitySignerRevision:0};
    await c('pending').insertOne({_id:source,institutionId:school,departmentId,identityId,email,emailRevision:0,sessionVersion:0,state:'enrollment_activated',challenge,revision:4,emailVerifiedAt,review,activationReceipt:{identityId,enrollmentId:relationId,approvedRevision:3,activatedAt:verifiedAt},...stamp});
    await c('enrollments').insertOne({...relation,departmentId,sourcePendingId:source,reviewerId:issuer,reviewAuthorityGrantId:grant,reviewerMembershipId:membership,approvedRevision:3});
   }else{
    const issuerFields={issuerGrantId:grant,issuerGrantRevision:0,issuerMembershipId:membership,issuerMembershipRevision:0};
    await c('invites').insertOne({_id:source,institutionId:school,targetIdentityId:identityId,targetEmail:email,role,issuerIdentityId:issuer,...issuerFields,issuedAt,expiresAt:new Date(issuedAt.valueOf()+INVITE_MAX_MS),state:'accepted',open:false,revision:3,challenge,emailVerifiedAt,consumedAt:verifiedAt,closedAt:verifiedAt,emailProofChallengeId:challenge.challengeId,emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:emailVerifiedAt,verifiedIdentityId:identityId,verifiedEmailRevision:0,verifiedSessionVersion:0,acceptanceReceipt:{membershipId:relationId,identityId,acceptedAt:verifiedAt,acceptedRevision:2},...stamp});
    await c('memberships').insertOne({...relation,...issuerFields,role,sourceInvitationId:source});
   }
   const refresh=async()=>{now+=30000;return authFromLogin(await live.call('login',{method:'POST',body:{email,password,authenticatorCode:totp(seed,Math.floor(now/30000))}}));};
   return {identityId,relationId,headers:await refresh(),refresh,scope:String(school)+'/'+(role==='Student'?'student':'staff')};
  }
  const st=await specimen('http-workflow-student',org,'Student'),tri=await specimen('http-workflow-triage',org,'Triage'),res=await specimen('http-workflow-resolver',org,'Resolver'),sup=await specimen('http-workflow-supervisor',org,'Supervisor'),aud=await specimen('http-workflow-auditor',org,'Auditor'),outside=await specimen('http-workflow-foreign',foreign,'Resolver'),st2=await specimen('http-workflow-other-student',org,'Student');
  for(const [actor,role] of [[st,'Student'],[tri,'Triage'],[res,'Resolver'],[sup,'Supervisor'],[aud,'Auditor']]){const context=await live.call('memberships/context/'+actor.scope,{headers:actor.headers});assert.equal(context.status,200);assert.equal(context.value.role,role);assert.equal(context.value.institutionId,String(org));}
  const wrongContext=await live.call('memberships/context/'+String(org)+'/staff',{headers:outside.headers});assert.equal(wrongContext.status,401);
  const body={title:'Synthetic issue',description:'Synthetic details only.',category:'academic'};
  const call=(a,tail='',opts={},api=live)=>api.call('grievances/'+a.scope+'/cases'+tail,{...opts,headers:{...a.headers,...opts.headers}});
  const submit=(a,opts={})=>call(a,'',{method:'POST',body,...opts});
  const expect=async(p,status)=>{const r=await p;assert.equal(r.status,status);return r.value;};
  for(const headers of [{Cookie:''},{'X-GRS-CSRF':''},{'X-GRS-CSRF':randomBytes(32).toString('base64url')},{Origin:'https://foreign.example.invalid'},{'Sec-Fetch-Site':'cross-site'},{'X-GRS-Pilot':'0'},{'X-Forwarded-For':'127.0.0.1'}])await expect(submit(st,{headers}),403);
  await expect(submit(st,{body:{...body,role:'Student'}}),403);await expect(submit(tri),403);
  const x=await expect(submit(st),201),caseId=new mongoose.Types.ObjectId(x.id),p='/'+x.id;
  assert.equal(x.state,'submitted');assert.equal(x.revision,0);assert.equal(await c('grievance_events').countDocuments({caseId}),1);
  await expect(call(st,'?limit=1&limit=2'),403);await expect(call(st,'?role=Student'),403);await expect(call(st,p,{headers:{'X-GRS-CSRF':''}}),403);await expect(call(st,p,{method:'HEAD'}),405);
  assert.equal((await expect(call(st,'?limit=1'),200)).items.length,1);assert.equal((await expect(call(st2),200)).items.length,0);
  await expect(call(st2,p),401);await expect(call(outside,p),401);await expect(call({...outside,scope:String(org)+'/staff'},p),401);await expect(call({...st,scope:String(org)+'/staff'},p),401);
  const t=(a,action,expectedRevision,input={},api=live)=>call(a,p+'/transition',{method:'POST',body:{action,expectedRevision,input}},api);
  const race=await Promise.all([t(tri,'triage',0,{priority:'urgent'}),t(tri,'triage',0,{priority:'urgent'},liveOther)]);
  assert.deepEqual(race.map(r=>r.status).sort(),[200,401]);assert.equal(await c('grievance_events').countDocuments({caseId}),2);
  await expect(t(tri,'assign',1,{assigneeId:String(outside.identityId)}),401);await expect(t(st,'assign',1,{assigneeId:String(res.identityId)}),401);
  const receipt=await expect(t(tri,'assign',1,{assigneeId:String(res.identityId)}),200);assert.deepEqual(receipt,{id:x.id,state:'assigned',revision:2});await expect(call(tri,p),401);
  await expect(t(res,'start',2),200);await expect(t(res,'request_information',3,{note:'Please explain.'}),200);await expect(t(st,'provide_information',4,{note:'Synthetic explanation.'}),200);await expect(t(res,'propose_resolution',5,{note:'Internal proposal'}),200);
  await expect(t(res,'approve_resolution',6,{note:'Blocked self approval'}),401);await expect(t(sup,'approve_resolution',6,{note:'Accepted resolution.'}),200);
  const view=await expect(call(st,p),200);assert.equal(view.events.find(e=>e.kind==='approve_resolution').studentMessage,'Accepted resolution.');assert(!JSON.stringify(view).includes('Internal proposal'));assert(!('assigneeId' in view));assert(view.events.every(e=>!('actorId' in e)&&!('note' in e)));
  await expect(t(st,'submit_feedback',7,{rating:5,note:'Thanks'}),200);await expect(t(st,'reopen',8,{note:'New issue.'}),200);
  await expect(call(st,p+'/audit'),403);await expect(call(res,p+'/audit'),401);await expect(call(aud,p),401);
  const audit=await expect(call(aud,p+'/audit'),200);assert.equal(audit.events.length,10);assert(audit.events.every(e=>!('note' in e)&&!('actorId' in e)&&!('studentMessage' in e)));
  const audit2=await expect(call(sup,p+'/audit'),200);assert.deepEqual(audit2,audit);
  await expect(t(sup,'escalate',9,{note:'Not yet overdue.'}),401);
  // Revocation and disabled schools invalidate an already authenticated cookie
  // without requiring browser logout. Revoke fields changed only in owned fixture.
  await c('memberships').updateOne({_id:tri.relationId},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1,fence:1}});await expect(call(tri,p),401);
  await c('enrollments').updateOne({_id:st.relationId},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1,fence:1}});await expect(call(st,p),401);await expect(submit(st),401);
  now+=8*60*60*1000;sup.headers=await sup.refresh();aud.headers=await aud.refresh();
  const escalated=await expect(t(sup,'escalate',9,{note:'SLA elapsed.'}),200);assert.equal(escalated.slaState,'escalated');assert.equal(escalated.revision,10);
  assert.equal((await expect(call(aud,p+'/audit'),200)).events.length,11);
  await command('disable-school',org,null,null,0);await expect(call(sup,p),401);await expect(call(aud,p+'/audit'),401);
  assert.equal(await c('grievances').countDocuments(),1);assert.equal(await c('grievance_events').countDocuments(),11);
 }finally{for(const seed of seeds)seed.fill(0);if(live)await live.close();if(liveOther)await liveOther.close();core?.dispose();other?.dispose();await closeDisposable(f,{drop:true});}
});
