'use strict';
// Disposable integration only: fixed local replica with marker-owned scratch DB.
// The fixture creates valid synthetic identity/receipt specimens directly; the
// production membership/provisioning suite separately proves actual ceremonies.
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign,createCipheriv}=require('node:crypto');
const bcrypt=require('bcrypt'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {governancePayload,COMMAND_TTL}=require('../identity/production-registry');
const {totp}=require('../identity/mfa-crypto');
const {TTL_MS}=require('../identity/email-challenge');
const {INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
const oid=()=>new mongoose.Types.ObjectId();
const denied=e=>e?.code==='AUTH_UNAVAILABLE';
const envelope=(seed,key,identity)=>{const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from('grs:canonical-pilot-totp:v1:'+identity));const encrypted=Buffer.concat([cipher.update(seed),cipher.final()]);return ['v1',iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),encrypted.toString('base64url')].join('.');};
test('owned v7 Mongo canonical grievance transactions: receipts, revocation, isolation, race and atomic audit',async()=>{
 const f=await openDisposable();let core,other;const seeds=[];
 try{
  const {db,connection,marker}=f;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now};
  core=await createCanonicalPilotAuth(config);other=await createCanonicalPilotAuth(config);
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
   now+=30000;const logged=await core.login({email,password,authenticatorCode:totp(seed,Math.floor(now/30000))});
   return {identityId,relationId,args:[logged.bearer,logged.csrf,{institutionId:String(school),kind:role==='Student'?'student':'staff'}]};
  }
  const st=await specimen('pilot-student',org,'Student'),tri=await specimen('pilot-triage',org,'Triage'),res=await specimen('pilot-resolver',org,'Resolver'),sup=await specimen('pilot-supervisor',org,'Supervisor'),outsider=await specimen('pilot-foreign-resolver',foreign,'Resolver');
  const api=core.grievances,second=other.grievances;
  const body={title:'Synthetic concern',description:'Synthetic case contents only.',category:'academic'};
  const x=await api.submit(...st.args,body),caseId=new mongoose.Types.ObjectId(x.id);
  assert.equal(x.revision,0);assert.equal(await c('grievance_events').countDocuments({caseId}),1);
  await assert.rejects(api.read(...outsider.args,x.id),denied);
  const t=(actor,action,expectedRevision,input={},service=api)=>service.transition(...actor.args,x.id,{action,expectedRevision,input});
  const races=await Promise.allSettled([t(tri,'triage',0,{priority:'urgent'}),t(tri,'triage',0,{priority:'urgent'},second)]);
  assert.equal(races.filter(r=>r.status==='fulfilled').length,1);assert.equal(await c('grievance_events').countDocuments({caseId}),2);
  await assert.rejects(t(tri,'assign',1,{assigneeId:String(outsider.identityId)}),denied);
  // Pre-existing duplicate audit revision in disposable fixture forces audit
  // insert failure and proves the case update does not commit by itself.
  const conflictId=oid();
  await c('grievance_events').insertOne({_id:conflictId,institutionId:org,caseId,kind:'assign',actorRole:'Triage',from:'triaged',to:'assigned',revision:2,at:new Date(now)});
  await assert.rejects(t(tri,'assign',1,{assigneeId:String(res.identityId)}),denied);
  assert.equal((await c('grievances').findOne({_id:caseId})).revision,1);
  await c('grievance_events').deleteOne({_id:conflictId}); // fixture-only fault removal
  await t(tri,'assign',1,{assigneeId:String(res.identityId)});
  await t(res,'start',2);await t(res,'propose_resolution',3,{note:'Synthetic proposal'});
  await assert.rejects(t(res,'approve_resolution',4,{note:'Invalid self approval'}),denied);
  await t(sup,'approve_resolution',4,{note:'Synthetic approval'});
  const studentView=await api.read(...st.args,x.id);assert(!JSON.stringify(studentView).includes('Synthetic proposal'));assert.equal(studentView.events.find(e=>e.kind==='approve_resolution').studentMessage,'Synthetic approval');
  const audit=await api.audit(...sup.args,x.id);assert.equal(audit.events.length,6);
  assert(audit.events.every(e=>!('note' in e)&&!('actorId' in e)));
  await c('memberships').updateOne({_id:res.relationId},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1,fence:1}});
  await assert.rejects(api.read(...res.args,x.id),denied);
  await c('enrollments').updateOne({_id:st.relationId},{$set:{active:false,revokedAt:new Date(now)},$inc:{revision:1,fence:1}});
  await assert.rejects(api.submit(...st.args,body),denied);await assert.rejects(api.read(...st.args,x.id),denied);
  await command('disable-school',org,null,null,0);await assert.rejects(api.read(...sup.args,x.id),denied);
  assert.equal(await c('grievances').countDocuments(),1);assert.equal(await c('grievance_events').countDocuments(),6);
 }finally{for(const seed of seeds)seed.fill(0);core?.dispose();other?.dispose();await closeDisposable(f,{drop:true});}
});
