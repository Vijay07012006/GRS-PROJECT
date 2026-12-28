'use strict';
const {randomBytes,timingSafeEqual}=require('node:crypto'),{Types:{ObjectId}}=require('mongoose'),bcrypt=require('bcrypt');
const {exact,normalizeStaffEmail,syntheticKey}=require('./policy'),{matchedStep}=require('./mfa-crypto'),{ownerCrypto,SESSION_TTL}=require('./production-auth-core');
const {assertPrivateOwnerSessionGate,assertPrivateMemberSessionGate}=require('./private-pilot-runtime');
const {staffRoles}=require('../institution/membership-policy');
const {digest,decryptSecret}=ownerCrypto;
const MEMBERSHIP_SESSIONS=new WeakMap(),CASEWORK_SESSIONS=new WeakMap();
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const password=v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v,'utf8')<=72&&!v.includes('\u0000');
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v),random=()=>randomBytes(32).toString('base64url'),oid=()=>new ObjectId();
const integer=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&/^[a-f0-9]{64}$/.test(a)&&/^[a-f0-9]{64}$/.test(b)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
const fail=()=>{throw Object.assign(Error('AUTH_UNAVAILABLE'),{code:'AUTH_UNAVAILABLE'});};
async function createIdentitySession({gate,materials}={},member=false){
 const authorize=(member?assertPrivateMemberSessionGate:assertPrivateOwnerSessionGate)(gate,materials),initial=await authorize(),connection=initial.connection,org=new ObjectId(initial.institutionId),identity=new ObjectId(initial.identityId),keys=Object.fromEntries(Object.entries(materials).map(([k,v])=>[k,Buffer.from(v)])),dummyHash=await bcrypt.hash(random(),12);let disposed=false;
 const c=n=>connection.db.collection('pilot_'+n),domain=member?'private-member-v8':'private-owner-v8',sessionDigest=(kind,v)=>digest(keys.session,domain+':'+initial.origin+':'+initial.institutionId+':'+initial.identityId+':'+kind,v);
 async function ready(session,write=false){if(disposed)fail();const view=await authorize({session,write});if(view.connection!==connection||view.identityId!==initial.identityId||view.institutionId!==initial.institutionId||view.origin!==initial.origin||view.purpose!==initial.purpose)fail();return view;}
 async function txn(fn){const s=await connection.startSession();try{return await s.withTransaction(()=>fn(s),{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}finally{await s.endSession();}}
 async function limit(kind,v,max,now,windowMs=900000){if(![900000,86400000].includes(windowMs))fail();const windowStart=new Date(Math.floor(now/windowMs)*windowMs),keyHash=digest(keys.rate,domain+':'+kind,v),r=c('rate_limits');let row;try{row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1},$setOnInsert:{_id:oid(),expiresAt:new Date(windowStart.valueOf()+windowMs)}},{upsert:true,returnDocument:'after'});}catch(e){if(e?.code!==11000)fail();row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1}},{returnDocument:'after'});}if(!row||!integer(row.hits)||row.hits>max)fail();}
 function accountOK(a,now){return a&&String(a._id)===initial.identityId&&a.disabled===false&&typeof a.canonicalEmail==='string'&&normalizeStaffEmail(a.canonicalEmail)===a.canonicalEmail&&!syntheticKey(a.canonicalEmail)&&a.emailVerifiedAt instanceof Date&&a.emailVerifiedAt.valueOf()<=now&&integer(a.sessionVersion)&&integer(a.emailRevision)&&integer(a.fence);}
 async function owner(s,now,write=false){const a=await c('accounts').findOne({_id:identity,disabled:false},{session:s});if(!accountOK(a,now))fail();const g=await c('owner_grants').findOne({institutionId:org,identityId:identity,active:true},{session:s}),m=await c('owner_authorities').findOne({institutionId:org,identityId:identity,active:true,role:'InstitutionAdmin'},{session:s});for(const [name,row] of [['owner_grants',g],['owner_authorities',m]]){if(!row||!(row.verifiedAt instanceof Date)||row.verifiedAt.valueOf()>now||!integer(row.revision)||!integer(row.fence))fail();if(write){const ret=await c(name).updateOne({_id:row._id,institutionId:org,identityId:identity,active:true,revision:row.revision,fence:row.fence},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});if(ret.modifiedCount!==1)fail();}}return {a,g,m};}
 // A signed member session is not itself a role or an enrollment. Until
 // separately approved membership exists, only account context is returned.
 async function memberPrincipal(s,now,write=false){
  const a=await c('accounts').findOne({_id:identity,disabled:false},{session:s});if(!accountOK(a,now))fail();
  if(await c('owner_grants').findOne({institutionId:org,identityId:identity},{session:s,projection:{_id:1}}))fail();
  const staff=initial.purpose==='staff-account',name=staff?'memberships':'enrollments',other=staff?'enrollments':'memberships';
  if(await c(other).findOne({institutionId:org,identityId:identity,active:true},{session:s,projection:{_id:1}}))fail();
  const r=await c(name).findOne({institutionId:org,identityId:identity,active:true,revokedAt:null},{session:s});
  if(!r)return {a,access:'pending',role:null};
  if(!(r.verifiedAt instanceof Date)||r.verifiedAt.valueOf()>now||!integer(r.revision)||!integer(r.fence))fail();
  const gid=staff?r.issuerGrantId:r.reviewAuthorityGrantId,mid=staff?r.issuerMembershipId:r.reviewerMembershipId;
  const g=await c('owner_grants').findOne({_id:gid,institutionId:org,active:true},{session:s}),m=g&&await c('owner_authorities').findOne({_id:mid,institutionId:org,identityId:g.identityId,active:true,role:'InstitutionAdmin'},{session:s});
  if(!g||!m||String(g.identityId)===initial.identityId||![g.verifiedAt,m.verifiedAt].every(v=>v instanceof Date&&v.valueOf()<=now)||!integer(g.revision)||!integer(m.revision)||staff&&(g.revision!==r.issuerGrantRevision||m.revision!==r.issuerMembershipRevision))fail();
  if(staff){
   if(!staffRoles.includes(r.role))fail();
   const i=await c('invites').findOne({_id:r.sourceInvitationId,institutionId:org,targetIdentityId:identity,role:r.role,state:'accepted',open:false,issuerGrantId:g._id,issuerGrantRevision:r.issuerGrantRevision,issuerMembershipId:m._id,issuerMembershipRevision:r.issuerMembershipRevision,'acceptanceReceipt.membershipId':r._id,'acceptanceReceipt.identityId':identity},{session:s});
   if(!i||!(i.consumedAt instanceof Date)||i.consumedAt.valueOf()>now||i.emailProofPurpose!=='staff-invite-email-verification'||!(i.emailProofConsumedAt instanceof Date))fail();
  }else{
   const d=await c('departments').findOne({_id:r.departmentId,institutionId:org,active:true,disabledAt:null},{session:s});
   const p=await c('pending').findOne({_id:r.sourcePendingId,institutionId:org,identityId:identity,departmentId:r.departmentId,state:'enrollment_activated','activationReceipt.enrollmentId':r._id,'activationReceipt.identityId':identity,'activationReceipt.approvedRevision':r.approvedRevision,'review.authorityGrantId':g._id,'review.reviewerMembershipId':m._id,'review.reviewerId':r.reviewerId,'review.decision':'approve'},{session:s});
   if(!d||!p||p.review.authorityGrantRevision!==g.revision||p.review.reviewerMembershipRevision!==m.revision||String(g.identityId)!==String(r.reviewerId)||!await c('school_signers').findOne({_id:p.review.eligibilitySignerId,institutionId:org,purpose:'eligibility',active:true,revision:p.review.eligibilitySignerRevision},{session:s}))fail();
  }
  if(write){const changed=await c(name).updateOne({_id:r._id,institutionId:org,identityId:identity,active:true,revision:r.revision,fence:r.fence,revokedAt:null},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});if(changed.modifiedCount!==1)fail();}
  return {a,access:'active',role:staff?r.role:'Student',relationId:String(r._id),revision:r.revision,...(!staff?{departmentId:String(r.departmentId)}:{})};
 }
 const principal=(s,now,write=false)=>member?memberPrincipal(s,now,write):owner(s,now,write);
 async function credentials(body,now){const a=await c('accounts').findOne({_id:identity,canonicalEmail:body.email,disabled:false}),r=a&&await c('credentials').findOne({identityId:identity,active:true});let passwordMatches=false,step=null,seed;try{passwordMatches=await bcrypt.compare(body.password,r?.passwordHash||dummyHash);if(r?.mfaKeyVersion===1){seed=decryptSecret(r.mfaCipher,keys.mfa,initial.identityId);step=matchedStep(seed,body.authenticatorCode,now,r.lastStep);}}catch{fail();}finally{seed?.fill(0);}if(!passwordMatches||step===null||!accountOK(a,now)||!r)fail();return {a,r,step};}
 async function consume(s,p,now){const {a}=await principal(s,now,true);if(a.canonicalEmail!==p.a.canonicalEmail||a.sessionVersion!==p.a.sessionVersion||a.emailRevision!==p.a.emailRevision||Math.abs(Math.floor(now/30000)-p.step)>1||p.step<=p.r.lastStep)fail();const changed=await c('accounts').updateOne({_id:identity,canonicalEmail:a.canonicalEmail,disabled:false,sessionVersion:a.sessionVersion,emailRevision:a.emailRevision,fence:a.fence},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});if(changed.modifiedCount!==1)fail();const used=await c('credentials').updateOne({_id:p.r._id,identityId:identity,active:true,passwordHash:p.r.passwordHash,mfaCipher:p.r.mfaCipher,mfaKeyVersion:1,lastStep:p.r.lastStep},{$set:{lastStep:p.step,updatedAt:new Date(now)}},{session:s});if(used.modifiedCount!==1)fail();return a;}
 async function audit(event,now,s){await c('audit').insertOne({_id:oid(),institutionId:org,actorId:identity,subjectId:identity,event,outcome:'success',createdAt:new Date(now)},{session:s});}
 async function login(body){if(!exact(body,['email','password','authenticatorCode'])||!password(body.password)||!code(body.authenticatorCode)||typeof body.email!=='string'||normalizeStaffEmail(body.email)!==body.email||syntheticKey(body.email))fail();const {now}=await ready();await limit('login',initial.identityId,8,now);const proof=await credentials(body,now);return txn(async s=>{const {now:at,expiresAt:releaseEnd}=await ready(s,true);const a=await consume(s,proof,at),bearer=random(),csrf=random(),date=new Date(at),expiresAt=new Date(Math.min(at+SESSION_TTL,releaseEnd));if(expiresAt.valueOf()-at<30000)fail();await c('sessions').insertOne({_id:oid(),identityId:identity,tokenDigest:sessionDigest('bearer',bearer),csrfDigest:sessionDigest('csrf',csrf),sessionVersion:a.sessionVersion,authMethod:'password_totp',mfaVerifiedAt:date,createdAt:date,expiresAt,revokedAt:null},{session:s});await audit('login',at,s);return {bearer,csrf,expiresAt};});}
 async function session(bearer,csrf,now,s,write=false){if(!token(bearer)||csrf!==undefined&&!token(csrf))fail();const context=await principal(s,now,write),{a}=context,row=await c('sessions').findOne({identityId:identity,tokenDigest:sessionDigest('bearer',bearer),revokedAt:null,sessionVersion:a.sessionVersion,authMethod:'password_totp',expiresAt:{$gt:new Date(now)}},{session:s});if(!row||!(row.createdAt instanceof Date)||!(row.mfaVerifiedAt instanceof Date)||!(row.expiresAt instanceof Date)||row.createdAt.valueOf()>now||row.mfaVerifiedAt.valueOf()>now||row.expiresAt.valueOf()<=now||row.expiresAt-row.createdAt>SESSION_TTL||csrf!==undefined&&!eq(row.csrfDigest,sessionDigest('csrf',csrf)))fail();if(!await c('credentials').findOne({identityId:identity,active:true,mfaKeyVersion:1},{session:s,projection:{_id:1}}))fail();return {row,...context};}
 async function current(bearer){return txn(async s=>{const {now}=await ready(s),context=await session(bearer,undefined,now,s),{row,g,m}=context;const common={identityId:initial.identityId,institutionId:initial.institutionId,expiresAt:row.expiresAt};return member?{...common,purpose:initial.purpose,access:context.access,role:context.role,...(context.access==='active'?{relationId:context.relationId,revision:context.revision,...(context.departmentId?{departmentId:context.departmentId}:{})}:{})}:{...common,role:'InstitutionAdmin',grantRevision:g.revision,authorityRevision:m.revision};});}
 async function logout(bearer,csrf){if(!token(csrf))fail();return txn(async s=>{const {now}=await ready(s,true),{row}=await session(bearer,csrf,now,s,true);const ret=await c('sessions').updateOne({_id:row._id,identityId:identity,revokedAt:null,sessionVersion:row.sessionVersion},{$set:{revokedAt:new Date(now)}},{session:s});if(ret.modifiedCount!==1)fail();await audit('logout',now,s);return {status:'revoked'};});}
 async function revokeAll(bearer,csrf,body){if(!token(csrf)||!exact(body,['currentPassword','authenticatorCode'])||!password(body.currentPassword)||!code(body.authenticatorCode))fail();const {now}=await ready(),{a}=await txn(s=>session(bearer,csrf,now,s));await limit('revoke',initial.identityId,5,now);const proof=await credentials({email:a.canonicalEmail,password:body.currentPassword,authenticatorCode:body.authenticatorCode},now);return txn(async s=>{const {now:at}=await ready(s,true);await session(bearer,csrf,at,s);const account=await consume(s,proof,at);if(!integer(account.sessionVersion))fail();const changed=await c('accounts').updateOne({_id:identity,disabled:false,sessionVersion:account.sessionVersion},{$inc:{sessionVersion:1},$set:{updatedAt:new Date(at)}},{session:s});if(changed.modifiedCount!==1)fail();await audit('session_revoked',at,s);return {status:'revoked'};});}
 const safe=fn=>async(...a)=>{try{return await fn(...a);}catch{fail();}};
 const core=Object.freeze({login:safe(login),current:safe(current),logout:safe(logout),revokeAll:safe(revokeAll),dispose(){disposed=true;MEMBERSHIP_SESSIONS.delete(core);CASEWORK_SESSIONS.delete(core);for(const k of Object.values(keys))k.fill(0);}});
 MEMBERSHIP_SESSIONS.set(core,async(scope,material)=>{
  if(disposed||!Buffer.isBuffer(material)||material.length!==32||Object.values(keys).some(k=>k.equals(material))||scope.institutionId!==initial.institutionId||member&&scope.purpose!==(initial.purpose==='staff-account'?'staff-invite-email-verification':'student-email-verification'))fail();
  let at=initial.now;
  async function scopedReady(s,write=false){
   const view=await ready(s,write),provider=await scope.authorize();
   if(view.now<at||view.origin!==provider.origin||view.bindingDigest!==provider.bindingDigest||view.releaseKeyDigest!==provider.releaseKeyDigest||Math.abs(view.now-provider.now)>10000)fail();
   provider.assertMailboxKeys(material);at=view.now;
   if(member){const row=await c('accounts').findOne({_id:identity,disabled:false},{session:s});if(!accountOK(row,at)||row.canonicalEmail!==scope.email)fail();}
   return view;
  }
  await scopedReady();
  const realAccount=(a,now)=>Boolean(a&&a.disabled===false&&typeof a.canonicalEmail==='string'&&normalizeStaffEmail(a.canonicalEmail)===a.canonicalEmail&&!syntheticKey(a.canonicalEmail)&&a.emailVerifiedAt instanceof Date&&a.emailVerifiedAt.valueOf()<=now&&integer(a.sessionVersion)&&integer(a.emailRevision)&&integer(a.fence));
  const membershipAudit=(s,event,outcome,now,actorId,institutionId,subjectId)=>c('audit').insertOne({_id:oid(),institutionId,actorId,subjectId,event,outcome,createdAt:new Date(now)},{session:s});
  const membershipTxn=fn=>txn(async s=>{await scopedReady(s,true);return fn(s);});
  const baseRegistry=require('./production-registry').createPilotRegistry({platformPublicKey:initial.platformPublicKey,mailboxPublicKey:initial.providerPublicKey,collection:c,ready:scopedReady,time:()=>at,txn:membershipTxn,audit:membershipAudit,oid,objectId:v=>new ObjectId(v),deny:fail});
  const registry=Object.freeze({school:baseRegistry.school,department:baseRegistry.department,signer:async(s,org,purpose,now,write,expected)=>{
   if(purpose!=='eligibility')fail();const result=await baseRegistry.signer(s,org,purpose,now,write,expected);
   // A records signer must be independent of the school-owner/provisioning keys.
   if(await c('school_signers').findOne({institutionId:org,active:true,purpose:{$in:['owner','provisioning']},fingerprint:result.row.fingerprint},{session:s,projection:{_id:1}}))fail();
   return result;
  }});
  return {member,capabilities:{registry,collection:c,ready:scopedReady,time:()=>at,txn:membershipTxn,session:(s,bearer,csrf,now)=>session(bearer,csrf,now,s),credentials:(email,password,authenticatorCode)=>credentials({email,password,authenticatorCode},at),consumeCredential:consume,audit:membershipAudit,limit,currentAccount:realAccount,deny:fail,oid,objectId:v=>new ObjectId(v),password}};
 });
 if(member)CASEWORK_SESSIONS.set(core,async()=>{
  let at=initial.now;
  const caseReady=async(s,write=false)=>{const view=await ready(s,write);if(view.now<at)fail();at=view.now;return view;};
  await caseReady();
  const caseTxn=fn=>txn(async s=>{await caseReady(s,true);return fn(s);});
  const currentAccount=(a,now)=>Boolean(a&&a.disabled===false&&typeof a.canonicalEmail==='string'&&normalizeStaffEmail(a.canonicalEmail)===a.canonicalEmail&&!syntheticKey(a.canonicalEmail)&&a.emailVerifiedAt instanceof Date&&a.emailVerifiedAt.valueOf()<=now&&integer(a.sessionVersion)&&integer(a.emailRevision)&&integer(a.fence));
  const registry=require('./production-registry').createPilotRegistry({platformPublicKey:initial.platformPublicKey,mailboxPublicKey:initial.providerPublicKey,collection:c,ready:caseReady,time:()=>at,txn:caseTxn,audit:()=>fail(),oid,objectId:v=>new ObjectId(v),deny:fail});
  return {scope:{institutionId:initial.institutionId,kind:initial.purpose==='student-account'?'student':'staff'},capabilities:{collection:c,registry,ready:caseReady,time:()=>at,txn:caseTxn,session:async(s,bearer,csrf,now)=>{const r=await session(bearer,csrf,now,s,true);if(r.access!=='active')fail();return r;},currentAccount,deny:fail,oid,objectId:v=>new ObjectId(v)}};
 });
 return core;
}
const createPrivateOwnerSession=options=>createIdentitySession(options),createPrivateMemberSession=options=>createIdentitySession(options,true);
async function privateMembershipCapabilities(core,delivery,material){
 const bound=MEMBERSHIP_SESSIONS.get(core);if(!bound)fail();
 const scope=require('../notifications/canonical-brevo-live').assertCanonicalMembershipDelivery(delivery);
 return bound(scope,material);
}
async function privateCaseworkCapabilities(core){const bound=CASEWORK_SESSIONS.get(core);if(!bound)fail();return bound();}
module.exports={createPrivateOwnerSession,createPrivateMemberSession,privateMembershipCapabilities,privateCaseworkCapabilities};
