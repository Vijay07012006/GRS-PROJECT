'use strict';
// Edge-only in-memory synthetic delivery and independent operator receipts.
// No external sender, no HTTP mount, no caller-supplied key or recipient list.
const {createHmac,timingSafeEqual,randomBytes,sign}=require('node:crypto');
const {Types:{ObjectId}}=require('mongoose');
const {assertEdgePreviewContext}=require('./edge-preview-context');
const {isEdgeCanonicalPilotAuth}=require('./production-auth-core');
const {isEdgeFixtureMaterial,fixtureEmails}=require('./edge-preview-fixture');
const {createOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {createProvisioningCapture,provisioningPayload,TTL}=require('./production-account-provisioning');
const {createMembershipCapture,eligibilityPayload}=require('./production-memberships');
const {createAccountSecurityCapture}=require('./production-account-security');
const {proofPayload,PROOF_TTL}=require('./production-owner-proof');
const {keyString}=require('./production-registry');
const {ACTIVATION_WINDOW_MS,reviewable}=require('./pending-student-review-policy');
const {matchesEmailChallenge}=require('./email-challenge');
const {exact,id}=require('./policy');
const OWNER='mailbox-owner-possession',STAFF='staff-invite-email-verification',STUDENT='student-email-verification',OLD='canonical-email-change-old',NEW='canonical-email-change-new';
const staff=fixtureEmails.slice(1,5),students=fixtureEmails.slice(5),owner=fixtureEmails[0];
const refuse=()=>{throw Error('EDGE_OPERATOR_REFUSED');};
const tok=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
const digestOK=(a,b)=>typeof a==='string'&&/^[a-f0-9]{64}$/.test(a)&&timingSafeEqual(Buffer.from(a,'hex'),Buffer.from(b,'hex'));
function allowedEdgeMailbox(email,purpose){
 return purpose===OWNER?email===owner:purpose==='staff-account'||purpose===STAFF?staff.includes(email):purpose==='student-account'||purpose===STUDENT?students.includes(email):[OLD,NEW].includes(purpose)&&fixtureEmails.includes(email);
}
async function createEdgeFixtureOperator({context,connection,fixture}={}){
 let core,closed=false;const messages=new Map(),busy=new Set(),issued=new Map();
 const rates={read:{start:0,count:0,max:40},proof:{start:0,count:0,max:12}};
 const origin=await assertEdgePreviewContext(context,connection).catch(refuse);
 if(!isEdgeFixtureMaterial(fixture,context,connection,origin))refuse();
 const institutionId=new ObjectId(fixture.institutionId),departmentId=new ObjectId(fixture.departmentId);
 const db=connection.db,c=n=>db.collection('pilot_'+n);
 const now=()=>{const n=Date.now();if(!Number.isSafeInteger(n)||n<0)refuse();return n;};
 function bound(){return !closed&&core&&isEdgeCanonicalPilotAuth(core,context,connection,origin)&&isEdgeFixtureMaterial(fixture,context,connection,origin);}
 async function ready(){if(!bound()||await assertEdgePreviewContext(context,connection,origin)!==origin||!bound())refuse();}
 async function bindCore(candidate){if(closed||core||!isEdgeCanonicalPilotAuth(candidate,context,connection,origin)||!isEdgeFixtureMaterial(fixture,context,connection,origin))refuse();core=candidate;await ready();}
 function clean(at){for(const [k,v] of messages)if(v.expiresAt<=at)messages.delete(k);for(const [k,v] of issued)if(v<=at)issued.delete(k);}
 function rate(kind,at){const r=rates[kind],start=Math.floor(at/60000);if(r.start!==start){r.start=start;r.count=0;}if(++r.count>r.max)refuse();}
 async function one(name,q){const rows=await c(name).find(q).limit(2).toArray();if(rows.length!==1)refuse();return rows[0];}
 async function school(){await one('institutions',{_id:institutionId,active:true,revision:0});}
 async function department(){await school();await one('departments',{_id:departmentId,institutionId,active:true,revision:0});}
 async function signer(purpose){await school();return one('school_signers',{institutionId,purpose,active:true,revision:0,publicKey:keyString(fixture.keys[purpose].publicKey)});}
 function keyed(label,fn){const key=fixture.derive(label);try{return fn(key);}finally{key.fill(0);}}
 const h=(key,domain,value)=>createHmac('sha256',key).update(domain+value).digest('hex');
 // Exactly one matching durable prepared/awaiting challenge, exact expiry,
 // recipient, scope and cryptographic code digest. The internal sender
 // callback cannot invent a message or replace an active proof.
 async function match(m,phase,at,rowId){
  const states=phase==='capture'?['prepared']:phase==='read'?['awaiting_code']:['prepared','awaiting_code'],filter=rowId?{_id:rowId}:{};
  if(m.expiresAt<=at||!allowedEdgeMailbox(m.email,m.purpose))refuse();
  if(m.purpose===OWNER){
   await signer('owner');
   const r=await one('owner_mailbox_proofs',{...filter,institutionId,purpose:OWNER,challengeId:m.requestId,state:{$in:states},expiresAt:new Date(m.expiresAt),consumedAt:null,verifiedAt:null,attempts:{$lt:5}});
   const p=await one('owner_ceremonies',{_id:r.ceremonyRecordId,ceremonyId:r.ceremonyId,institutionId,email:m.email,state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(at)}});
   if(!keyed('mailbox-proof',k=>digestOK(r.emailDigest,h(k,'grs:pilot-owner-mailbox:v4:email:',m.email))&&digestOK(r.digest,h(k,'grs:pilot-owner-mailbox:v4:otp:',JSON.stringify([String(p._id),p.ceremonyId,String(institutionId),m.email,r.challengeId,m.expiresAt,m.otp])))))refuse();
   return r._id;
  }
  if(['staff-account','student-account'].includes(m.purpose)){
   await signer('provisioning');
   const r=await one('account_provisioning',{...filter,institutionId,approvalId:m.requestId,email:m.email,purpose:m.purpose,state:{$in:states},expiresAt:new Date(m.expiresAt),consumedAt:null,verifiedAt:null,attempts:{$lt:5}});
   if(!keyed('provisioning',k=>digestOK(r.otpDigest,h(k,'grs:pilot-account-provisioning:v1:otp:',JSON.stringify([r.approvalId,String(institutionId),m.email,m.purpose,m.expiresAt,m.otp])))))refuse();
   return r._id;
  }
  if([STAFF,STUDENT].includes(m.purpose)){
   if(m.institutionId!==String(institutionId))refuse();
   if(m.purpose===STUDENT)await department();else await school();
   const staffInvite=m.purpose===STAFF,r=await one(staffInvite?'invites':'pending',{...filter,institutionId,...(staffInvite?{targetEmail:m.email,open:true}:{departmentId,email:m.email}),state:{$in:states},'challenge.challengeId':m.requestId,'challenge.expiresAt':m.expiresAt,'challenge.consumedAt':null,'challenge.attempts':{$lt:5}});
   const ctx={institutionId:String(institutionId),pendingId:String(r._id),purpose:m.purpose,email:m.email};
   if(!keyed('membership-proof',k=>matchesEmailChallenge(k,ctx,r.challenge,m.otp,at)))refuse();return r._id;
  }
  const side=m.purpose===OLD?'old':'new',proof=side+'Proof',r=await one('email_changes',{...filter,_id:new ObjectId(m.requestId),[side+'Email']:m.email,[side+'VerifiedAt']:null,state:{$in:phase==='capture'?['prepared']:phase==='read'?['awaiting_codes']:['prepared','awaiting_codes']},open:true,expiresAt:new Date(m.expiresAt),[proof+'.consumedAt']:null,[proof+'.attempts']:{$lt:5}});
  const a=await one('accounts',{_id:r.identityId,canonicalEmail:r.oldEmail,emailRevision:r.oldEmailRevision,sessionVersion:r.oldSessionVersion,disabled:false});
  if(!fixtureEmails.includes(a.canonicalEmail)||!fixtureEmails.includes(r.newEmail))refuse();
  await one('sessions',{_id:r.sessionId,identityId:r.identityId,sessionVersion:r.oldSessionVersion,revokedAt:null,expiresAt:{$gt:new Date(at)}});
  const ctx={identityId:String(r.identityId),pendingId:String(r._id),purpose:m.purpose,email:m.email};
  if(!keyed('account-proof',k=>matchesEmailChallenge(k,ctx,r[proof],m.otp,at)))refuse();return r._id;
 }
 async function capture(m){
  const at=now(),key=m?.purpose+':'+m?.email;
  try{
   const member=[STAFF,STUDENT].includes(m?.purpose);
   if(!exact(m,member?['email','institutionId','purpose','otp','expiresAt','requestId']:['email','purpose','otp','expiresAt','requestId'])||!allowedEdgeMailbox(m.email,m.purpose)||!code(m.otp)||!Number.isSafeInteger(m.expiresAt)||m.expiresAt<=at||m.expiresAt-at>600000||(member&&(m.institutionId!==String(institutionId)||typeof m.requestId!=='string'||! /^[a-f0-9]{48}$/.test(m.requestId)))||(!member&&(m.purpose===OWNER?typeof m.requestId!=='string'||!/^[a-f0-9]{48}$/.test(m.requestId):[OLD,NEW].includes(m.purpose)?!id(m.requestId):!tok(m.requestId)))||busy.has(key))return false;
   busy.add(key);try{await ready();clean(at);if(messages.size>=40)return false;
    const rowId=await match(m,'capture',at),prior=messages.get(key);
    if(prior){
     const table=prior.purpose===OWNER?'owner_mailbox_proofs':['staff-account','student-account'].includes(prior.purpose)?'account_provisioning':prior.purpose===STAFF?'invites':prior.purpose===STUDENT?'pending':'email_changes';
     const old=await one(table,{_id:prior.rowId});
     // Replace only a definitively terminal previous row, never on lookup failure.
     if(!['delivery_failed','locked','verified','consumed','completed','revoked','email_verified','accepted','review_approved','review_denied','enrollment_activated','changed','expired'].includes(old.state))return false;
    }
    await ready();if(now()>=m.expiresAt)return false;
    messages.set(key,{...m,rowId});return true;
   }finally{busy.delete(key);}
  }catch{return false;}
 }
 async function readMailbox(body){const at=now();rate('read',at);if(!exact(body,['email','purpose'])||!allowedEdgeMailbox(body.email,body.purpose))refuse();const key=body.purpose+':'+body.email;if(busy.has(key))refuse();
  busy.add(key);try{await ready();clean(at);const m=messages.get(key);if(!m)refuse();await match(m,'read',now(),m.rowId);await ready();if(now()>=m.expiresAt||messages.get(key)!==m)refuse();messages.delete(key);return {code:m.otp,expiresAt:m.expiresAt,syntheticOnly:true};}catch{refuse();}finally{busy.delete(key);}
 }
 async function issueProof(body){
  const at=now();rate('proof',at);await ready();clean(at);let payload,key,encoder,ref;
  if(exact(body,['kind','email','ceremonyId'])&&body.kind==='owner'&&body.email===owner&&tok(body.ceremonyId)){
   await signer('owner');const p=await one('owner_ceremonies',{institutionId,email:owner,ceremonyId:body.ceremonyId,state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(at)}});
   const proof=await one('owner_mailbox_proofs',{ceremonyRecordId:p._id,ceremonyId:p.ceremonyId,institutionId,purpose:OWNER,state:'verified',consumedAt:null,expiresAt:{$gt:new Date(at)},digest:{$exists:false}});if(!(proof.verifiedAt instanceof Date)||proof.verifiedAt.valueOf()>at)refuse();
   payload={purpose:'institution-owner-approval',institutionId:String(institutionId),email:owner,ceremonyId:p.ceremonyId,issuedAt:at,expiresAt:at+PROOF_TTL};key=fixture.keys.owner.privateKey;encoder=proofPayload;ref='owner:'+p.ceremonyId;
  }else if(exact(body,['kind','email','purpose'])&&body.kind==='provisioning'&&['staff-account','student-account'].includes(body.purpose)&&allowedEdgeMailbox(body.email,body.purpose)){
   await signer('provisioning');const grant=await one('owner_grants',{institutionId,active:true});await one('owner_authorities',{institutionId,identityId:grant.identityId,active:true,role:'InstitutionAdmin'});const ownerAccount=await one('accounts',{_id:grant.identityId,disabled:false});if(!fixtureEmails.includes(ownerAccount.canonicalEmail))refuse();
   if(await c('accounts').findOne({canonicalEmail:body.email}))refuse();
   if(await c('account_provisioning').findOne({institutionId,email:body.email,state:{$in:['prepared','awaiting_code','verified']},expiresAt:{$gt:new Date(at)}}))refuse();
   payload={purpose:body.purpose,institutionId:String(institutionId),email:body.email,approvalId:randomBytes(32).toString('base64url'),issuedAt:at,expiresAt:at+TTL};key=fixture.keys.provisioning.privateKey;encoder=provisioningPayload;ref='provision:'+body.email;
  }else if(exact(body,['kind','pendingId','decision'])&&body.kind==='eligibility'&&id(body.pendingId)&&['approve','deny'].includes(body.decision)){
   await department();await signer('eligibility');const pending=await one('pending',{_id:new ObjectId(body.pendingId),institutionId,departmentId,state:'email_verified'});
   if(!students.includes(pending.email)||!reviewable(pending,at))refuse();const a=await one('accounts',{_id:pending.identityId,canonicalEmail:pending.email,emailRevision:pending.emailRevision,sessionVersion:pending.sessionVersion,disabled:false});
   payload={institutionId:String(institutionId),departmentId:String(departmentId),pendingId:String(pending._id),identityId:String(a._id),email:pending.email,emailRevision:a.emailRevision,sessionVersion:a.sessionVersion,expectedRevision:pending.revision,decision:body.decision,reason:body.decision==='approve'?'enrollment_verified':'ineligible',issuedAt:at,expiresAt:at+ACTIVATION_WINDOW_MS};key=fixture.keys.eligibility.privateKey;encoder=eligibilityPayload;ref='eligibility:'+body.pendingId+':'+pending.revision;
  }else refuse();
  if(issued.has(ref)||issued.size>=64||busy.has(ref))refuse();busy.add(ref);try{await ready();if(issued.has(ref)||issued.size>=64||now()>=payload.expiresAt)refuse();const signature=sign(null,encoder(payload),key).toString('base64url');issued.set(ref,payload.expiresAt);return {payload,signature};}finally{busy.delete(ref);}
 }
 async function contextDTO(){await ready();await department();for(const p of ['owner','provisioning','eligibility'])await signer(p);return {syntheticOnly:true,institutionId:String(institutionId),departmentId:String(departmentId),emails:fixtureEmails};}
 const deliveries=Object.freeze({mailbox:createOwnerMailboxCapture({capture}),membership:createMembershipCapture(capture),provisioning:createProvisioningCapture(capture),account:createAccountSecurityCapture(capture)});
 return Object.freeze({deliveries,bindCore,context:contextDTO,readMailbox,issueProof,dispose(){closed=true;core=null;messages.clear();busy.clear();issued.clear();}});
}
module.exports={createEdgeFixtureOperator,allowedEdgeMailbox};
