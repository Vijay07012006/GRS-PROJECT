'use strict';
const express=require('express'),helmet=require('helmet'),{timingSafeEqual}=require('node:crypto'),{isIP}=require('node:net');
const {readPrivatePilotConfig}=require('../config/private-pilot-config');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {assertAuthenticatedPilotPrincipal}=require('../config/production-principal-verification');
const {MARKER,MARKER_ID,SCOPE,assertMarker}=require('./private-pilot-catalog');
const refuse=()=>{throw Error('Private pilot startup refused');};
const REMOTE=ip=>typeof ip==='string'&&ip.startsWith('::ffff:')?ip.slice(7):ip;
function authorizeHealth(req,config){
 const host=new URL(config.origin).host,ip=REMOTE(req.socket?.remoteAddress),forwarded=req.get('x-forwarded-for'),origin=req.get('origin'),auth=req.get('authorization');
 if(!config.proxyIps.includes(ip)||req.get('host')!==host||req.get('x-forwarded-proto')!=='https'||
   (req.get('x-forwarded-host')!==undefined&&req.get('x-forwarded-host')!==host)||(req.get('x-forwarded-port')!==undefined&&req.get('x-forwarded-port')!=='443')||
   req.get('forwarded')!==undefined||req.get('x-real-ip')!==undefined||typeof forwarded!=='string'||!isIP(forwarded)||origin!==undefined&&origin!==config.origin||
   typeof auth!=='string'||! /^Bearer [a-f0-9]{64}$/.test(auth))return false;
 return timingSafeEqual(Buffer.from(auth.slice(7),'hex'),Buffer.from(config.healthKey,'hex'));
}
async function openPrivateRuntime(env,{connect,clock=Date.now}={}){
 const config=readPrivatePilotConfig(env,'runtime'),verified=await connectVerifiedPilot(config,'runtime',connect?{connect}:{});
 const {connection,replicaSet}=verified;
 async function ready(recheck=true){
  if(recheck)await assertAuthenticatedPilotPrincipal(connection,{host:config.host,kind:'runtime',expectedReplicaSet:replicaSet});
  const now=clock();if(!Number.isSafeInteger(now)||now<0)refuse();
  const marker=await connection.db.collection(MARKER).findOne({_id:MARKER_ID});
  if(await connection.db.collection(MARKER).countDocuments({},{limit:2})!==1)refuse();
  assertMarker(marker,config,replicaSet,'ready',now);
 }
 try{
  // Principal already verified by connector. App and routes do not exist
  // until exact signed real marker and private activation digest pass.
  await ready(false);
  const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
  app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"]}}}));
  app.use((_req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');next();});
  app.get('/health/private',async(req,res)=>{
   if(!authorizeHealth(req,config))return res.status(403).json({error:'UNAVAILABLE'});
   try{await ready();return res.json({status:'ready',scope:SCOPE});}catch{return res.status(503).json({error:'UNAVAILABLE'});}
  });
  // Deliberately no public health, owner, auth, staff, student, legacy or
  // arbitrary route injection. Health-only certificate cannot approve them.
  app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));
  return {app,port:config.port,scope:SCOPE,close:verified.close};
 }catch{await verified.close().catch(()=>{});refuse();}
}
module.exports={openPrivateRuntime,authorizeHealth};

// Separate, non-mounted identity-provider boundary. A health-only marker is
// necessary but not sufficient: the independently anchored release signature
// must bind reviewer public keys, proposal and exact provider policy.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {proposalDigest,verifyIdentityReadiness}=require('./private-pilot-identity-readiness');
const PROVIDER_GATES=new WeakMap(),PROVIDER_SCOPE='private-identity-provider-v8',OWNER_ACTIVATION_SCOPE='private-owner-activation-v8',ACCOUNT_PROVISIONING_SCOPE='private-member-account-v8';
const keyDigest=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
const reservationDigest=k=>createHash('sha256').update('grs:private-provider-reservation-key:v8:').update(k).digest('hex');
const validHex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
function providerReleaseBytes(p){
 if(!exact(p,['scope','proposalDigest','registryKeyDigest','providerKeyDigest','securityKeyDigest','reservationKeyDigest','issuedAt','expiresAt'])||p.scope!==PROVIDER_SCOPE||![p.proposalDigest,p.registryKeyDigest,p.providerKeyDigest,p.securityKeyDigest,p.reservationKeyDigest].every(validHex)||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>86400000)refuse();
 return Buffer.from(JSON.stringify(['grs:private-identity-provider-release:v8',p.scope,p.proposalDigest,p.registryKeyDigest,p.providerKeyDigest,p.securityKeyDigest,p.reservationKeyDigest,p.issuedAt,p.expiresAt]),'utf8');
}
function assertProviderRelease(approval,config,proposal,keys,reservationKey,now){
 if(!exact(approval,['payload','signature'])||typeof approval.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(approval.signature))refuse();
 const p=approval.payload,b=providerReleaseBytes(p),s=Buffer.from(approval.signature,'base64url');
 if(s.toString('base64url')!==approval.signature||p.proposalDigest!==proposalDigest(proposal)||p.issuedAt<proposal.issuedAt||p.issuedAt>now||p.expiresAt>proposal.expiresAt||now>=p.expiresAt||p.reservationKeyDigest!==reservationDigest(reservationKey)||p.registryKeyDigest!==keyDigest(keys.registry)||p.providerKeyDigest!==keyDigest(keys.provider)||p.securityKeyDigest!==keyDigest(keys.security)||[p.registryKeyDigest,p.providerKeyDigest,p.securityKeyDigest].includes(keyDigest(config.releasePublicKey))||!verify(null,b,config.releasePublicKey,s))refuse();
}
const ownerActivationKeyDigest=key=>{if(!Buffer.isBuffer(key)||key.length!==32)refuse();return createHash('sha256').update('grs:private-owner-activation-key:v8:').update(key).digest('hex');};
function ownerActivationBytes(p){
 if(!exact(p,['scope','proposalDigest','providerDigest','mailboxKeyDigest','ceremonyKeyDigest','mfaKeyDigest','issuedAt','expiresAt'])||p.scope!==OWNER_ACTIVATION_SCOPE||![p.proposalDigest,p.providerDigest,p.mailboxKeyDigest,p.ceremonyKeyDigest,p.mfaKeyDigest].every(validHex)||new Set([p.mailboxKeyDigest,p.ceremonyKeyDigest,p.mfaKeyDigest]).size!==3||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>86400000)refuse();
 return Buffer.from(JSON.stringify(['grs:private-owner-activation-release:v8',p.scope,p.proposalDigest,p.providerDigest,p.mailboxKeyDigest,p.ceremonyKeyDigest,p.mfaKeyDigest,p.issuedAt,p.expiresAt]));
}
function accountProvisioningBytes(p){
 const fields=['scope','proposalDigest','providerDigest','provisioningKeyDigest','mfaKeyDigest','issuedAt','expiresAt'];
 if(!exact(p,fields)||p.scope!==ACCOUNT_PROVISIONING_SCOPE||![p.proposalDigest,p.providerDigest,p.provisioningKeyDigest,p.mfaKeyDigest].every(validHex)||p.provisioningKeyDigest===p.mfaKeyDigest||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>86400000)refuse();
 return Buffer.from(JSON.stringify(['grs:private-member-account-release:v8',...fields.map(k=>p[k])]));
}
async function openIdentityProviderBoundary(env,{proposal,receipts,keys,approval,policy,reservationKey,connect,clock=Date.now}={}){
 // Strict dedicated invocation; never accepted by health-only/legacy startup.
 // Separate reviewed operational process must load the signed receipts and
 // private key from trusted files/secret manager, never from HTTP input.
 if(env?.GRS_CANONICAL_PILOT_MODE!=='private-provider-candidate'||env.GRS_PILOT_RUNTIME_CONFIRMATION!=='PRIVATE_PROVIDER_CANDIDATE_V8'||!Buffer.isBuffer(reservationKey)||reservationKey.length!==32||typeof clock!=='function')refuse();
 const config=readPrivatePilotConfig({...env,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8'},'runtime');
 if([config.activationKey,config.healthKey,config.marker].includes(reservationKey.toString('hex')))refuse();
 const {providerPolicyDigest}=require('../notifications/canonical-brevo-live'),digest=providerPolicyDigest(policy);
 if(proposal?.providerDigest!==digest)refuse();
 const key=Buffer.from(reservationKey),stablePolicy=Object.freeze({...policy}),stableProposal=structuredClone(proposal),stableReceipts=structuredClone(receipts),stableApproval=structuredClone(approval);
 let verified,closed=false;
 let stableKeys;try{if(!exact(keys,['registry','provider','security'])||Object.values(keys).some(k=>k?.type!=='public'||k.asymmetricKeyType!=='ed25519'))refuse();stableKeys=Object.freeze(Object.fromEntries(['registry','provider','security'].map(kind=>[kind,createPublicKey({key:keys[kind].export({type:'spki',format:'der'}),format:'der',type:'spki'})])));}catch{key.fill(0);refuse();}
 const auth=async()=>{
  if(closed)refuse();const now=clock();if(!Number.isSafeInteger(now)||now<0)refuse();
  await assertAuthenticatedPilotPrincipal(verified.connection,{host:config.host,kind:'runtime',expectedReplicaSet:verified.replicaSet});
  const db=verified.connection.db,anchor=await db.collection(MARKER).findOne({_id:MARKER_ID});
  if(await db.collection(MARKER).countDocuments({},{limit:2})!==1)refuse();
  assertMarker(anchor,config,verified.replicaSet,'ready',now);
  verifyIdentityReadiness({anchor,proposal:stableProposal,receipts:stableReceipts,keys:stableKeys,now});
  assertProviderRelease(stableApproval,config,stableProposal,stableKeys,key,now);
  // Exact active institution and independent signer registry must be observed
  // before this candidate can dispatch. No callback-supplied "verified" flag.
  await assertProviderRegistry(db,stablePolicy,stableKeys.registry,stableProposal,now);
  const assertMailboxKeys=(...keys)=>{if(keys.some(k=>!Buffer.isBuffer(k)||k.length!==32||[config.activationKey,config.healthKey,config.marker,key.toString('hex')].includes(k.toString('hex'))))refuse();};
  // Delivery authorization alone is NOT authority to create a school owner.
  const assertOwnerActivation=async(receipt,materials,{session,write=false}={})=>{
   await auth();
   if(stablePolicy.mode!=='live'||stablePolicy.purpose!=='mailbox-owner-possession'||!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(receipt.signature)||!exact(materials,['mailbox','ceremony','mfa'])||write&&!session)refuse();
   assertMailboxKeys(...Object.values(materials));const p=receipt.payload,b=ownerActivationBytes(p),sig=Buffer.from(receipt.signature,'base64url'),at=clock();
   if(closed||p.proposalDigest!==proposalDigest(stableProposal)||p.providerDigest!==digest||p.issuedAt<stableProposal.issuedAt||p.issuedAt>at||p.expiresAt>stableApproval.payload.expiresAt||p.expiresAt<=at||p.mailboxKeyDigest!==ownerActivationKeyDigest(materials.mailbox)||p.ceremonyKeyDigest!==ownerActivationKeyDigest(materials.ceremony)||p.mfaKeyDigest!==ownerActivationKeyDigest(materials.mfa)||sig.toString('base64url')!==receipt.signature||!verify(null,b,config.releasePublicKey,sig))refuse();
   // Recheck current registry within the actual transaction and fence both rows
   // against concurrent school/signer changes before an owner grant is written.
   const row=await assertProviderRegistry(db,stablePolicy,stableKeys.registry,stableProposal,at,{session,write});return {row,key:stableKeys.registry,now:at};
  };
  const assertAccountProvisioning=async(receipt,materials,{session,write=false}={})=>{
   await auth();if(stablePolicy.mode!=='live'||!['staff-account','student-account'].includes(stablePolicy.purpose)||!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(receipt.signature)||!exact(materials,['provisioning','mfa'])||write&&!session)refuse();
   assertMailboxKeys(...Object.values(materials));const p=receipt.payload,b=accountProvisioningBytes(p),sig=Buffer.from(receipt.signature,'base64url'),at=clock();
   if(closed||p.proposalDigest!==proposalDigest(stableProposal)||p.providerDigest!==digest||p.issuedAt<stableProposal.issuedAt||p.issuedAt>at||p.expiresAt>stableApproval.payload.expiresAt||p.expiresAt<=at||p.provisioningKeyDigest!==ownerActivationKeyDigest(materials.provisioning)||p.mfaKeyDigest!==ownerActivationKeyDigest(materials.mfa)||sig.toString('base64url')!==receipt.signature||!verify(null,b,config.releasePublicKey,sig))refuse();
   const row=await assertProviderRegistry(db,stablePolicy,stableKeys.registry,stableProposal,at,{session,write});return {row,key:stableKeys.registry,now:at,expiresAt:p.expiresAt};
  };
  return Object.freeze({collection:db.collection('pilot_rate_limits'),now,connection:verified.connection,bindingDigest:stableProposal.bindingDigest,releaseKeyDigest:keyDigest(config.releasePublicKey),origin:config.origin,proxyIps:config.proxyIps,assertMailboxKeys,assertOwnerActivation,assertAccountProvisioning});
 };
 try{
  // Verify release signature before connecting; afterward verify authenticated
  // role before any real marker or registry read. No actual external tests.
  assertProviderRelease(stableApproval,config,stableProposal,stableKeys,key,clock());
  verified=await connectVerifiedPilot(config,'runtime',connect?{connect}:{});await auth();
  const gate=Object.freeze({scope:PROVIDER_SCOPE});PROVIDER_GATES.set(gate,{digest,keyDigest:reservationDigest(key),authorize:auth});
  return Object.freeze({gate,port:config.port,close:async()=>{closed=true;PROVIDER_GATES.delete(gate);key.fill(0);await verified.close();}});
 }catch{closed=true;key.fill(0);if(verified)await verified.close().catch(()=>{});refuse();}
}
function assertPrivateIdentityProviderGate(gate,digest,key){
 const stored=PROVIDER_GATES.get(gate);if(!stored||stored.digest!==digest||stored.keyDigest!==reservationDigest(key))refuse();return stored.authorize;
}
module.exports={...module.exports,openIdentityProviderBoundary,assertPrivateIdentityProviderGate,providerReleaseBytes,reservationDigest,PROVIDER_SCOPE,ownerActivationBytes,ownerActivationKeyDigest,OWNER_ACTIVATION_SCOPE,accountProvisioningBytes,ACCOUNT_PROVISIONING_SCOPE};

function providerRegistryDigest(institution,signer,purpose='owner'){
 if(!institution||!signer||institution.active!==true||signer.active!==true||!['owner','provisioning'].includes(purpose)||signer.purpose!==purpose||String(signer.institutionId)!==String(institution._id)||! /^[a-f0-9]{24}$/.test(String(institution._id))||! /^[a-f0-9]{24}$/.test(String(signer._id))||!Number.isSafeInteger(institution.revision)||institution.revision<0||!Number.isSafeInteger(signer.revision)||signer.revision<0||!validHex(signer.fingerprint))refuse();
 return createHash('sha256').update(JSON.stringify(['grs:private-provider-registry:v8',String(institution._id),institution.revision,String(signer._id),signer.revision,signer.fingerprint])).digest('hex');
}
async function assertProviderRegistry(db,policy,key,proposal,now,{session,write=false}={}){
 const {Types:{ObjectId}}=require('mongoose'),institutionId=new ObjectId(policy.institutionId),fingerprint=keyDigest(key),encoded=key.export({type:'spki',format:'der'}).toString('base64url');
 const institution=await db.collection('pilot_institutions').findOne({_id:institutionId,active:true,disabledAt:null},{session});
 const purpose=['staff-account','student-account','staff-invite-email-verification','student-email-verification'].includes(policy.purpose)?'provisioning':'owner';
 const signers=db.collection('pilot_school_signers'),q={institutionId,purpose,active:true,disabledAt:null};
 const signer=await signers.findOne(q,{session});
 if(!institution||!signer||await signers.countDocuments(q,{limit:2,session})!==1||signer.fingerprint!==fingerprint||signer.publicKey!==encoded||![institution.createdAt,institution.updatedAt,signer.createdAt,signer.updatedAt].every(d=>d instanceof Date&&Number.isFinite(d.valueOf())&&d.valueOf()<=now)||providerRegistryDigest(institution,signer,purpose)!==proposal.registryDigest)refuse();
 if(write){for(const [name,row] of [['pilot_institutions',institution],['pilot_school_signers',signer]]){if(!Number.isSafeInteger(row.fence)||row.fence<0||row.fence>=Number.MAX_SAFE_INTEGER)refuse();const changed=await db.collection(name).updateOne({_id:row._id,active:true,revision:row.revision,fence:row.fence,disabledAt:null},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session});if(changed.modifiedCount!==1)refuse();}}
 return signer;
}
module.exports.providerRegistryDigest=providerRegistryDigest;

// Runtime session permission is distinct from short-lived owner activation or
// email delivery permission. No provider credential or activation grant is
// accepted as authority to expose authenticated school routes.
const OWNER_SESSION_SCOPE='private-owner-session-v8',MEMBER_SESSION_SCOPE='private-member-session-v8',OWNER_SESSION_GATES=new WeakMap(),MEMBER_SESSION_GATES=new WeakMap();
const ownerSessionKeyDigest=key=>{if(!Buffer.isBuffer(key)||key.length!==32)refuse();return createHash('sha256').update('grs:private-owner-session-key:v8:').update(key).digest('hex');};
function sessionReleaseBytes(p,member=false){
 const fields=['scope','proposalDigest','institutionId','identityId',...(member?['purpose']:[]),'sessionKeyDigest','mfaKeyDigest','rateKeyDigest','issuedAt','expiresAt'];
 if(!exact(p,fields)||p.scope!==(member?MEMBER_SESSION_SCOPE:OWNER_SESSION_SCOPE)||member&&!['staff-account','student-account'].includes(p.purpose)||typeof p.institutionId!=='string'||typeof p.identityId!=='string'||! /^[a-f0-9]{24}$/.test(p.institutionId)||! /^[a-f0-9]{24}$/.test(p.identityId)||![p.proposalDigest,p.sessionKeyDigest,p.mfaKeyDigest,p.rateKeyDigest].every(validHex)||new Set([p.sessionKeyDigest,p.mfaKeyDigest,p.rateKeyDigest]).size!==3||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>7*86400000)refuse();
 return Buffer.from(JSON.stringify([member?'grs:private-member-session-release:v8':'grs:private-owner-session-release:v8',...fields.map(k=>p[k])]));
}
const ownerSessionBytes=p=>sessionReleaseBytes(p),memberSessionBytes=p=>sessionReleaseBytes(p,true);
function memberSessionSchoolBytes(p){const fields=['scope','releaseDigest','institutionId','identityId','purpose','issuedAt','expiresAt'];if(!exact(p,fields)||p.scope!=='private-member-session-school-v8'||!validHex(p.releaseDigest)||! /^[a-f0-9]{24}$/.test(p.institutionId)||! /^[a-f0-9]{24}$/.test(p.identityId)||!['staff-account','student-account'].includes(p.purpose)||!Number.isSafeInteger(p.issuedAt)||!Number.isSafeInteger(p.expiresAt)||p.issuedAt<0||p.expiresAt<=p.issuedAt||p.expiresAt-p.issuedAt>7*86400000)refuse();return Buffer.from(JSON.stringify(['grs:private-member-session-school:v8',...fields.map(k=>p[k])]));}
async function openIdentitySessionBoundary(env,{proposal,receipts,keys,approval,memberApproval,materials,connect,clock=Date.now}={},member=false){
 if(env?.GRS_CANONICAL_PILOT_MODE!==(member?'private-member-session-candidate':'private-owner-session-candidate')||env.GRS_PILOT_RUNTIME_CONFIRMATION!==(member?'PRIVATE_MEMBER_SESSION_CANDIDATE_V8':'PRIVATE_OWNER_SESSION_CANDIDATE_V8')||!exact(materials,['session','mfa','rate'])||typeof clock!=='function')refuse();
 const config=readPrivatePilotConfig({...env,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8'},'runtime');
 if(Object.values(materials).some(k=>!Buffer.isBuffer(k)||k.length!==32||[config.marker,config.activationKey,config.healthKey].includes(k.toString('hex')))||new Set(Object.values(materials).map(k=>k.toString('hex'))).size!==3)refuse();
 const proposalCopy=structuredClone(proposal),receiptsCopy=structuredClone(receipts),grant=structuredClone(approval);
 if(!exact(keys,['registry','provider','security'])||Object.values(keys).some(k=>k?.type!=='public'||k.asymmetricKeyType!=='ed25519'||keyDigest(k)===keyDigest(config.releasePublicKey))||!exact(grant,['payload','signature'])||typeof grant.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(grant.signature))refuse();
 const stableKeys=Object.freeze(Object.fromEntries(Object.entries(keys).map(([k,v])=>[k,createPublicKey({key:v.export({type:'spki',format:'der'}),format:'der',type:'spki'})]))),p=grant.payload,signature=Buffer.from(grant.signature,'base64url'),bytes=sessionReleaseBytes(p,member);
 const digests=Object.freeze(Object.fromEntries(Object.entries(materials).map(([k,v])=>[k,ownerSessionKeyDigest(v)])));
 const school=member?structuredClone(memberApproval):null;let schoolBytes,schoolSignature;
 if(member){if(!exact(school,['payload','signature'])||typeof school.signature!=='string'||! /^[A-Za-z0-9_-]{86}$/.test(school.signature))refuse();schoolBytes=memberSessionSchoolBytes(school.payload);schoolSignature=Buffer.from(school.signature,'base64url');const sp=school.payload;if(sp.releaseDigest!==createHash('sha256').update(bytes).digest('hex')||sp.institutionId!==p.institutionId||sp.identityId!==p.identityId||sp.purpose!==p.purpose||sp.issuedAt<p.issuedAt||sp.expiresAt>p.expiresAt||schoolSignature.toString('base64url')!==school.signature||!verify(null,schoolBytes,stableKeys.registry,schoolSignature))refuse();}
 const checkGrant=now=>{if(member&&(school.payload.issuedAt>now||now>=school.payload.expiresAt))refuse();if(!Number.isSafeInteger(now)||now<0||p.proposalDigest!==proposalDigest(proposalCopy)||p.issuedAt<proposalCopy.issuedAt||p.issuedAt>now||p.expiresAt>proposalCopy.expiresAt||now>=p.expiresAt||p.sessionKeyDigest!==digests.session||p.mfaKeyDigest!==digests.mfa||p.rateKeyDigest!==digests.rate||signature.toString('base64url')!==grant.signature||!verify(null,bytes,config.releasePublicKey,signature))refuse();};
 let observed,closed=false;
 const authorize=async({session,write=false}={})=>{
  if(closed||write&&!session)refuse();const now=clock();checkGrant(now);await assertAuthenticatedPilotPrincipal(observed.connection,{host:config.host,kind:'runtime',expectedReplicaSet:observed.replicaSet});
  const db=observed.connection.db,anchor=await db.collection(MARKER).findOne({_id:MARKER_ID});if(await db.collection(MARKER).countDocuments({},{limit:2})!==1)refuse();assertMarker(anchor,config,observed.replicaSet,'ready',now);verifyIdentityReadiness({anchor,proposal:proposalCopy,receipts:receiptsCopy,keys:stableKeys,now});
  const signer=await assertProviderRegistry(db,{institutionId:p.institutionId,...(member?{purpose:p.purpose}:{})},stableKeys.registry,proposalCopy,now,{session,write});if(member&&school.payload.issuedAt<signer.createdAt.valueOf())refuse();
  return Object.freeze({connection:observed.connection,bindingDigest:proposalCopy.bindingDigest,releaseKeyDigest:keyDigest(config.releasePublicKey),platformPublicKey:config.releasePublicKey,providerPublicKey:stableKeys.provider,registryPublicKey:stableKeys.registry,now,expiresAt:member?Math.min(p.expiresAt,school.payload.expiresAt):p.expiresAt,institutionId:p.institutionId,identityId:p.identityId,origin:config.origin,proxyIps:config.proxyIps,...(member?{purpose:p.purpose}:{})});
 };
 try{checkGrant(clock());observed=await connectVerifiedPilot(config,'runtime',connect?{connect}:{});await authorize();const gates=member?MEMBER_SESSION_GATES:OWNER_SESSION_GATES,gate=Object.freeze({scope:member?MEMBER_SESSION_SCOPE:OWNER_SESSION_SCOPE});gates.set(gate,{digests,authorize});return Object.freeze({gate,port:config.port,close:async()=>{closed=true;gates.delete(gate);await observed.close();}});}catch{closed=true;if(observed)await observed.close().catch(()=>{});refuse();}
}
const openPrivateOwnerSessionBoundary=(env,options)=>openIdentitySessionBoundary(env,options),openPrivateMemberSessionBoundary=(env,options)=>openIdentitySessionBoundary(env,options,true);
function assertIdentitySessionGate(gate,materials,gates){const bound=gates.get(gate);if(!bound||!exact(materials,['session','mfa','rate'])||Object.keys(materials).some(k=>ownerSessionKeyDigest(materials[k])!==bound.digests[k]))refuse();return bound.authorize;}
const assertPrivateOwnerSessionGate=(gate,materials)=>assertIdentitySessionGate(gate,materials,OWNER_SESSION_GATES),assertPrivateMemberSessionGate=(gate,materials)=>assertIdentitySessionGate(gate,materials,MEMBER_SESSION_GATES);
module.exports={...module.exports,openPrivateOwnerSessionBoundary,assertPrivateOwnerSessionGate,ownerSessionBytes,ownerSessionKeyDigest,OWNER_SESSION_SCOPE,openPrivateMemberSessionBoundary,assertPrivateMemberSessionGate,memberSessionBytes,memberSessionSchoolBytes,MEMBER_SESSION_SCOPE};
