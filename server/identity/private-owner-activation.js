'use strict';
// Dedicated real-owner ceremony. The provider release alone cannot create an
// account. This service is not mounted by any existing HTTP/runtime entrypoint.
const {randomBytes,createHmac,createHash,verify}=require('node:crypto');
const {Types:{ObjectId}}=require('mongoose'),bcrypt=require('bcrypt');
const {exact,id,normalizeStaffEmail,syntheticKey,strongPassword}=require('./policy');
const {encodeBase32,matchedStep}=require('./mfa-crypto');
const {PROOF_TTL}=require('./production-owner-proof');
const {assertCanonicalOwnerMailboxDelivery}=require('../notifications/canonical-brevo-live');
const {createPrivateOwnerMailboxChallenge}=require('./production-owner-mailbox');
const {ownerCrypto}=require('./production-auth-core');
const {digest,encryptEnvelope,decryptEnvelope,encryptSecret,ceremonyAad}=ownerCrypto;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const random=()=>randomBytes(32).toString('base64url'),oid=()=>new ObjectId(),validTime=v=>Number.isSafeInteger(v)&&v>=0;
const fail=()=>{throw Object.assign(Error('OWNER_BOOTSTRAP_UNAVAILABLE'),{code:'OWNER_BOOTSTRAP_UNAVAILABLE'});};
const code=v=>typeof v==='string'&&/^\d{6}$/.test(v);
function privateOwnerApprovalBytes(p){
 if(!exact(p,['purpose','institutionId','email','ceremonyId','issuedAt','expiresAt'])||p.purpose!=='private-institution-owner-approval-v8'||!id(p.institutionId)||typeof p.email!=='string'||normalizeStaffEmail(p.email)!==p.email||syntheticKey(p.email)||!token(p.ceremonyId)||!validTime(p.issuedAt)||!validTime(p.expiresAt)||p.expiresAt-p.issuedAt!==PROOF_TTL)fail();
 return Buffer.from(JSON.stringify(['grs:private-institution-owner-approval:v8',p.purpose,p.institutionId,p.email,p.ceremonyId,p.issuedAt,p.expiresAt]));
}
function schoolApproval(receipt,ceremony,signer,now){
 if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))fail();
 const p=receipt.payload,bytes=privateOwnerApprovalBytes(p),sig=Buffer.from(receipt.signature,'base64url');
 if(p.institutionId!==String(ceremony.institutionId)||p.email!==ceremony.email||p.ceremonyId!==ceremony.ceremonyId||p.issuedAt<ceremony.createdAt.valueOf()||p.issuedAt<signer.row.createdAt.valueOf()||p.issuedAt>now||p.expiresAt<=now||sig.toString('base64url')!==receipt.signature||!verify(null,bytes,signer.key,sig))fail();
 return {ownerSignerId:signer.row._id,ownerSignerRevision:signer.row.revision,ownerApprovalDigest:createHash('sha256').update(bytes).update(sig).digest('hex')};
}
async function createPrivateOwnerActivation({delivery,activationApproval,mailboxKey,ceremonyKey,mfaKey}={}){
 const scope=assertCanonicalOwnerMailboxDelivery(delivery),materials={mailbox:mailboxKey,ceremony:ceremonyKey,mfa:mfaKey};
 if(Object.values(materials).some(k=>!Buffer.isBuffer(k)||k.length!==32)||new Set(Object.values(materials).map(k=>k.toString('hex'))).size!==3)fail();
 const grant=structuredClone(activationApproval),initial=await scope.authorize();await initial.assertOwnerActivation(grant,materials);
 const connection=initial.connection,org=new ObjectId(scope.institutionId),email=scope.email,keys=Object.fromEntries(Object.entries(materials).map(([k,v])=>[k,Buffer.from(v)]));
 const seedKey=createHmac('sha256',keys.ceremony).update('grs:pilot-owner-ceremony:seed-key:v2').digest(),handleKey=createHmac('sha256',keys.ceremony).update('grs:pilot-owner-ceremony:handle-key:v2').digest(),rateKey=createHmac('sha256',keys.ceremony).update('grs:private-owner-activation:rate:v8').digest();
 let mailbox;try{mailbox=await createPrivateOwnerMailboxChallenge({delivery,material:keys.mailbox,ceremonyKey:keys.ceremony});}catch{for(const key of [...Object.values(keys),seedKey,handleKey,rateKey])key.fill(0);fail();}let disposed=false;
 const c=n=>connection.db.collection('pilot_'+n);
 async function authorize(session,write=false){if(disposed)fail();const observed=await scope.authorize();if(observed.connection!==connection)fail();const signer=await observed.assertOwnerActivation(grant,keys,{session,write});return {now:signer.now,signer};}
 async function txn(fn){const s=await connection.startSession();try{return await s.withTransaction(()=>fn(s),{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});}finally{await s.endSession();}}
 async function limit(kind,value,max,now){const windowStart=new Date(Math.floor(now/900000)*900000),keyHash=digest(rateKey,kind,value),r=c('rate_limits');let row;try{row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1},$setOnInsert:{_id:oid(),expiresAt:new Date(windowStart.valueOf()+900000)}},{upsert:true,returnDocument:'after'});}catch(e){if(e?.code!==11000)fail();row=await r.findOneAndUpdate({keyHash,windowStart},{$inc:{hits:1}},{returnDocument:'after'});}if(!row||!Number.isSafeInteger(row.hits)||row.hits>max)fail();}
 const handleQuery=(handle,csrf,now)=>{if(!token(handle)||!token(csrf))fail();return {institutionId:org,email,handleDigest:digest(handleKey,'owner-handle',handle),csrfDigest:digest(handleKey,'owner-csrf',csrf),state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)},seedCipher:{$exists:true}};};
 async function read(handle,csrf,now,s){const p=await c('owner_ceremonies').findOne(handleQuery(handle,csrf,now),{session:s});if(!p||!(p.createdAt instanceof Date)||!(p.expiresAt instanceof Date)||p.createdAt.valueOf()>now||p.expiresAt-p.createdAt!==PROOF_TTL)fail();return p;}
 async function noExistingOwner(s){if(await c('owner_grants').findOne({institutionId:org},{session:s})||await c('accounts').findOne({canonicalEmail:email},{session:s}))fail();}
 async function prepare(body){
  if(!exact(body,['institutionId','email'])||body.institutionId!==scope.institutionId||body.email!==email)fail();const {now}=await authorize();await limit('prepare',scope.institutionId,6,now);
  const handle=random(),csrf=random(),seed=randomBytes(20),ceremonyId=random();
  try{return await txn(async s=>{const {now}=await authorize(s);await noExistingOwner(s);const row={_id:oid(),institutionId:org,email,ceremonyId,handleDigest:digest(handleKey,'owner-handle',handle),csrfDigest:digest(handleKey,'owner-csrf',csrf),state:'prepared',createdAt:new Date(now),expiresAt:new Date(now+PROOF_TTL),consumedAt:null};row.seedCipher=encryptEnvelope(seed,seedKey,ceremonyAad(row));await c('owner_ceremonies').insertOne(row,{session:s});return {handle,csrf,ceremonyId,setupKey:encodeBase32(seed),expiresAt:row.expiresAt};});}finally{seed.fill(0);}
 }
 function proofQuery(p,now){const emailDigest=createHmac('sha256',keys.mailbox).update('grs:private-owner-mailbox:v8:'+scope.policyDigest+':email:'+email).digest('hex');return {ceremonyRecordId:p._id,ceremonyId:p.ceremonyId,institutionId:org,emailDigest,purpose:'mailbox-owner-possession',state:'verified',expiresAt:{$gt:new Date(now)},consumedAt:null,digest:{$exists:false}};}
 async function possession(p,now,s){const row=await c('owner_mailbox_proofs').findOne(proofQuery(p,now),{session:s});if(!row||!(row.verifiedAt instanceof Date)||row.verifiedAt<p.createdAt||row.verifiedAt.valueOf()>now||!(row.expiresAt instanceof Date)||row.expiresAt>p.expiresAt||!Number.isInteger(row.attempts)||row.attempts<1||row.attempts>5)fail();return row;}
 async function complete(handle,csrf,body){
  if(!exact(body,['approval','password','authenticatorCode'])||!strongPassword(body.password)||!code(body.authenticatorCode))fail();const {now,signer}=await authorize();const p=await read(handle,csrf,now);await limit('complete',p.ceremonyId,5,now);await possession(p,now);const approved=schoolApproval(body.approval,p,signer,now);
  let seed;try{seed=decryptEnvelope(p.seedCipher,seedKey,ceremonyAad(p));const step=matchedStep(seed,body.authenticatorCode,now);if(step===null)fail();const hash=await bcrypt.hash(body.password,12),identityId=oid(),cipher=encryptSecret(seed,keys.mfa,String(identityId));
   return await txn(async s=>{const {now:at,signer:current}=await authorize(s,true);const row=await read(handle,csrf,at,s);if(String(row._id)!==String(p._id)||row.seedCipher!==p.seedCipher||Math.abs(Math.floor(at/30000)-step)>1)fail();const proof=schoolApproval(body.approval,row,current,at);if(proof.ownerApprovalDigest!==approved.ownerApprovalDigest||String(proof.ownerSignerId)!==String(approved.ownerSignerId)||proof.ownerSignerRevision!==approved.ownerSignerRevision)fail();await noExistingOwner(s);const verified=await possession(row,at,s),date=new Date(at),relation={institutionId:org,identityId,verifiedAt:date,active:true,revision:0,fence:0,createdAt:date,updatedAt:date};
    const settled=await c('owner_ceremonies').updateOne({...handleQuery(handle,csrf,at),_id:row._id,seedCipher:row.seedCipher,ceremonyId:row.ceremonyId},{$set:{state:'completed',consumedAt:date,...proof},$unset:{seedCipher:''}},{session:s});if(settled.modifiedCount!==1)fail();
    const consumed=await c('owner_mailbox_proofs').updateOne({...proofQuery(row,at),_id:verified._id,attempts:verified.attempts,verifiedAt:verified.verifiedAt},{$set:{state:'consumed',consumedAt:date}},{session:s});if(consumed.modifiedCount!==1)fail();
    await c('accounts').insertOne({_id:identityId,canonicalEmail:email,emailVerifiedAt:verified.verifiedAt,emailRevision:0,sessionVersion:0,disabled:false,fence:0,createdAt:date,updatedAt:date},{session:s});
    await c('credentials').insertOne({_id:oid(),identityId,active:true,passwordHash:hash,mfaCipher:cipher,mfaKeyVersion:1,lastStep:step,passwordChangedAt:date,mfaConfiguredAt:date,passkeyHandle:random(),createdAt:date,updatedAt:date},{session:s});
    await c('owner_grants').insertOne({_id:oid(),...relation},{session:s});await c('owner_authorities').insertOne({_id:oid(),...relation,role:'InstitutionAdmin'},{session:s});
    await c('audit').insertOne({_id:oid(),institutionId:org,actorId:identityId,subjectId:identityId,event:'owner_bootstrap',outcome:'success',createdAt:date},{session:s});return {status:'created',identityId:String(identityId),institutionId:scope.institutionId};});
  }finally{seed?.fill(0);}
 }
 const safe=fn=>async(...args)=>{try{return await fn(...args);}catch{fail();}};
 return Object.freeze({ready:safe(async()=>{await authorize();return true;}),prepare:safe(prepare),start:safe(async(...a)=>{await authorize();return mailbox.start(...a);}),verify:safe(async(...a)=>{await authorize();return mailbox.verify(...a);}),complete:safe(complete),dispose(){disposed=true;mailbox.dispose();for(const key of [...Object.values(keys),seedKey,handleKey,rateKey])key.fill(0);}});
}
module.exports={createPrivateOwnerActivation,privateOwnerApprovalBytes};
