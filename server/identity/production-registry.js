'use strict';
const {createHash,createPublicKey,verify}=require('node:crypto');
const {exact,id}=require('./policy');
const COMMAND_TTL=300000;
const PURPOSES=['owner','provisioning','eligibility'];
const FIELDS=['action','institutionId','departmentId','purpose','publicKey','label','expectedRevision','commandId','issuedAt','expiresAt'];
const integer=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/.test(v);
const refuse=()=>{throw Error('Registry authority unavailable');};
const publicKeyOK=k=>k?.type==='public'&&k.asymmetricKeyType==='ed25519';
function keyBytes(k){if(!publicKeyOK(k))refuse();return k.export({type:'spki',format:'der'});}
function parseKey(v){
 if(typeof v!=='string'||!/^[A-Za-z0-9_-]{59}$/.test(v))refuse();
 const data=Buffer.from(v,'base64url');if(data.length!==44||data.toString('base64url')!==v)refuse();
 const key=createPublicKey({key:data,format:'der',type:'spki'});if(!keyBytes(key).equals(data))refuse();return key;
}
const fingerprint=k=>createHash('sha256').update(keyBytes(k)).digest('hex');
const keyString=k=>keyBytes(k).toString('base64url');
function governancePayload(p){
 if(!exact(p,FIELDS)||!id(p.institutionId)||!token(p.commandId)||!integer(p.issuedAt)||!integer(p.expiresAt)||p.expiresAt-p.issuedAt!==COMMAND_TTL)refuse();
 const school=['register-school','disable-school'].includes(p.action),dept=['register-department','disable-department'].includes(p.action),signer=['set-signer','revoke-signer'].includes(p.action),register=['register-school','register-department'].includes(p.action);
 if(!school&&!dept&&!signer||dept&&!id(p.departmentId)||!dept&&p.departmentId!==null||signer&&!PURPOSES.includes(p.purpose)||!signer&&p.purpose!==null||
 (register?!label(p.label):p.label!==null)||(p.action==='set-signer'?!parseKey(p.publicKey):p.publicKey!==null)||
 (register?p.expectedRevision!==null:p.action==='set-signer'?p.expectedRevision!==null&&!integer(p.expectedRevision):!integer(p.expectedRevision)))refuse();
 return Buffer.from(JSON.stringify(['grs:canonical-registry-governance:v1',...FIELDS.map(k=>p[k])]));
}
function privateGovernanceBytes(p,bindingDigest){if(typeof bindingDigest!=='string'||!/^[a-f0-9]{64}$/.test(bindingDigest))refuse();return Buffer.from(JSON.stringify(['grs:private-registry-governance:v8',bindingDigest,governancePayload(p).toString('base64url')]));}
function createPilotRegistry({platformPublicKey,mailboxPublicKey,collection,ready,time,txn,audit,oid,objectId,deny,bindingDigest}){
 const reserved=new Set([fingerprint(platformPublicKey),...(mailboxPublicKey?[fingerprint(mailboxPublicKey)]:[])]);if(bindingDigest===undefined?reserved.size!==2:typeof bindingDigest!=='string'||!/^[a-f0-9]{64}$/.test(bindingDigest)||mailboxPublicKey!==undefined&&reserved.size!==2)refuse();
 const c=collection,fail=()=>deny('AUTH_UNAVAILABLE');
 async function active(s,name,filter,now,write){
  const row=await c(name).findOne({...filter,active:true,createdAt:{$lte:new Date(now)}},{session:s});
  if(!row||!integer(row.revision)||!integer(row.fence))fail();
  if(write){const u=await c(name).updateOne({_id:row._id,active:true,revision:row.revision,fence:row.fence},{$inc:{fence:1},$set:{updatedAt:new Date(now)}},{session:s});if(u.modifiedCount!==1)fail();}
  return row;
 }
 const school=(s,institutionId,now,write=true)=>active(s,'institutions',{_id:institutionId},now,write);
 async function department(s,institutionId,departmentId,now,write=true){await school(s,institutionId,now,write);return active(s,'departments',{_id:departmentId,institutionId},now,write);}
 async function signer(s,institutionId,purpose,now,write=true,expected){
  if(!PURPOSES.includes(purpose))fail();await school(s,institutionId,now,write);
  const row=await active(s,'school_signers',{institutionId,purpose},now,write),key=parseKey(row.publicKey);
  if(fingerprint(key)!==row.fingerprint||reserved.has(row.fingerprint)||expected&&(String(row._id)!==String(expected.signerId)||row.revision!==expected.signerRevision))fail();
  return {key,row};
 }
 async function apply(receipt){
  await ready();if(!exact(receipt,['payload','signature'])||typeof receipt.signature!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(receipt.signature))fail();
  const p=receipt.payload,bytes=bindingDigest===undefined?governancePayload(p):privateGovernanceBytes(p,bindingDigest),sig=Buffer.from(receipt.signature,'base64url'),signedDigest=createHash('sha256').update(bytes).update(sig).digest('hex');
  if(sig.toString('base64url')!==receipt.signature||!verify(null,bytes,platformPublicKey,sig))fail();
  return txn(async s=>{
   const now=time();if(p.issuedAt>now||p.expiresAt<=now)fail();
   const org=objectId(p.institutionId),date=new Date(now),common={active:true,revision:0,fence:0,createdAt:date,updatedAt:date,disabledAt:null};
   const result={status:'applied',institutionId:p.institutionId,action:p.action,revision:0};
   await c('governance_receipts').insertOne({_id:oid(),commandId:p.commandId,institutionId:org,action:p.action,digest:signedDigest,createdAt:date},{session:s});
   if(p.action==='register-school'){
    await c('institutions').insertOne({_id:org,label:p.label,...common},{session:s});
   }else if(p.action==='disable-school'){
    const row=await school(s,org,now,false);if(row.revision!==p.expectedRevision)fail();
    const r=await c('institutions').updateOne({_id:org,active:true,revision:row.revision,fence:row.fence},{$set:{active:false,disabledAt:date,updatedAt:date},$inc:{revision:1,fence:1}},{session:s});if(r.modifiedCount!==1)fail();result.revision=row.revision+1;
   }else if(p.action==='register-department'){
    await school(s,org,now);await c('departments').insertOne({_id:objectId(p.departmentId),institutionId:org,label:p.label,...common},{session:s});result.departmentId=p.departmentId;
   }else if(p.action==='disable-department'){
    const row=await department(s,org,objectId(p.departmentId),now,false);await school(s,org,now);if(row.revision!==p.expectedRevision)fail();
    const r=await c('departments').updateOne({_id:row._id,institutionId:org,active:true,revision:row.revision,fence:row.fence},{$set:{active:false,disabledAt:date,updatedAt:date},$inc:{revision:1,fence:1}},{session:s});if(r.modifiedCount!==1)fail();result.revision=row.revision+1;result.departmentId=p.departmentId;
   }else{
    await school(s,org,now);
    const latest=await c('school_signers').findOne({institutionId:org,purpose:p.purpose},{sort:{revision:-1},session:s});
    if((latest?.revision??null)!==p.expectedRevision)fail();
    if(p.action==='revoke-signer'&&(!latest||!latest.active))fail();
    if(latest?.active){
     const r=await c('school_signers').updateOne({_id:latest._id,active:true,revision:latest.revision,fence:latest.fence},{$set:{active:false,disabledAt:date,updatedAt:date},$inc:{fence:1,...(p.action==='revoke-signer'?{revision:1}:{})}},{session:s});if(r.modifiedCount!==1)fail();
    }
    if(p.action==='set-signer'){
     const key=parseKey(p.publicKey),fp=fingerprint(key);if(reserved.has(fp))fail();
     if(bindingDigest!==undefined&&await c('school_signers').findOne({institutionId:org,active:true,purpose:{$ne:p.purpose},fingerprint:fp},{session:s,projection:{_id:1}}))fail();
     result.revision=(latest?.revision??-1)+1;
     await c('school_signers').insertOne({_id:oid(),institutionId:org,purpose:p.purpose,publicKey:p.publicKey,fingerprint:fp,...common,revision:result.revision},{session:s});
    }else result.revision=latest.revision+1;
    result.purpose=p.purpose;
   }
   await audit(s,'registry_governance','success',now,null,org,null);return result;
  });
 }
 const governed=Object.freeze({apply:async r=>{try{return await apply(r);}catch{fail();}}});
 return Object.freeze({school,department,signer,governed});
}
module.exports={createPilotRegistry,governancePayload,privateGovernanceBytes,keyString,COMMAND_TTL};
