'use strict';
const mongoose=require('mongoose');
const Pending=require('../model/PendingStudentEmail');
const {createRepository}=require('../workflow/repository');
const {createStudentEnrollmentRepository}=require('./student-enrollment-repository');
const {MAX_ATTEMPTS,TTL_MS}=require('./email-challenge');
const {fail,syntheticKey,id}=require('./policy');
const scopeFilter=s=>({_id:s.pendingId,institutionId:s.institutionId,departmentId:s.departmentId,email:s.email});
const validScope=s=>s&&id(s.pendingId)&&id(s.institutionId)&&id(s.departmentId)&&syntheticKey(s.email);
const active=(r,at)=>r&&Number.isSafeInteger(at)&&Number.isSafeInteger(r.issuedAt)&&Number.isSafeInteger(r.expiresAt)&&
 r.expiresAt-r.issuedAt===TTL_MS&&at>=r.issuedAt&&at<r.expiresAt&&r.consumedAt===null&&
 Number.isSafeInteger(r.attempts)&&r.attempts>=0&&r.attempts<MAX_ATTEMPTS&&typeof r.digest==='string'&&/^[a-f0-9]{64}$/.test(r.digest);
// Refuse any non-disposable database until migration/release review. This repository has
// no runtime mount, production configuration, identity writes or live provider dependency.
const validRevision=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
function createPendingProofStoreGuard(marker){
 if(typeof marker!=='string'||!/^[a-f0-9]{32}$/.test(marker))throw Error('Pending proof requires expected disposable marker');
 async function ready(){
  const connection=mongoose.connection;
  if(connection.readyState!==1||connection.host!=='127.0.0.1'||connection.port!==27029||!/^grs_test_[a-f0-9]{24}$/.test(connection.name))throw Error('Pending proof requires isolated test database');
  const hello=await connection.db.admin().command({hello:1});
  const ownership=connection.db.collection('grs_test_owner');
  if(hello.setName!=='grsrs'||await ownership.countDocuments({}, {limit:2})!==1||await ownership.countDocuments({marker},{limit:2})!==1)throw Error('Pending proof requires owned disposable replica');
  const indexes=await Pending.collection.indexes();
  if(!indexes.some(i=>i.unique===true&&!i.sparse&&!i.partialFilterExpression&&JSON.stringify(i.key)===JSON.stringify({institutionId:1,email:1})))throw Error('Pending proof unique index unavailable');
 }
 return ready;
}
function createPendingStudentEmailRepository({marker}={},scoped=createRepository(),enrollment=createStudentEnrollmentRepository(scoped)){
 const ready=createPendingProofStoreGuard(marker);
 const read=(scope,s)=>Pending.findOne(scopeFilter(scope)).select('_id state revision +challenge').session(s).lean();
 const match=(scope,row,at)=>({...scopeFilter(scope),state:row.state,revision:row.revision,'challenge.challengeId':row.challenge.challengeId,
  'challenge.digest':row.challenge.digest,'challenge.attempts':row.challenge.attempts,'challenge.consumedAt':null,
  'challenge.issuedAt':row.challenge.issuedAt,'challenge.expiresAt':{$eq:row.challenge.expiresAt,$gt:at}});
 async function update(where,change,s){
  const result=await Pending.updateOne(where,change,{session:s,runValidators:true});
  return result.modifiedCount===1;
 }
 return {
  async prepare(scope,record){
   if(!validScope(scope)||!active(record,record?.issuedAt)||record.attempts!==0)fail('INVALID_INPUT');
   await ready();
   return scoped.transaction(async s=>{
    if(!await enrollment.institution(scope.institutionId,s)||!await enrollment.fenceDepartment(scope.institutionId,scope.departmentId,s))fail('INVALID_DEPARTMENT');
    try {
     await Pending.create([{_id:scope.pendingId,institutionId:scope.institutionId,departmentId:scope.departmentId,email:scope.email,state:'prepared',challenge:record}],{session:s});
    }catch(e){if(e?.code===11000)fail('PENDING_UNAVAILABLE');throw e;}
   });
  },
  async settle(scope,cid,outcome,clock){
   if(!validScope(scope)||!['accepted','failed'].includes(outcome))return false;
   await ready();
   return scoped.transaction(async s=>{
    const row=await read(scope,s),now=clock();
    if(row?.state!=='prepared'||!validRevision(row.revision)||row.challenge?.challengeId!==cid||!active(row.challenge,now))return false;
    return update(match(scope,row,now),{$set:{state:outcome==='accepted'?'awaiting_code':'delivery_failed'},$inc:{revision:1},...(outcome==='failed'?{$unset:{'challenge.digest':1}}:{})},s);
   });
  },
  async verify(scope,clock,matches){
   if(!validScope(scope)||typeof matches!=='function')return false;
   await ready();
   // Mongo snapshot + majority-write transaction; conflicts re-read attempts on retry.
   // A competing request can never report success before the single consuming commit.
   return scoped.transaction(async s=>{
    const row=await read(scope,s),now=clock();
    if(row?.state!=='awaiting_code'||!validRevision(row.revision)||!active(row.challenge,now))return false;
    const correct=matches(row.challenge,now)===true,next=row.challenge.attempts+1;
    const set={'challenge.attempts':next};let unset;
    if(correct){set.state='email_verified';set.emailVerifiedAt=new Date(now);set['challenge.consumedAt']=now;unset={'challenge.digest':1};}
    else if(next>=MAX_ATTEMPTS){set.state='locked';unset={'challenge.digest':1};}
    if(!await update(match(scope,row,now),{$set:set,$inc:{revision:1},...(unset?{$unset:unset}:{})},s))return false;
    return correct;
   });
  }
 };
}
module.exports={createPendingStudentEmailRepository,createPendingProofStoreGuard};
