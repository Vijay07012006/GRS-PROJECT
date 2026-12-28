// Passkeys are embedded solely on existing managed synthetic accounts.
// No index or collection creation, no credentials copied to any other target.
const Admin=require('../model/Admin'),Student=require('../model/student');
const {createRepository}=require('../workflow/repository');
const {managedFilter}=require('./policy');
const {validAccount,credentials,MAX_CREDENTIALS,MAX_LOGIN_CHALLENGES}=require('./passkey-policy');
const {PolicyError}=require('../workflow/policy');
const projection='_id loginKey email password sessionVersion disabled mfaEnabled +mfaCipher mfaLastStep collageId departmentId verifiedEnrollmentAt +passkeyHandle +passkeys +passkeyRegistration +passkeyLoginChallenges';
function createPasskeyRepository({AdminModel=Admin,StudentModel=Student,scoped=createRepository()}={}){
 const model=role=>role==='Student'?StudentModel:AdminModel;
 const active=role=>({...managedFilter,disabled:{$ne:true},mfaEnabled:true,...(role==='Student'?{verifiedEnrollmentAt:{$type:'date',$lte:new Date()}}:{})});
 const filter=a=>({_id:a.id,...active(a.role),sessionVersion:a.sessionVersion});
 const query=(role,where,s)=>model(role).findOne(where).select(projection).session(s).maxTimeMS(2500).lean();
 const change=(role,where,update,s,before=false)=>model(role).findOneAndUpdate(where,update,{session:s,returnDocument:before?'before':'after',runValidators:true,maxTimeMS:5000}).select(projection).lean();
 const proof=(a,row)=>({...filter(a),loginKey:row.loginKey,email:row.email,password:row.password,mfaCipher:row.mfaCipher,mfaLastStep:row.mfaLastStep,...(a.role==='Student'?{collageId:row.collageId,verifiedEnrollmentAt:row.verifiedEnrollmentAt}:{})});
 const identity=(a,row)=>({...filter(a),email:row.email,loginKey:row.loginKey,passkeyHandle:row.passkeyHandle,...(a.role==='Student'?{collageId:row.collageId,verifiedEnrollmentAt:row.verifiedEnrollmentAt}:{})});
 const audit=(kind,at)=>({$each:[{kind,at}],$slice:-20});
 async function scopedAccount(a,row,s,write){
  if(!validAccount(row,a.role,new Date(),a))return false;
  try{
   const contexts=await scoped.contexts(a,s);
   if(!contexts.length)return false;
   // At least one verified context is required to create/use a passkey.
   // Fencing that scope during writes protects concurrent membership revocation.
   if(write)await scoped.checkActor(a,contexts[0].institutionId,s,true);
   return true;
  }catch(e){if(e instanceof PolicyError)return false;throw e;}
 }
 const makeActor=(role,row)=>({role,id:String(row._id),sessionVersion:row.sessionVersion});
 return {
  async read(a){return scoped.transaction(async s=>{const row=await query(a.role,filter(a),s);return await scopedAccount(a,row,s,false)?row:null;});},
  async beginEnrollment(a,snapshot,step,challenge,handle){
   return scoped.transaction(async s=>{
    const current=await query(a.role,proof(a,snapshot),s);
    if(!await scopedAccount(a,current,s,true)||credentials(current).length>=MAX_CREDENTIALS||current.passkeyHandle!==snapshot.passkeyHandle)return null;
    return change(a.role,proof(a,snapshot),{$set:{passkeyHandle:handle,passkeyRegistration:challenge,mfaLastStep:step},$inc:{workflowFence:1}},s);
   });
  },
  async claimEnrollment(a,digest,origin,at){
   return scoped.transaction(async s=>{
    const where={...filter(a),'passkeyRegistration.digest':digest,'passkeyRegistration.version':a.sessionVersion,'passkeyRegistration.origin':origin,'passkeyRegistration.expiresAt':{$gt:at}};
    const row=await query(a.role,where,s);
    if(!await scopedAccount(a,row,s,true))return null;
    // Remove before expensive cryptographic verification. Failed verification
    // cannot reuse the attestation challenge, even at a concurrent request.
    return change(a.role,where,{$unset:{passkeyRegistration:1},$inc:{workflowFence:1}},s,true);
   });
  },
  async completeEnrollment(a,snapshot,credential,at){
   return scoped.transaction(async s=>{
    const where=identity(a,snapshot),row=await query(a.role,where,s);
    if(!await scopedAccount(a,row,s,true))return null;
    const existing=credentials(row);
    if(existing.length>=MAX_CREDENTIALS||existing.some(c=>c.id===credential.id))return null;
    // Credentials are explicitly account scoped. A verified opaque user handle
    // prevents an authenticator response from being replayed to other accounts.
    return change(a.role,where,{$push:{passkeys:credential,accountSecurityEvents:audit('passkey_registered',at)},$inc:{workflowFence:1}},s);
   });
  },
  async remove(a,snapshot,credentialId,step,at){
   return scoped.transaction(async s=>{
    const where={...proof(a,snapshot),'passkeys.id':credentialId,passkeyHandle:snapshot.passkeyHandle};
    const row=await query(a.role,where,s);
    if(!await scopedAccount(a,row,s,true)||!credentials(row).some(c=>c.id===credentialId))return null;
    return change(a.role,where,{$pull:{passkeys:{id:credentialId}},$unset:{passkeyRegistration:1,passkeyLoginChallenges:1},$set:{mfaLastStep:step},$inc:{sessionVersion:1,workflowFence:1},$push:{accountSecurityEvents:audit('passkey_removed',at)}},s);
   });
  },
  async beginLogin(role,email,digest,origin,rpID,expiresAt){
   return scoped.transaction(async s=>{
    const row=await query(role,{...active(role),loginKey:email,email},s);
    if(!validAccount(row,role,new Date())||!credentials(row).some(c=>c.rpID===rpID)||!row.passkeyHandle)return null;
    const a=makeActor(role,row);
    if(!await scopedAccount(a,row,s,false))return null;
    // Bounded outstanding challenges prevent unbounded account growth.
    return change(role,identity(a,row),{$push:{passkeyLoginChallenges:{$each:[{digest,version:a.sessionVersion,origin,expiresAt}],$slice:-MAX_LOGIN_CHALLENGES}},$inc:{workflowFence:1}},s);
   });
  },
  async claimLogin(role,email,digest,origin,at){
   return scoped.transaction(async s=>{
    const row=await query(role,{...active(role),loginKey:email,email},s);
    if(!validAccount(row,role,at))return null;
    const a=makeActor(role,row),where={...identity(a,row),passkeyLoginChallenges:{$elemMatch:{digest,version:a.sessionVersion,origin,expiresAt:{$gt:at}}}};
    if(!await scopedAccount(a,row,s,true))return null;
    return change(role,where,{$pull:{passkeyLoginChallenges:{digest}},$inc:{workflowFence:1}},s,true);
   });
  },
  async completeLogin(a,snapshot,credential,counter,backedUp,at){
   return scoped.transaction(async s=>{
    const where={...identity(a,snapshot),passkeys:{$elemMatch:{id:credential.id,publicKey:credential.publicKey,rpID:credential.rpID,counter:credential.counter,deviceType:credential.deviceType}}};
    const row=await query(a.role,where,s);
    if(!await scopedAccount(a,row,s,true))return null;
    return change(a.role,where,{$set:{'passkeys.$.counter':counter,'passkeys.$.backedUp':backedUp,'passkeys.$.lastUsedAt':at},$inc:{workflowFence:1},$push:{accountSecurityEvents:audit('passkey_login',at)}},s);
   });
  }
 };
}
module.exports={createPasskeyRepository};
