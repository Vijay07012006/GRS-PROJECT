const bcrypt=require('bcrypt');const {fail,id,exact,normalizeStaffEmail,strongPassword,safeName}=require('./policy');
const validDate=v=>v instanceof Date&&Number.isFinite(v.valueOf())&&v<=new Date();
const syntheticEmail=v=>{const key=normalizeStaffEmail(v);return key&&key.endsWith('.invalid')?key:null;};
function createStudentEnrollmentService(repo,hashPassword=password=>bcrypt.hash(password,12)){
 async function provision(input){
  if(!exact(input,['institutionId','departmentId','email','displayName','password'])||!id(input.institutionId)||!id(input.departmentId)||!safeName(input.displayName)||!strongPassword(input.password))fail('INVALID_INPUT');const key=syntheticEmail(input.email);if(!key)fail('INVALID_INPUT');
  const name=input.displayName.trim(),passwordHash=await hashPassword(input.password),{institutionId,departmentId}=input;
  return repo.transaction(async s=>{await repo.assertReady();if(!await repo.institution(institutionId,s)||!await repo.fenceDepartment(institutionId,departmentId,s))fail('INVALID_DEPARTMENT');if(await repo.legacyConflict(key,s))fail('LEGACY_IDENTITY_CONFLICT');
   const prior=await repo.accountByKey(key,s);if(prior){if(prior.disabled||prior.email!==key||prior.name!==name||String(prior.collageId)!==institutionId||String(prior.departmentId)!==departmentId||!validDate(prior.verifiedEnrollmentAt))fail('CONFLICT');return {status:'already_exists',accountId:String(prior._id),institutionId,departmentId};}
   const at=new Date(),row=await repo.createAccount({name,email:key,loginKey:key,password:passwordHash,collageId:institutionId,departmentId,verifiedEnrollmentAt:at,disabled:false,sessionVersion:0},s);
   await repo.event({subjectId:row._id,institutionId,kind:'student_provisioned',actorType:'verified_operator',at},s);return {status:'created',accountId:String(row._id),institutionId,departmentId};});
 }
 async function revoke(input){
  if(!exact(input,['institutionId','accountId'])||!id(input.institutionId)||!id(input.accountId))fail('INVALID_INPUT');const {institutionId,accountId}=input;
  return repo.transaction(async s=>{await repo.assertReady();const row=await repo.revoke(institutionId,accountId,s);if(!row)fail('NOT_FOUND');await repo.event({subjectId:row._id,institutionId,kind:'student_enrollment_revoked',actorType:'verified_operator',at:new Date()},s);return {status:'revoked',accountId,institutionId};});
 }
 return {provision,revoke};
}
module.exports={createStudentEnrollmentService};
