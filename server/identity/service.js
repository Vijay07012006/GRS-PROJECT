const bcrypt=require('bcrypt');const {fail,id,exact,normalizeStaffEmail,syntheticKey,strongPassword,safeName,code}=require('./policy');
const validDate=v=>v instanceof Date&&Number.isFinite(v.valueOf())&&v<=new Date();
function createIdentityService(repo,hashPassword=password=>bcrypt.hash(password,12)){
 async function createInstitution(input){
  if(!exact(input,['name','code'])||!safeName(input.name)||!code(input.code))fail('INVALID_INPUT');
  return repo.transaction(async s=>{await repo.assertReady();const prior=await repo.institutionByCode(input.code,s);if(prior){if(prior.name!==input.name.trim())fail('CONFLICT');return {status:'already_exists',institutionId:String(prior._id)};}
   const row=await repo.createInstitution({name:input.name.trim(),code:input.code},s);await repo.event({subjectId:row._id,institutionId:row._id,kind:'institution_created',actorType:'verified_operator',at:new Date()},s);return {status:'created',institutionId:String(row._id)};});
 }
 async function provisionStaff(input){
  if(!exact(input,['email','password'])||!strongPassword(input.password))fail('INVALID_INPUT');const key=normalizeStaffEmail(input.email);if(!syntheticKey(key))fail('INVALID_INPUT');
  const passwordHash=await hashPassword(input.password);
  return repo.transaction(async s=>{await repo.assertReady();if(await repo.legacyConflict(key,s))fail('LEGACY_IDENTITY_CONFLICT');
   const prior=await repo.accountByKey(key,s);if(prior){if(prior.disabled||prior.email!==key)fail('CONFLICT');return {status:'already_exists',accountId:String(prior._id)};}
   const row=await repo.createAccount({email:key,loginKey:key,password:passwordHash,disabled:false,sessionVersion:0},s);await repo.event({subjectId:row._id,institutionId:null,kind:'staff_provisioned',actorType:'verified_operator',at:new Date()},s);return {status:'created',accountId:String(row._id)};});
 }
 async function bootstrapOwner(input){
  if(!exact(input,['institutionId','accountId'])||!id(input.institutionId)||!id(input.accountId))fail('INVALID_INPUT');const {institutionId,accountId}=input;
  return repo.transaction(async s=>{await repo.assertReady();if(!await repo.institution(institutionId,s))fail('NOT_FOUND');const account=await repo.currentAccount(accountId,s);if(!account||account.disabled||!syntheticKey(account.loginKey)||account.email!==account.loginKey)fail('INVALID_ACCOUNT');
   const prior=await repo.owner(institutionId,s),membership=await repo.membership(institutionId,accountId,s);
   if(prior){if(String(prior.adminId)===accountId&&prior.active&&validDate(prior.verifiedAt)&&membership?.active&&membership.role==='InstitutionAdmin'&&validDate(membership.verifiedAt))return {status:'already_exists',institutionId,accountId};fail('OWNER_EXISTS');}
   if(membership)fail('CONFLICT');const at=new Date();await repo.createMembership({institutionId,adminId:accountId,role:'InstitutionAdmin',active:true,verifiedAt:at},s);const grant=await repo.createOwner({institutionId,adminId:accountId,active:true,verifiedAt:at},s);await repo.event({subjectId:grant._id,institutionId,kind:'initial_owner_granted',actorType:'verified_operator',at},s);return {status:'created',institutionId,accountId};});
 }
 return {createInstitution,provisionStaff,bootstrapOwner};
}
module.exports={createIdentityService};
