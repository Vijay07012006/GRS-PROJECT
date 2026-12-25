const bcrypt=require('bcrypt');const {createHash,randomBytes}=require('node:crypto');
const {id,exact,fail,normalizeStaffEmail,strongPassword}=require('./policy');
const digest=t=>createHash('sha256').update(t,'utf8').digest('hex');
const tokenOK=t=>typeof t==='string'&&t.length===43&&/^[A-Za-z0-9_-]{43}$/.test(t);
const versionValid=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const syntheticKey=k=>typeof k==='string'&&normalizeStaffEmail(k)===k&&k.endsWith('.invalid');
function createStudentRecoveryService(repo,hashPassword=p=>bcrypt.hash(p,12)){
 const event=(scope,requestId,kind,actorType,at,s)=>repo.event({...scope,requestId,kind,actorType,at},s);
 async function issue(input){
  if(!exact(input,['institutionId','accountId'])||!id(input.institutionId)||!id(input.accountId))fail('INVALID_INPUT');
  const scope={institutionId:input.institutionId,accountId:input.accountId},token=randomBytes(32).toString('base64url');
  return repo.transaction(async s=>{
   await repo.assertReady();const at=new Date(),account=await repo.currentAccount(scope,s);
   if(!account||account.disabled||!syntheticKey(account.loginKey)||account.email!==account.loginKey||!versionValid(account.sessionVersion))fail('RECOVERY_UNAVAILABLE');
   const prior=await repo.expirePending(scope,at,s);if(prior)await event(scope,prior._id,'expired','verified_operator',at,s);
   const row=await repo.create({...scope,tokenHash:digest(token),issuedSessionVersion:account.sessionVersion,state:'pending',expiresAt:new Date(at.valueOf()+900000)},s);
   await event(scope,row._id,'issued','verified_operator',at,s);
   return {status:'issued',requestId:String(row._id),expiresAt:row.expiresAt,token};
  });
 }
 async function revoke(input){
  if(!exact(input,['institutionId','accountId','requestId'])||![input.institutionId,input.accountId,input.requestId].every(id))fail('INVALID_INPUT');
  const scope={institutionId:input.institutionId,accountId:input.accountId};
  return repo.transaction(async s=>{await repo.assertReady();const at=new Date(),row=await repo.revoke(scope,input.requestId,at,s);if(!row)fail('RECOVERY_UNAVAILABLE');await event(scope,row._id,'revoked','verified_operator',at,s);return {status:'revoked',requestId:String(row._id)};});
 }
 async function reset(body){
  if(!exact(body,['email','token','newPassword']))fail('RECOVERY_UNAVAILABLE');
  const key=normalizeStaffEmail(body.email);if(!syntheticKey(key)||!tokenOK(body.token))fail('RECOVERY_UNAVAILABLE');if(!strongPassword(body.newPassword))fail('INVALID_PASSWORD');
  const tokenHash=digest(body.token),passwordHash=await hashPassword(body.newPassword);
  return repo.transaction(async s=>{
   await repo.assertReady();const at=new Date(),row=await repo.findPending(tokenHash,at,s);
   if(!row||!versionValid(row.issuedSessionVersion))fail('RECOVERY_UNAVAILABLE');
   const scope={institutionId:String(row.institutionId),accountId:String(row.accountId)};
   if(!id(scope.institutionId)||!id(scope.accountId)||!await repo.changePassword(scope,key,row.issuedSessionVersion,passwordHash,s))fail('RECOVERY_UNAVAILABLE');
   if(!await repo.consume(scope,row._id,tokenHash,at,s))fail('RECOVERY_UNAVAILABLE');
   await event(scope,row._id,'consumed','token_holder',at,s);
   return {status:'password_updated_sign_in_required'};
  });
 }
 return {issue,revoke,reset};
}
module.exports={createStudentRecoveryService};
