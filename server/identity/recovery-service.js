const bcrypt=require('bcrypt');const {createHash,randomBytes}=require('node:crypto');const {id,exact,fail,normalizeStaffEmail,strongPassword}=require('./policy');
const tokenOK=t=>typeof t==='string'&&/^[A-Za-z0-9_-]{43}$/.test(t);const digest=t=>createHash('sha256').update(t,'utf8').digest('hex');
const now=()=>new Date();const syntheticKey=k=>typeof k==='string'&&normalizeStaffEmail(k)===k&&k.endsWith('.invalid');
const versionValid=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
function createRecoveryService(repo,hashPassword=p=>bcrypt.hash(p,12)){
 // Issuing is never an HTTP endpoint. The isolated operator must confirm the
 // exact account after independent verification and hand the receipt privately.
 async function issue(input){
  if(!exact(input,['accountId'])||!id(input.accountId))fail('INVALID_INPUT');const accountId=input.accountId,token=randomBytes(32).toString('base64url'),tokenHash=digest(token);
  return repo.transaction(async s=>{await repo.assertReady();const at=now(),account=await repo.currentAccount(accountId,s);if(!account||account.disabled||!syntheticKey(account.loginKey)||account.email!==account.loginKey||!versionValid(account.sessionVersion))fail('RECOVERY_UNAVAILABLE');
   const prior=await repo.expirePending(accountId,at,s);if(prior)await repo.event({accountId,requestId:prior._id,kind:'expired',actorType:'verified_operator',at},s);
   const row=await repo.create({accountId,tokenHash,issuedSessionVersion:account.sessionVersion,state:'pending',expiresAt:new Date(at.valueOf()+15*60*1000)},s);
   await repo.event({accountId,requestId:row._id,kind:'issued',actorType:'verified_operator',at},s);
   return {status:'issued',requestId:String(row._id),expiresAt:row.expiresAt,token};});
 }
 async function revoke(input){
  if(!exact(input,['accountId','requestId'])||!id(input.accountId)||!id(input.requestId))fail('INVALID_INPUT');
  return repo.transaction(async s=>{await repo.assertReady();const at=now(),row=await repo.revoke(input.accountId,input.requestId,at,s);if(!row)fail('RECOVERY_UNAVAILABLE');await repo.event({accountId:row.accountId,requestId:row._id,kind:'revoked',actorType:'verified_operator',at},s);return {status:'revoked',requestId:String(row._id)};});
 }
 async function reset(body){
  if(!exact(body,['email','token','newPassword']))fail('RECOVERY_UNAVAILABLE');
  const key=normalizeStaffEmail(body.email);if(!key||!key.endsWith('.invalid')||!tokenOK(body.token))fail('RECOVERY_UNAVAILABLE');if(!strongPassword(body.newPassword))fail('INVALID_PASSWORD');
  const tokenHash=digest(body.token);
  // Hash outside the transaction so the expensive password operation cannot
  // hold write fences. Valid-looking attempts are bounded by the HTTP limiter.
  const passwordHash=await hashPassword(body.newPassword);
  return repo.transaction(async s=>{await repo.assertReady();const at=now(),row=await repo.findPending(tokenHash,at,s);if(!row||!versionValid(row.issuedSessionVersion))fail('RECOVERY_UNAVAILABLE');
   if(!await repo.changePassword(row.accountId,key,row.issuedSessionVersion,passwordHash,s))fail('RECOVERY_UNAVAILABLE');
   const consumed=await repo.consume(row._id,row.accountId,tokenHash,at,s);if(!consumed)fail('RECOVERY_UNAVAILABLE');
   await repo.event({accountId:row.accountId,requestId:row._id,kind:'consumed',actorType:'token_holder',at},s);
   // No session or MFA changes: the user must sign in normally after reset.
   return {status:'password_updated_sign_in_required'};});
 }
 return {issue,revoke,reset};
}
module.exports={createRecoveryService};
