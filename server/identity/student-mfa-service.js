const {randomBytes,createHash}=require('node:crypto');const {id,exact,fail,normalizeStaffEmail}=require('./policy');
const {studentMfaKey,requiresStudentMfa,encodeBase32,matchedStep,encryptSecret,decryptSecret}=require('./mfa-crypto');
const versionOK=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const challengeOK=v=>typeof v==='string'&&v.length===43&&/^[A-Za-z0-9_-]{43}$/.test(v);
const digest=v=>createHash('sha256').update(v,'utf8').digest('hex');
function createStudentMfaService(repo,{clock=()=>new Date(),keyProvider=()=>studentMfaKey(),required=()=>requiresStudentMfa()}={}){
 function key(){const k=keyProvider();if(!Buffer.isBuffer(k)||k.length!==32)fail('MFA_UNAVAILABLE');return k;}
 const event=(scope,challengeId,kind,at,s)=>repo.event({...scope,challengeId,kind,at},s);
 async function start(verified){
  const scope={accountId:String(verified?._id??''),institutionId:String(verified?.collageId??'')};
  if(!id(scope.accountId)||!id(scope.institutionId)||!versionOK(verified?.sessionVersion)||typeof verified.password!=='string'||typeof verified.loginKey!=='string'||normalizeStaffEmail(verified.loginKey)!==verified.loginKey||!verified.loginKey.endsWith('.invalid'))fail('MFA_UNAVAILABLE');
  const material=key(),token=randomBytes(32).toString('base64url'),tokenHash=digest(token);
  return repo.transaction(async s=>{
   await repo.assertReady();const at=clock(),account=await repo.startAccount(scope,verified.loginKey,verified.sessionVersion,verified.password,s);
   if(!account||account.disabled||account.email!==account.loginKey)fail('MFA_UNAVAILABLE');
   const enroll=account.mfaEnabled!==true;if(enroll&&!required())fail('MFA_UNAVAILABLE');
   if(!enroll)decryptSecret(account.mfaCipher,material,scope.accountId,scope.institutionId).fill(0);
   const previous=await repo.revokePending(scope,at,s);if(previous)await event(scope,previous._id,'challenge_revoked',at,s);
   const secret=enroll?randomBytes(20):null;
   try{
    const cipher=enroll?encryptSecret(secret,material,scope.accountId,scope.institutionId):undefined;
    const row=await repo.create({...scope,tokenHash,sessionVersion:verified.sessionVersion,kind:enroll?'enroll':'verify',...(cipher?{enrollmentCipher:cipher}:{}),state:'pending',attempts:0,expiresAt:new Date(at.valueOf()+300000)},s);
    await event(scope,row._id,'challenge_issued',at,s);
    return {mfaRequired:true,enrollmentRequired:enroll,challenge:token,expiresAt:row.expiresAt,...(secret?{setupKey:encodeBase32(secret)}:{})};
   }finally{secret?.fill(0);}
  });
 }
 async function finish(body){
  if(!exact(body,['challenge','code'])||!challengeOK(body.challenge)||typeof body.code!=='string'||body.code.length!==6||!/^[0-9]{6}$/.test(body.code))fail('MFA_INVALID');
  const material=key(),tokenHash=digest(body.challenge);
  const result=await repo.transaction(async s=>{
   await repo.assertReady();const at=clock(),row=await repo.findPending(tokenHash,at,s);
   if(!row||!versionOK(row.sessionVersion)||!Number.isSafeInteger(row.attempts)||row.attempts<0||row.attempts>=5)return null;
   const scope={accountId:String(row.accountId),institutionId:String(row.institutionId)};
   if(!id(scope.accountId)||!id(scope.institutionId))return null;
   const account=await repo.currentAccount(scope,row.sessionVersion,s);if(!account||account.disabled||account.email!==account.loginKey)return null;
   const enroll=row.kind==='enroll';if(enroll?account.mfaEnabled===true:row.kind!=='verify'||account.mfaEnabled!==true)return null;
   const last=enroll?-1:account.mfaLastStep;if(!Number.isSafeInteger(last)||last< -1)fail('MFA_UNAVAILABLE');
   const secret=decryptSecret(enroll?row.enrollmentCipher:account.mfaCipher,material,scope.accountId,scope.institutionId);let step;
   try{step=matchedStep(secret,body.code,at.valueOf(),last);}finally{secret.fill(0);}
   if(step===null){const next=await repo.failAttempt(scope,row._id,tokenHash,row.attempts,at,s);if(next?.state==='locked')await event(scope,row._id,'challenge_locked',at,s);return null;}
   const updated=await repo.acceptAccount(scope,row.sessionVersion,enroll,enroll?row.enrollmentCipher:account.mfaCipher,step,at,s);if(!updated)return null;
   if(!await repo.consume(scope,row._id,tokenHash,row.attempts,at,s))fail('MFA_INVALID');
   await event(scope,row._id,enroll?'enrolled':'verified',at,s);await repo.loginEvent(scope.accountId,at,s);
   return {id:scope.accountId,sessionVersion:updated.sessionVersion,mfaVerified:true};
  });
  if(!result)fail('MFA_INVALID');return result;
 }
 return {start,finish};
}
module.exports={createStudentMfaService};
