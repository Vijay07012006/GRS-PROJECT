const {randomBytes,createHash}=require('node:crypto');const {id,exact,fail,normalizeStaffEmail}=require('./policy');const {mfaKey,requiresMfa,encodeBase32,matchedStep,encryptSecret,decryptSecret}=require('./mfa-crypto');
const versionOK=v=>Number.isSafeInteger(v)&&v>=0&&v<Number.MAX_SAFE_INTEGER;
const challengeOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);const digest=v=>createHash('sha256').update(v,'utf8').digest('hex');
const MAX_ATTEMPTS=5;
function createMfaService(repo,{clock=()=>new Date(),keyProvider=()=>mfaKey(),required=()=>requiresMfa()}={}){
 function key(){const k=keyProvider();if(!Buffer.isBuffer(k)||k.length!==32)fail('MFA_UNAVAILABLE');return k;}
 async function start(verified){
  // Internal call only, after successful password comparison. Recheck exact
  // credential hash/version transactionally to defeat concurrent password reset.
  const accountId=String(verified?._id??'');if(!id(accountId)||!versionOK(verified?.sessionVersion)||typeof verified.password!=='string'||typeof verified.loginKey!=='string'||normalizeStaffEmail(verified.loginKey)!==verified.loginKey)fail('MFA_UNAVAILABLE');
  const material=key(),token=randomBytes(32).toString('base64url'),tokenHash=digest(token);
  return repo.transaction(async s=>{await repo.assertReady();const at=clock(),account=await repo.startAccount(accountId,verified.loginKey,verified.sessionVersion,verified.password,s);if(!account||account.disabled||account.email!==account.loginKey)fail('MFA_UNAVAILABLE');
   const enroll=account.mfaEnabled!==true;
   if(enroll&&!required())fail('MFA_UNAVAILABLE');
   if(!enroll&&!account.mfaCipher)fail('MFA_UNAVAILABLE');
   if(!enroll)decryptSecret(account.mfaCipher,material,accountId).fill(0); // inconsistent storage/key fails closed before issuing
   const previous=await repo.revokePending(accountId,at,s);if(previous)await repo.event({accountId,challengeId:previous._id,kind:'challenge_revoked',at},s);
   const secret=enroll?randomBytes(20):null,cipher=enroll?encryptSecret(secret,material,accountId):undefined;
   const row=await repo.create({accountId,tokenHash,sessionVersion:verified.sessionVersion,kind:enroll?'enroll':'verify',...(cipher?{enrollmentCipher:cipher}:{}),state:'pending',attempts:0,expiresAt:new Date(at.valueOf()+5*60*1000)},s);
   await repo.event({accountId,challengeId:row._id,kind:'challenge_issued',at},s);
   const result={mfaRequired:true,enrollmentRequired:enroll,challenge:token,expiresAt:row.expiresAt,...(secret?{setupKey:encodeBase32(secret)}:{})};secret?.fill(0);return result;});
 }
 async function finish(body){
  if(!exact(body,['challenge','code'])||!challengeOK(body.challenge)||typeof body.code!=='string'||!/^\d{6}$/.test(body.code))fail('MFA_INVALID');
  const material=key(),tokenHash=digest(body.challenge);
  const result=await repo.transaction(async s=>{await repo.assertReady();const at=clock(),row=await repo.findPending(tokenHash,at,s);if(!row||!versionOK(row.sessionVersion)||!Number.isSafeInteger(row.attempts)||row.attempts<0||row.attempts>=MAX_ATTEMPTS)return null;
   const accountId=String(row.accountId),account=await repo.currentAccount(accountId,row.sessionVersion,s);if(!account||account.disabled||account.email!==account.loginKey)return null;
   const enroll=row.kind==='enroll';if(enroll?account.mfaEnabled===true:row.kind!=='verify'||account.mfaEnabled!==true)return null;
   const last=enroll?-1:account.mfaLastStep;if(!Number.isSafeInteger(last)||last< -1)fail('MFA_UNAVAILABLE');
   const cipher=enroll?row.enrollmentCipher:account.mfaCipher;if(!cipher)fail('MFA_UNAVAILABLE');
   const secret=decryptSecret(cipher,material,accountId);let step;try{step=matchedStep(secret,body.code,at.valueOf(),last);}finally{secret.fill(0);}
   if(step===null){const next=await repo.failAttempt(row._id,accountId,tokenHash,row.attempts,at,s);if(next?.state==='locked')await repo.event({accountId,challengeId:row._id,kind:'challenge_locked',at},s);return null;}
   const updated=await repo.acceptAccount(accountId,row.sessionVersion,enroll,cipher,step,at,s);if(!updated)return null;
   if(!await repo.consume(row._id,accountId,tokenHash,row.attempts,at,s))fail('MFA_INVALID');
   await repo.event({accountId,challengeId:row._id,kind:enroll?'enrolled':'verified',at},s);
   return {id:accountId,sessionVersion:updated.sessionVersion,mfaVerified:true};});
  if(!result)fail('MFA_INVALID');return result;
 }
 return {start,finish};
}
module.exports={createMfaService};
