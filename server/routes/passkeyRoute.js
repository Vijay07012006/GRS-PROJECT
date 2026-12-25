const express=require('express');
const {requireRole,signSession}=require('../middleware/auth');
const {setSessionCookie,clearSessionCookie}=require('../middleware/sessionCookie');
const {PolicyError}=require('../workflow/policy');
const codes={PASSKEY_INPUT:400,PASSKEY_INVALID:401,PASSKEY_VERIFICATION_FAILED:401,PASSKEY_SESSION_CHANGED:409,PASSKEY_CONFLICT:409,PASSKEY_UNAVAILABLE:503};
function createPasskeyRouter(service,{accountLimit=(_req,_res,next)=>next(),loginLimit=(_req,_res,next)=>next()}={}){
 const router=express.Router(),auth=requireRole('Admin','Student');
 const handle=fn=>async(req,res)=>{
  res.set('Cache-Control','no-store');
  try{return res.json(await fn(req,res));}catch(e){
   if(e instanceof PolicyError&&Object.hasOwn(codes,e.code)){
    if(e.code==='PASSKEY_SESSION_CHANGED')clearSessionCookie(res);
    return res.status(codes[e.code]).json({error:e.code});
   }
   return res.status(503).json({error:'PASSKEY_UNAVAILABLE'});
  }
 };
 router.get('/account/passkeys',auth,handle(r=>{if(Object.keys(r.query).length)throw new PolicyError('PASSKEY_INPUT');return service.list(r.auth);}));
 router.post('/account/passkeys/register/options',auth,accountLimit,handle(r=>service.registerOptions(r.auth,r.body)));
 router.post('/account/passkeys/register/verify',auth,accountLimit,handle(r=>service.registerVerify(r.auth,r.body)));
 router.post('/account/passkeys/remove',auth,accountLimit,handle(async(r,res)=>{const result=await service.remove(r.auth,r.body);clearSessionCookie(res);return result;}));
 router.post('/passkeys/login/options',loginLimit,handle(r=>service.loginOptions(r.body)));
 router.post('/passkeys/login/verify',loginLimit,handle(async(r,res)=>{
  const account=await service.loginVerify(r.body);
  // Only the verified public-key ceremony can authorize the MFA assurance
  // flag. Never grant it from a client-supplied assertion or account email.
  const token=signSession(account,account.role,{mfaVerified:true});
  setSessionCookie(res,token,account.role);
  return {msg:'Login successful',workflowEnabled:true,role:account.role,...(account.role==='Student'?{studentId:String(account._id)}:{id:String(account._id)})};
 }));
 return router;
}
module.exports={createPasskeyRouter};
