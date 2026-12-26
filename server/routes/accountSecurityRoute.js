const express=require('express');
const {requireRole}=require('../middleware/auth');
const {clearSessionCookie}=require('../middleware/sessionCookie');
const {PolicyError}=require('../workflow/policy');
const codes={INVALID_INPUT:400,ACCOUNT_VERIFICATION_FAILED:401,SESSION_CHANGED:409,ACCOUNT_SECURITY_UNAVAILABLE:503};
function createAccountSecurityRouter(service,{passwordLimit=(_req,_res,next)=>next()}={}){
 const router=express.Router();
 const handle=fn=>async(req,res)=>{
  res.set('Cache-Control','no-store');
  try{return res.json(await fn(req,res));}catch(e){
   if(e instanceof PolicyError&&Object.hasOwn(codes,e.code)){if(e.code==='SESSION_CHANGED')clearSessionCookie(res);return res.status(codes[e.code]).json({error:e.code});}
   return res.status(503).json({error:'ACCOUNT_SECURITY_UNAVAILABLE'});
  }
 };
 router.get('/account/security',requireRole('Admin','Student'),handle(r=>{if(Object.keys(r.query).length)return Promise.reject(new PolicyError('INVALID_INPUT'));return service.status(r.auth);}));
 router.post('/account/password',requireRole('Admin','Student'),passwordLimit,handle(async(r,res)=>{const result=await service.changePassword(r.auth,r.body);clearSessionCookie(res);return result;}));
 return router;
}
module.exports={createAccountSecurityRouter};
