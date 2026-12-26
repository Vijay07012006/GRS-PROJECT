'use strict';
const express=require('express');
const {requireRole}=require('../middleware/auth');
const {PolicyError}=require('../workflow/policy');
const codes={FORBIDDEN:403,TEST_DISABLED:404,INVALID_INPUT:400,TEST_PROOF_FAILED:401,TEST_ALREADY_PENDING:409,TEST_NOT_CONFIRMED:503,EMAIL_CODE_INVALID:400};
function createControlledEmailTestRouter(service,{startLimit=(_req,_res,next)=>next(),verifyLimit=(_req,_res,next)=>next()}={}){
 const router=express.Router(),root='/institutions/:institutionId/administration/email-test';
 const handler=fn=>async(req,res)=>{res.set('Cache-Control','no-store');try{return res.json(await fn(req));}catch(e){return res.status(e instanceof PolicyError&&Object.hasOwn(codes,e.code)?codes[e.code]:503).json({error:e instanceof PolicyError&&Object.hasOwn(codes,e.code)?e.code:'TEST_NOT_CONFIRMED'});}};
 router.get(root,requireRole('Admin'),handler(r=>service.status(r.auth,r.params.institutionId)));
 router.post(root+'/start',requireRole('Admin'),startLimit,handler(r=>service.start(r.auth,r.params.institutionId,r.body)));
 router.post(root+'/verify',requireRole('Admin'),verifyLimit,handler(r=>service.verify(r.auth,r.params.institutionId,r.body)));
 return router;
}
module.exports={createControlledEmailTestRouter};
