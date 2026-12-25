const express=require('express');
const {requireRole}=require('../middleware/auth');
const {PolicyError}=require('../workflow/policy');
const codes={FORBIDDEN:403,INVALID_ID:400,INVALID_INPUT:400,INVALID_PARENT:400,NOT_FOUND:404,CONFLICT:409,ACTIVE_DEPARTMENTS:409,ACTIVE_ENROLLMENTS:409};
function createInstitutionRouter(service){
 const router=express.Router();
 const root='/institutions/:institutionId/administration';
 const handler=(fn,status=200)=>async(req,res)=>{
  try{return res.status(status).json(await fn(req));}
  catch(err){if(err instanceof PolicyError&&Object.hasOwn(codes,err.code))return res.status(codes[err.code]).json({error:err.code});return res.status(503).json({error:'ADMINISTRATION_UNAVAILABLE'});}
 };
 router.use(root,requireRole('Admin'));
 router.get(root+'/units',handler(r=>service.units(r.auth,r.params.institutionId,r.query)));
 router.post(root+'/units',handler(r=>service.create(r.auth,r.params.institutionId,r.body),201));
 router.post(root+'/units/:unitId/changes',handler(r=>service.change(r.auth,r.params.institutionId,r.params.unitId,r.body)));
 router.get(root+'/memberships',handler(r=>service.memberships(r.auth,r.params.institutionId,r.query)));
 router.get(root+'/events',handler(r=>service.events(r.auth,r.params.institutionId,r.query)));
 return router;
}
module.exports={createInstitutionRouter};
