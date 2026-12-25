const express=require('express');
const {requireRole}=require('../middleware/auth');
const {PolicyError}=require('../workflow/policy');
const statuses={FORBIDDEN:403,INVALID_ID:400,INVALID_INPUT:400,INVALID_ACTION:400,INVALID_ASSIGNEE:400,INVALID_TRANSITION:409,INVALID_REVISION:409,CONFLICT:409,NOT_FOUND:404};
function createWorkflowRouter(service){
 const router=express.Router();
 router.use(requireRole('Student','Admin'));
 const handle=(run,status=200)=>async(req,res)=>{
  try{return res.status(status).json(await run(req));}
  catch(err){
   if(err instanceof PolicyError&&Object.hasOwn(statuses,err.code))return res.status(statuses[err.code]).json({error:err.code});
   // No raw MongoDB error, connection string, request body or stack trace.
   return res.status(503).json({error:'WORKFLOW_UNAVAILABLE'});
  }
 };
 router.get('/context',handle(r=>service.contexts(r.auth)));
 const root='/institutions/:institutionId';
 router.get(root+'/context',handle(r=>service.context(r.auth,r.params.institutionId)));
 router.get(root+'/departments',handle(r=>service.departments(r.auth,r.params.institutionId,r.query)));
 router.get(root+'/resolvers',handle(r=>service.resolverOptions(r.auth,r.params.institutionId)));
 router.get(root+'/audit',handle(r=>service.listAudit(r.auth,r.params.institutionId,r.query)));
 router.get(root+'/cases',handle(r=>service.list(r.auth,r.params.institutionId,r.query)));
 router.post(root+'/cases',handle(r=>service.create(r.auth,r.params.institutionId,r.body),201));
 router.get(root+'/cases/:caseId',handle(r=>service.read(r.auth,r.params.institutionId,r.params.caseId)));
 router.post(root+'/cases/:caseId/transitions',handle(r=>service.transition(r.auth,r.params.institutionId,r.params.caseId,r.body)));
 router.get(root+'/audit/:caseId',handle(r=>service.audit(r.auth,r.params.institutionId,r.params.caseId)));
 return router;
}
module.exports={createWorkflowRouter};
