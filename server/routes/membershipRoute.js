const express=require('express');
const {requireRole}=require('../middleware/auth');
const {PolicyError}=require('../workflow/policy');
const {exact,fail}=require('../institution/membership-policy');
const empty=req=>{if(!exact(req.body??{},[]))fail('INVALID_INPUT');};
const codes={FORBIDDEN:403,INVALID_ID:400,INVALID_INPUT:400,INVITE_UNAVAILABLE:409,NOT_FOUND:404,CONFLICT:409};
function createMembershipRouter(service){
 const router=express.Router(),root='/institutions/:institutionId/governance';
 const handle=(fn,status=200)=>async(req,res)=>{try{return res.status(status).json(await fn(req));}catch(e){if(e instanceof PolicyError&&Object.hasOwn(codes,e.code))return res.status(codes[e.code]).json({error:e.code});return res.status(503).json({error:'GOVERNANCE_UNAVAILABLE'});}};
 router.use(root,requireRole('Admin'));
 router.get(root+'/capability',handle(r=>service.capability(r.auth,r.params.institutionId)));
 router.get(root+'/invitations',handle(r=>service.invites(r.auth,r.params.institutionId,r.query)));
 router.post(root+'/invitations',handle(r=>service.issue(r.auth,r.params.institutionId,r.body),201));
 router.post(root+'/invitations/:invitationId/revoke',handle(r=>{empty(r);return service.revokeInvite(r.auth,r.params.institutionId,r.params.invitationId);}));
 router.post(root+'/memberships/:membershipId/revoke',handle(r=>{empty(r);return service.revokeMembership(r.auth,r.params.institutionId,r.params.membershipId);}));
 router.get(root+'/events',handle(r=>service.events(r.auth,r.params.institutionId,r.query)));
 router.post('/invitations/accept',requireRole('Admin'),handle(r=>service.accept(r.auth,r.body)));
 return router;
}
module.exports={createMembershipRouter};
