const dotenv = require('dotenv');
dotenv.config({quiet:true});
require('./config/production-reservation').assertLegacyRuntimeNotPilot();
const express = require('express');
const path=require('node:path');
const fs=require('node:fs');
const {requireRole}=require('./middleware/auth');
const {workflowEnabled}=require('./workflow/feature');
const cors = require('cors');
const helmet=require('helmet');
const {rateLimit}=require('express-rate-limit');
const {MongoRateLimitStore}=require('./middleware/mongoRateLimitStore');
const mongoose=require('mongoose');
const adminRoutes = require('./routes/adminRoute');
const collegeRoutes = require('./routes/collageRoute');
const complaintRoutes = require('./routes/complaintRoute');
const complaintTypeRoutes = require('./routes/complaintTypeRoute');
const studentRoutes = require('./routes/studentRoute');
const forumRoutes = require('./routes/forumRoute');
const sessionRoutes = require('./routes/sessionRoutes');
const userLogRoutes = require('./routes/userLogRoute');


const app = express();

app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],scriptSrcAttr:["'none'"],styleSrc:["'self'","'unsafe-inline'"],fontSrc:["'self'"],imgSrc:["'self'","data:"],connectSrc:["'self'"],objectSrc:["'none'"],baseUri:["'none'"],frameAncestors:["'none'"],formAction:["'self'"],upgradeInsecureRequests:process.env.NODE_ENV==='production'?[]:null}}
}));
const hostedStaging=process.env.GRS_HOSTED_STAGING_ENABLED==='true';
if(hostedStaging){
 const {hostedStagingConfig}=require('./config/hosted-staging');hostedStagingConfig(process.env);
 app.use(require('./middleware/stagingAccess').stagingAccess());
}
// Reject hostile browser origins even for simple requests that can reach the server.
app.use('/api',(req,res,next)=>{
  const origin=req.get('origin');
  if((origin&&origin!==process.env.FRONTEND_URL)||(!['GET','HEAD','OPTIONS'].includes(req.method)&&(!origin||origin!==process.env.FRONTEND_URL)))return res.status(403).json({msg:'Forbidden origin'});
  if(['POST','PUT','PATCH'].includes(req.method)&&(Number(req.get('content-length'))>0||req.get('transfer-encoding'))&&!req.is('application/json'))return res.status(415).json({msg:'JSON body required'});
  next();
});
app.use(express.json({limit:'64kb'}));
app.use((_req,res,next)=>{res.set('Cache-Control','no-store');next();});
if(process.env.TRUST_PROXY==='1')app.set('trust proxy',1);
const sharedLimit=workflowEnabled()&&process.env.GRS_DISTRIBUTED_RATE_LIMIT==='true';
const rateOptions=(scope,windowMs,limit)=>({windowMs,limit,standardHeaders:true,legacyHeaders:false,passOnStoreError:false,message:{msg:'Too many requests; try again later'},...(sharedLimit?{store:new MongoRateLimitStore({scope,secret:process.env.JWT_SECRET})}:{})});
const authLimit=rateLimit(rateOptions('auth',15*60*1000,hostedStaging?24:8));
const stagingGlobalAuth=hostedStaging?rateLimit({...rateOptions('staging-auth',15*60*1000,60),keyGenerator:()=> 'staging-global-auth'}):null;
for(const path of ['/api/admin/login','/api/admin/change-password','/api/student/login','/api/student/register','/api/student/change-password','/api/v2/invitations/accept','/api/v2/recovery/reset','/api/v2/student-recovery/reset','/api/v2/mfa/confirm','/api/v2/student-mfa/confirm','/api/v2/account/password']){if(stagingGlobalAuth)app.use(path,stagingGlobalAuth);app.use(path,authLimit);}
if(stagingGlobalAuth)for(const path of ['/api/v2/account/passkeys/register/options','/api/v2/account/passkeys/register/verify','/api/v2/account/passkeys/remove','/api/v2/passkeys/login/options','/api/v2/passkeys/login/verify'])app.use(path,stagingGlobalAuth);
app.use('/api',rateLimit(rateOptions('api',60*1000,180)));


// ✅ CORS - pehle rakho
const corsOptions = {
  origin: (origin, callback) => {
    const allowedOrigins = [
      process.env.FRONTEND_URL,
    ];

    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(null,false);
    }
  },
  credentials: false,
};


// ✅ OPTIONS preflight handle karo
app.use(cors(corsOptions));


app.get('/api/auth/session',requireRole('Admin','Student'),(req,res)=>{
  res.json({id:req.auth.id,role:req.auth.role,name:req.auth.name||(req.auth.role==='Admin'?'Administrator':'Student'),workflowEnabled:workflowEnabled()});
});
if(workflowEnabled()){
  const {createAccountSecurityRouter}=require('./routes/accountSecurityRoute');
  const {createAccountSecurityService}=require('./identity/account-security-service');
  const {createAccountSecurityRepository}=require('./identity/account-security-repository');
  const passwordLimit=rateLimit({...rateOptions('account-security',15*60*1000,5),keyGenerator:r=>r.auth.role+':'+r.auth.id});
  app.use('/api/v2',createAccountSecurityRouter(createAccountSecurityService(createAccountSecurityRepository()),{passwordLimit}));
  // Optional, owner-only controlled email test. Sandbox/off modes never mount it.
  if(hostedStaging&&process.env.GRS_BREVO_MODE==='controlled-test'){
   const {createControlledEmailTestRouter}=require('./routes/controlledEmailTestRoute');
   const {createControlledEmailTestService}=require('./notifications/controlled-email-test-service');
   const {createControlledEmailTestRepository}=require('./notifications/controlled-email-test-repository');
   const testLimit=rateLimit({...rateOptions('email-test',15*60*1000,12),keyGenerator:r=>r.auth.id});
   app.use('/api/v2',createControlledEmailTestRouter(createControlledEmailTestService(createControlledEmailTestRepository()),{startLimit:passwordLimit,verifyLimit:testLimit}));
  }
  const {createPasskeyRouter}=require('./routes/passkeyRoute');
  const {createPasskeyService}=require('./identity/passkey-service');
  const {createPasskeyRepository}=require('./identity/passkey-repository');
  const {normalizeStaffEmail}=require('./identity/policy');
  const {createHash}=require('node:crypto');
  const passkeySource=rateLimit(rateOptions('passkey-source',15*60*1000,hostedStaging?30:12));
  const passkeyIdentity=rateLimit({...rateOptions('passkey-identity',15*60*1000,8),keyGenerator:r=>createHash('sha256').update((r.body?.role==='Admin'?'Admin':'Student')+':'+(normalizeStaffEmail(r.body?.email)||'invalid')).digest('hex')});
  // First-party origin and shared IP/global auth quotas have already protected
  // this boundary. Password and passkey management share one proof quota.
  app.use('/api/v2',createPasskeyRouter(createPasskeyService(createPasskeyRepository()),{accountLimit:passwordLimit,loginLimit:[passkeySource,passkeyIdentity]}));

  app.post('/api/admin/change-password',(_req,res)=>res.status(404).json({error:'LEGACY_DISABLED'}));
  const {createWorkflowRouter}=require('./routes/workflowRoute');
  const {makeService}=require('./workflow/service');
  const {createRepository}=require('./workflow/repository');
  const repository=createRepository();
  const {createInstitutionRouter}=require('./routes/institutionRoute');
  const {createInstitutionService}=require('./institution/service');
  const {createInstitutionRepository}=require('./institution/repository');
  app.use('/api/v2',createInstitutionRouter(createInstitutionService(createInstitutionRepository(repository))));
  const {createSlaPolicyRouter}=require('./routes/slaPolicyRoute');
  const {createSlaPolicyService}=require('./institution/sla-policy-service');
  const {createSlaPolicyRepository}=require('./institution/sla-policy-repository');
  app.use('/api/v2',createSlaPolicyRouter(createSlaPolicyService(createSlaPolicyRepository(repository))));
  const {createMembershipRouter}=require('./routes/membershipRoute');
  const {createMembershipService}=require('./institution/membership-service');
  const {createMembershipRepository}=require('./institution/membership-repository');
  app.use('/api/v2',createMembershipRouter(createMembershipService(createMembershipRepository(repository))));
  const {createRecoveryRouter}=require('./routes/recoveryRoute');
  const {createRecoveryService}=require('./identity/recovery-service');
  const {createRecoveryRepository}=require('./identity/recovery-repository');
  app.use('/api/v2',createRecoveryRouter(createRecoveryService(createRecoveryRepository(repository))));
  const {createStudentRecoveryService}=require('./identity/student-recovery-service');
  const {createStudentRecoveryRepository}=require('./identity/student-recovery-repository');
  app.use('/api/v2',createRecoveryRouter(createStudentRecoveryService(createStudentRecoveryRepository(repository)),{student:true}));
  const {createMfaRouter}=require('./routes/mfaRoute');
  const {createMfaService}=require('./identity/mfa-service');
  const {createMfaRepository}=require('./identity/mfa-repository');
  app.use('/api/v2',createMfaRouter(createMfaService(createMfaRepository(repository))));
  const {createStudentMfaService}=require('./identity/student-mfa-service');
  const {createStudentMfaRepository}=require('./identity/student-mfa-repository');
  app.use('/api/v2',createMfaRouter(createStudentMfaService(createStudentMfaRepository(repository)),{student:true}));
  app.use('/api/v2',createWorkflowRouter(makeService(repository)));
  // The isolated v2 pilot must not coexist with unscoped legacy reads/writes.
  app.use(['/api/college','/api/complaint','/api/complaint-type','/api/forum','/api/session','/api/user-logs'],(_req,res)=>res.status(404).json({error:'LEGACY_DISABLED'}));
  app.use('/api/student',(req,res,next)=>{
    if(req.method==='POST'&&['/login','/logout'].includes(req.path))return next();
    return res.status(404).json({error:'LEGACY_DISABLED'});
  });
}else{
  app.use('/api/v2',(_req,res)=>res.status(404).json({error:'WORKFLOW_DISABLED'}));
}
app.use('/api/admin', adminRoutes);
app.use('/api/college', collegeRoutes);
app.use('/api/complaint', complaintRoutes);
app.use('/api/complaint-type', complaintTypeRoutes);
app.use('/api/student', studentRoutes);
app.use('/api/forum', forumRoutes);
app.use('/api/session', sessionRoutes);
app.use('/api/user-logs', userLogRoutes);

app.get('/api', (_req,res)=>res.json({service:'GRS'}));
app.get('/health',(_req,res)=>res.status(mongoose.connection.readyState===1?200:503).json({status:mongoose.connection.readyState===1?'ready':'unready'}));

// First-party web deployment. No SPA fallback for API paths or missing assets.
const dist=path.resolve(__dirname,'../client/dist');
if(fs.existsSync(path.join(dist,'index.html'))){
  app.use(express.static(dist,{index:false,fallthrough:true,dotfiles:'ignore',redirect:false,setHeaders:(res,file)=>{
    if(file.includes(path.sep+'assets'+path.sep))res.set('Cache-Control','public, max-age=31536000, immutable');
  }}));
  app.get(['/', '/login','/register','/admin-login','/admin-dashboard','/admin-logout','/student','/student/dashboard','/student/logout','/workflow','/demo','/accept-invitation','/recover-staff','/recover-student'],(_req,res)=>res.sendFile(path.join(dist,'index.html')));
}
app.use((req, res) => {
  res.status(404).json({ success: false, message: "Route not found" });
});

app.use((err, req, res, next) => {
  if(err?.code==='GRS_RATE_LIMIT_UNAVAILABLE')return res.status(503).json({success:false,message:"Request protection unavailable"});
  console.error("API request failed");
  const status=err?.status===413?413:err?.status===400?400:500;
  res.status(status).json({success:false,message:status===500?"Internal Server Error":"Invalid request"});
});

module.exports = app;
