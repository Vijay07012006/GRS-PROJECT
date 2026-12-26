const {mfaKey,studentMfaKey}=require('../identity/mfa-crypto');
const {hostedStagingConfig,targetsStagingDatabase}=require('./hosted-staging');
const {pilotDatabaseConfig}=require('../identity/operator');
const {assertLegacyRuntimeNotPilot}=require('./production-reservation');
function readRuntime(env=process.env){
  assertLegacyRuntimeNotPilot(env);
  const {MONGO_URI,JWT_SECRET,FRONTEND_URL,NODE_ENV,TRUST_PROXY,PUBLIC_REGISTRATION_ENABLED}=env;
  if(typeof MONGO_URI!=='string'||!/^mongodb(?:\+srv)?:\/\//.test(MONGO_URI))throw Error('Invalid database configuration');
  if(typeof JWT_SECRET!=='string'||Buffer.byteLength(JWT_SECRET)<32||/^\s*$/.test(JWT_SECRET))throw Error('Invalid authentication configuration');
  let frontend;
  try{frontend=new URL(FRONTEND_URL);}catch{throw Error('Invalid frontend origin');}
  if(!['http:','https:'].includes(frontend.protocol)||frontend.username||frontend.password||frontend.origin!==FRONTEND_URL||
     (NODE_ENV==='production'&&frontend.protocol!=='https:'))throw Error('Invalid frontend origin');
  if(NODE_ENV!=='production'&& !['localhost','127.0.0.1','[::1]'].includes(frontend.hostname))throw Error('Development origin must be loopback');
  if(TRUST_PROXY!==undefined&&!['0','1'].includes(TRUST_PROXY))throw Error('Invalid proxy configuration');
  if(PUBLIC_REGISTRATION_ENABLED!==undefined&&!['false','true'].includes(PUBLIC_REGISTRATION_ENABLED))throw Error('Invalid enrollment configuration');
  if(env.GRS_WORKFLOW_ENABLED!==undefined&&!['false','true'].includes(env.GRS_WORKFLOW_ENABLED))throw Error('Invalid workflow configuration');
  if(env.GRS_HOSTED_STAGING_ENABLED!==undefined&&!['false','true'].includes(env.GRS_HOSTED_STAGING_ENABLED))throw Error('Invalid hosted staging configuration');
  const hosted=env.GRS_HOSTED_STAGING_ENABLED==='true';
  if(hosted)hostedStagingConfig(env);
  if(!hosted&&targetsStagingDatabase(MONGO_URI))throw Error('Hosted staging database refused outside explicit mode');
  if(!hosted&&env.GRS_WORKFLOW_ENABLED==='true'&&(!['development','test'].includes(NODE_ENV)||PUBLIC_REGISTRATION_ENABLED==='true'))throw Error('Workflow pilot is isolated and must not be used in production');
  if(env.GRS_REQUIRE_STAFF_MFA!==undefined&&!['true','false'].includes(env.GRS_REQUIRE_STAFF_MFA))throw Error('Invalid MFA configuration');
  if(env.GRS_REQUIRE_STAFF_MFA==='true'&&(env.GRS_WORKFLOW_ENABLED!=='true'||!mfaKey(env)))throw Error('Isolated staff MFA requires protected configuration');
  if(env.GRS_MFA_ENCRYPTION_KEY!==undefined&&!mfaKey(env))throw Error('Invalid MFA encryption configuration');
  if(env.GRS_REQUIRE_STUDENT_MFA!==undefined&&!['true','false'].includes(env.GRS_REQUIRE_STUDENT_MFA))throw Error('Invalid student MFA configuration');
  if(env.GRS_REQUIRE_STUDENT_MFA==='true'&&(env.GRS_WORKFLOW_ENABLED!=='true'||!studentMfaKey(env)))throw Error('Isolated student MFA requires protected configuration');
  if(env.GRS_STUDENT_MFA_ENCRYPTION_KEY!==undefined&&!studentMfaKey(env))throw Error('Invalid student MFA encryption configuration');
  if(env.GRS_DISTRIBUTED_RATE_LIMIT!==undefined&&!['true','false'].includes(env.GRS_DISTRIBUTED_RATE_LIMIT))throw Error('Invalid shared rate limit configuration');
  if(env.GRS_DISTRIBUTED_RATE_LIMIT==='true'&&env.GRS_WORKFLOW_ENABLED!=='true')throw Error('Shared rate limit is isolated only');
  if(!hosted&&env.GRS_WORKFLOW_ENABLED==='true'){pilotDatabaseConfig(env);if(env.GRS_DISTRIBUTED_RATE_LIMIT!=='true')throw Error('Isolated protected startup requires shared rate limiting');}
  const port=env.PORT===undefined?5000:Number(env.PORT);
  if(!Number.isInteger(port)||port<1||port>65535)throw Error('Invalid listener configuration');
  return Object.freeze({port,frontendOrigin:frontend.origin});
}
module.exports={readRuntime};
