// Default production remains closed. Hosted staging is a distinct opt-in,
// synthetic-only target whose complete runtime preflight must pass.
const {hostedStagingConfig}=require('../config/hosted-staging');
function workflowEnabled(env=process.env){
 if(env.GRS_HOSTED_STAGING_ENABLED==='true'){
  try{hostedStagingConfig(env);return true;}catch{return false;}
 }
 return env.GRS_WORKFLOW_ENABLED==='true'&&['development','test'].includes(env.NODE_ENV)&&env.PUBLIC_REGISTRATION_ENABLED!=='true';
}
module.exports={workflowEnabled};
