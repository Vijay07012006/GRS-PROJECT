// Activation remains local/synthetic only until production migration and
// independently verified release gates. Closed by default.
function workflowEnabled(env=process.env){
 return env.GRS_WORKFLOW_ENABLED==='true'&&['development','test'].includes(env.NODE_ENV)&&env.PUBLIC_REGISTRATION_ENABLED!=='true';
}
module.exports={workflowEnabled};
