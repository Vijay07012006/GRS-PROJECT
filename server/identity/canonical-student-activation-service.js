'use strict';
const {id,exact,fail}=require('./policy');
const {validRequest}=require('./canonical-student-activation-policy');
// Synthetic fixture only; no route, authentication/session issuance or account creation.
function createCanonicalStudentActivationService(repo){
 if(!repo)throw Error('Synthetic enrollment configuration unavailable');
 async function activate(credential,b){if(!validRequest(b))fail('INVALID_INPUT');return repo.activate(await repo.authenticate(credential),b);}
 async function context(credential,b){if(!exact(b,['institutionId'])||!id(b.institutionId))fail('INVALID_INPUT');return repo.context(await repo.authenticate(credential),b);}
 return {activate,context};
}
module.exports={createCanonicalStudentActivationService};
