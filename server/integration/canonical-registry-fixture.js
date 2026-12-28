'use strict';
// Disposable test helper only. Keys are locally generated test authorities,
// never imported by the server, browser configuration or production path.
const {randomBytes,sign}=require('node:crypto');
const {governancePayload,keyString,COMMAND_TTL}=require('../identity/production-registry');
function signedGovernance(platform,now,command){
 const payload={departmentId:null,purpose:null,publicKey:null,label:null,expectedRevision:null,commandId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+COMMAND_TTL,...command};
 return {payload,signature:sign(null,governancePayload(payload),platform.privateKey).toString('base64url')};
}
async function registerFixtureSchool(core,{platform,institutionId,owner,provisioning,eligibility,departmentIds=[],now}){
 const send=command=>core.registry.apply(signedGovernance(platform,now,{institutionId,...command}));
 await send({action:'register-school',label:'Synthetic school'});
 for(const [purpose,key] of Object.entries({owner,provisioning,eligibility}))if(key)await send({action:'set-signer',purpose,publicKey:keyString(key)});
 for(const departmentId of departmentIds)await send({action:'register-department',departmentId,label:'Synthetic department'});
}
module.exports={registerFixtureSchool,signedGovernance};
