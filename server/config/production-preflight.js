'use strict';
const {DATABASE,PRINCIPAL,MIGRATOR,hasEdgePreviewEnv}=require('./production-reservation');
const {createHash}=require('node:crypto');
const {readPilotEmailConfig,ENV_NAMES}=require('./production-email-config');
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const idx=(key,unique=false,extra={})=>({key,unique,...extra});
// Planned canonical v8 namespace; deliberately not the Mongoose fixture
// collection names. Every collection must have explicit schema and indexes
// provisioned by a separate migration principal before an adapter is written.
const CATALOG=Object.freeze({
 pilot_institutions:[],
 pilot_departments:[idx({institutionId:1,_id:1})],
 pilot_school_signers:[idx({institutionId:1,purpose:1,revision:1},true),idx({institutionId:1,purpose:1},true,{partialFilterExpression:{active:true}}),idx({fingerprint:1},true)],
 pilot_governance_receipts:[idx({commandId:1},true),idx({institutionId:1,createdAt:1})],
 pilot_accounts:[idx({canonicalEmail:1},true)],
 pilot_owner_ceremonies:[idx({handleDigest:1},true),idx({ceremonyId:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_owner_mailbox_proofs:[idx({ceremonyRecordId:1},true),idx({challengeId:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_account_provisioning:[idx({approvalId:1},true),idx({handleDigest:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_credentials:[idx({identityId:1},true)],
 pilot_passkeys:[idx({credentialId:1},true),idx({identityId:1})],
 pilot_passkey_challenges:[idx({challengeDigest:1},true),idx({identityId:1,purpose:1,consumedAt:1}),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_owner_grants:[idx({institutionId:1},true)],
 pilot_owner_authorities:[idx({institutionId:1,identityId:1},true)],
 pilot_memberships:[idx({institutionId:1,identityId:1},true),idx({sourceInvitationId:1},true),idx({identityId:1,active:1,institutionId:1}),idx({institutionId:1,role:1,active:1,identityId:1})],
 pilot_enrollments:[idx({institutionId:1,identityId:1},true),idx({sourcePendingId:1},true),idx({identityId:1,active:1,institutionId:1}),idx({institutionId:1,departmentId:1,active:1})],
 pilot_pending:[idx({institutionId:1,email:1},true,{partialFilterExpression:{state:{$in:['prepared','awaiting_code','email_verified','review_approved']}}}),idx({institutionId:1,identityId:1},true,{partialFilterExpression:{state:{$in:['prepared','awaiting_code','email_verified','review_approved']}}}),idx({institutionId:1,state:1,_id:1})],
 pilot_invites:[idx({institutionId:1,targetEmail:1},true,{partialFilterExpression:{open:true}}),idx({institutionId:1,_id:1}),idx({targetIdentityId:1,open:1})],
 pilot_email_changes:[idx({identityId:1},true,{partialFilterExpression:{open:true}}),idx({identityId:1,_id:1}),idx({sessionId:1,open:1})],
 pilot_sessions:[idx({tokenDigest:1},true),idx({identityId:1,sessionVersion:1}),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_audit:[idx({institutionId:1,createdAt:1,_id:1})],
 pilot_rate_limits:[idx({keyHash:1,windowStart:1},true),idx({expiresAt:1},false,{expireAfterSeconds:0})],
 pilot_grievances:[idx({institutionId:1,studentId:1,_id:-1}),idx({institutionId:1,assigneeId:1,_id:-1}),idx({institutionId:1,state:1,_id:-1}),idx({institutionId:1,_id:-1})],
 pilot_grievance_events:[idx({institutionId:1,caseId:1,revision:1},true)],
 pilot_migration_marker:[]
});
const KEY_NAMES=['GRS_PILOT_SESSION_KEY','GRS_PILOT_MFA_KEY','GRS_PILOT_CEREMONY_KEY','GRS_PILOT_EMAIL_PROOF_KEY','GRS_PILOT_RATE_KEY','GRS_PILOT_MARKER'];
const REQUIRED_ENV=['NODE_ENV','GRS_CANONICAL_PILOT_MODE','GRS_PILOT_ORIGIN','GRS_PILOT_ATLAS_HOST','GRS_PILOT_APP_URI',...KEY_NAMES];
const BLOCKED_ENV=['MONGO_URI','FRONTEND_URL','JWT_SECRET','GRS_MFA_ENCRYPTION_KEY','GRS_STUDENT_MFA_ENCRYPTION_KEY','GRS_STAGING_ACCESS_KEY','GRS_STAGING_MARKER','GRS_STAGING_ATLAS_HOST','GRS_BREVO_API_KEY','GRS_BREVO_MODE'];
const DISABLED_FLAGS=['GRS_HOSTED_STAGING_ENABLED','GRS_WORKFLOW_ENABLED','PUBLIC_REGISTRATION_ENABLED','GRS_DISTRIBUTED_RATE_LIMIT','GRS_REQUIRE_STAFF_MFA','GRS_REQUIRE_STUDENT_MFA'];
function configCheck(env){
 if(!env||hasEdgePreviewEnv(env)||REQUIRED_ENV.some(k=>typeof env[k]!=='string')||env.NODE_ENV!=='production'||env.GRS_CANONICAL_PILOT_MODE!=='preflight'||
  BLOCKED_ENV.some(k=>env[k]!==undefined)||Object.keys(env).some(k=>k.startsWith('GRS_BREVO_'))||DISABLED_FLAGS.some(k=>env[k]!==undefined&&env[k]!=='false')||
  Object.keys(env).some(k=>k.startsWith('GRS_PILOT_')&&!REQUIRED_ENV.includes(k)&&!ENV_NAMES.includes(k)))return null;
 if(KEY_NAMES.some(k=>!hex(env[k]))||new Set(KEY_NAMES.map(k=>env[k])).size!==KEY_NAMES.length)return null;
 let origin,uri;try{origin=new URL(env.GRS_PILOT_ORIGIN);uri=new URL(env.GRS_PILOT_APP_URI);}catch{return null;}
 if(origin.protocol!=='https:'||origin.origin!==env.GRS_PILOT_ORIGIN||origin.username||origin.password||origin.port||!/^grs-pilot(?:-[a-z0-9]+)*\.onrender\.com$/.test(origin.hostname))return null;
 if(typeof env.GRS_PILOT_ATLAS_HOST!=='string'||!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.mongodb\.net$/.test(env.GRS_PILOT_ATLAS_HOST)||env.GRS_PILOT_APP_URI.length>4096||
 uri.protocol!=='mongodb+srv:'||uri.hostname!==env.GRS_PILOT_ATLAS_HOST||uri.port||uri.hash||uri.username!==PRINCIPAL||!uri.password||uri.pathname!=='/'+DATABASE)return null;
 const allowed=new Map([['retryWrites','true'],['w','majority'],['tls','true'],['authSource','admin'],['readPreference','primary']]);
 const seen=new Set();for(const [k,v] of uri.searchParams){if(seen.has(k)||!allowed.has(k)||allowed.get(k)!==v)return null;seen.add(k);}
 if(!seen.has('retryWrites')||!seen.has('w'))return null;
 let email;try{email=readPilotEmailConfig(env);}catch{return null;}
 // No actual config value enters output or report.
 return {emailMode:email.mode,markerDigest:createHash('sha256').update('grs:pilot:preflight:v8:'+env.GRS_PILOT_MARKER).digest('hex')};
}
function indexEqual(a,b){
 // Field ordering matters for Mongo compound keys. No sparse, collation,
 // hidden or other unreviewed index behavior accepted.
 return exact(a,Object.keys(b))&&JSON.stringify(a.key)===JSON.stringify(b.key)&&a.unique===b.unique&&
 (!Object.hasOwn(b,'partialFilterExpression')||JSON.stringify(a.partialFilterExpression)===JSON.stringify(b.partialFilterExpression))&&
 (!Object.hasOwn(b,'expireAfterSeconds')||a.expireAfterSeconds===b.expireAfterSeconds);
}
function runtimeActions(name){
 if(name==='pilot_migration_marker')return ['find'];
 if(['pilot_audit','pilot_governance_receipts','pilot_grievance_events'].includes(name))return ['find','insert'];
 if(name==='pilot_sessions'||name==='pilot_rate_limits')return ['find','insert','update','remove'];
 return ['find','insert','update'];
}
function sameSet(a,b){return Array.isArray(a)&&a.length===b.length&&new Set(a).size===a.length&&b.every(x=>a.includes(x));}
function catalogCheck(manifest,config){
 if(!config||!exact(manifest,['database','principal','migrationPrincipal','schemaVersion','markerDigest','state','collections','permissions'])||
 manifest.database!==DATABASE||manifest.principal!==PRINCIPAL||manifest.migrationPrincipal!==MIGRATOR||manifest.schemaVersion!==8||
 manifest.markerDigest!==config.markerDigest||manifest.state!=='planned'||!exact(manifest.collections,Object.keys(CATALOG))||!exact(manifest.permissions,Object.keys(CATALOG)))return false;
 return Object.entries(CATALOG).every(([name,indexes])=>{
  const c=manifest.collections[name];return exact(c,['indexes','validatorMode'])&&c.validatorMode==='strict-error'&&Array.isArray(c.indexes)&&c.indexes.length===indexes.length&&
   indexes.every(i=>c.indexes.filter(a=>indexEqual(a,i)).length===1)&&sameSet(manifest.permissions[name],runtimeActions(name));
 });
}
function preflight(env,manifest){
 const config=configCheck(env),catalog=!!config&&catalogCheck(manifest,config);
 return Object.freeze({configuration:config?'PASS':'FAIL',emailConfiguration:config?config.emailMode==='off'?'OFF':'SANDBOX_CONFIGURED':'REFUSED',catalogContract:catalog?'PASS':'FAIL',releaseApproved:false,
  blockers:['REAL_IDENTITY_SCOPE_AND_PRODUCTION_AUTH_REVIEW_PENDING','CANONICAL_PRODUCTION_ROUTE_MOUNT_NOT_IMPLEMENTED','MIGRATION_EXECUTION_AND_INDEPENDENT_INDEX_PRIVILEGE_VERIFICATION_PENDING','INSTITUTION_APPROVAL_AND_PRIVACY_REVIEW_PENDING','VERIFIED_PROVIDER_LIVE_DELIVERY_AND_RECOVERY_REVIEW_PENDING']});
}
module.exports={preflight,CATALOG,runtimeActions};
