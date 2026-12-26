'use strict';
const {CATALOG,runtimeActions}=require('../config/production-preflight');
const {createHash}=require('node:crypto');
const enumString=(...values)=>({bsonType:'string',enum:values});
const string=(maxLength,pattern)=>({bsonType:'string',minLength:1,maxLength,...(pattern?{pattern}:{})});
const id={bsonType:'objectId'}, date={bsonType:'date'},bool={bsonType:'bool'};
const integer=(minimum=0,maximum=Number.MAX_SAFE_INTEGER)=>({bsonType:['int','long','double'],minimum,maximum,multipleOf:1});
const nullable=schema=>({anyOf:[schema,{bsonType:'null'}]});
const hex64=string(64,'^[a-f0-9]{64}$');
const email=string(254,'^(?![^@]*\\.\\.)[a-z0-9](?:[a-z0-9._+\\-]{0,62}[a-z0-9_+\\-])?@[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?)+$');
const passwordHash=string(60,'^\\$2[aby]\\$[0-9]{2}\\$[./A-Za-z0-9]{53}$');
const tokenId=string(1400,'^[A-Za-z0-9_-]+$'),shortToken=string(43,'^[A-Za-z0-9_-]{43}$');
const role=enumString('Triage','Resolver','Supervisor','Auditor');
const commonTime={createdAt:date,updatedAt:date};
function object(required,optional={}){return {bsonType:'object',required:Object.keys(required),additionalProperties:false,properties:{...required,...optional}};}
function record(required,optional={}){return object({_id:id,...required},optional);}
const revisions={revision:integer(),fence:integer()};
const relation={institutionId:id,identityId:id,verifiedAt:date,active:bool,...revisions,...commonTime};
const issuer={issuerIdentityId:id,issuerGrantId:id,issuerGrantRevision:integer(),issuerMembershipId:id,issuerMembershipRevision:integer()};
const challenge=object({challengeId:string(48,'^[a-f0-9]{48}$'),issuedAt:integer(),expiresAt:integer(),attempts:integer(0,5),consumedAt:nullable(integer())},{digest:hex64});
const review=object({reviewerId:id,authorityGrantId:id,authorityGrantVerifiedAt:date,authorityGrantRevision:integer(),reviewerMembershipId:id,reviewerMembershipVerifiedAt:date,reviewerMembershipRevision:integer(),reviewerSessionVersion:integer(),actorRole:enumString('InstitutionAdmin'),decision:enumString('approve','deny'),reason:enumString('enrollment_verified','enrollment_unconfirmed','duplicate_application','ineligible'),reviewedRevision:integer(),reviewedEmailVerifiedAt:date,decidedAt:date,eligibilityProofDigest:hex64,eligibilitySignerId:id,eligibilitySignerRevision:integer()});
const activeReceipt=object({identityId:id,enrollmentId:id,approvedRevision:integer(),activatedAt:date});
const acceptanceReceipt=object({membershipId:id,identityId:id,acceptedAt:date,acceptedRevision:integer()});
const changeReceipt=object({identityId:id,previousEmailRevision:integer(),newEmailRevision:integer(),previousSessionVersion:integer(),newSessionVersion:integer(),requestRevision:integer(),changedAt:date});
const governanceAction=enumString('register-school','disable-school','register-department','disable-department','set-signer','revoke-signer');
const registryStatus={active:bool,...revisions,...commonTime,disabledAt:nullable(date)};
const grievanceState=enumString('submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','resolved','reopened','rejected');
const grievanceKind=enumString('submitted','triage','assign','reassign','start','request_information','provide_information','propose_resolution','approve_resolution','return_for_work','reject','reopen','escalate','submit_feedback');
const grievanceRole=enumString('Student','Triage','Resolver','Supervisor');
const grievanceEvent=object({kind:grievanceKind,actorId:id,actorRole:grievanceRole,to:grievanceState,revision:integer(0,499),at:date},{from:grievanceState,assigneeId:id,note:string(2000)});
const schemas={
 pilot_institutions:record({label:string(80),...registryStatus}),
 pilot_departments:record({institutionId:id,label:string(80),...registryStatus}),
 pilot_school_signers:record({institutionId:id,purpose:enumString('owner','provisioning','eligibility'),publicKey:string(59,'^[A-Za-z0-9_-]{59}$'),fingerprint:hex64,...registryStatus}),
 pilot_governance_receipts:record({commandId:shortToken,institutionId:id,action:governanceAction,digest:hex64,createdAt:date}),
 pilot_accounts:record({canonicalEmail:email,emailVerifiedAt:date,emailRevision:integer(),sessionVersion:integer(),disabled:bool,fence:integer(),...commonTime}),
 pilot_owner_ceremonies:record({institutionId:id,email,ceremonyId:shortToken,handleDigest:hex64,csrfDigest:hex64,state:enumString('prepared','claimed','completed','failed'),createdAt:date,expiresAt:date,consumedAt:nullable(date)},{seedCipher:string(256,'^[A-Za-z0-9_.:-]+$'),claimDigest:hex64,ownerApprovalDigest:hex64,ownerSignerId:id,ownerSignerRevision:integer()}),
 pilot_owner_mailbox_proofs:record({ceremonyRecordId:id,ceremonyId:shortToken,institutionId:id,emailDigest:hex64,challengeId:string(48,'^[a-f0-9]{48}$'),purpose:enumString('mailbox-owner-possession'),state:enumString('prepared','awaiting_code','delivery_failed','locked','verified','consumed'),attempts:integer(0,5),createdAt:date,expiresAt:date,verifiedAt:nullable(date),consumedAt:nullable(date)},{digest:hex64}),
 pilot_account_provisioning:record({approvalId:shortToken,approvalDigest:hex64,signerId:id,signerRevision:integer(),institutionId:id,email,purpose:enumString('staff-account','student-account'),handleDigest:hex64,csrfDigest:hex64,grantId:id,grantRevision:integer(),authorityId:id,authorityRevision:integer(),state:enumString('prepared','awaiting_code','verified','locked','delivery_failed','revoked','completed'),attempts:integer(0,5),createdAt:date,expiresAt:date,verifiedAt:nullable(date),consumedAt:nullable(date)},{otpDigest:hex64,seedCipher:string(256,'^[A-Za-z0-9_.:-]+$'),identityId:id}),
 pilot_credentials:record({identityId:id,active:bool,passwordHash,mfaCipher:string(256,'^[A-Za-z0-9_.:-]+$'),mfaKeyVersion:integer(1,1000000),lastStep:integer(-1),passwordChangedAt:date,mfaConfiguredAt:date,passkeyHandle:shortToken,...commonTime}),
 pilot_passkeys:record({identityId:id,credentialId:tokenId,publicKey:string(2048,'^[A-Za-z0-9_-]+$'),rpID:string(253,'^[a-z0-9.-]+$'),counter:integer(0,4294967295),deviceType:enumString('singleDevice','multiDevice'),backedUp:bool,label:string(60),active:bool,revision:integer(),revokedAt:nullable(date),createdAt:date,lastUsedAt:nullable(date)}),
 pilot_passkey_challenges:record({challengeDigest:hex64,purpose:enumString('register','login'),origin:string(255),rpID:string(253),identityId:nullable(id),emailDigest:hex64,sessionId:nullable(id),sessionVersion:nullable(integer()),credentialRecordId:nullable(id),label:nullable(string(60)),createdAt:date,expiresAt:date,consumedAt:nullable(date)}),
 pilot_owner_grants:record(relation),
 pilot_owner_authorities:record({...relation,role:enumString('InstitutionAdmin')}),
 pilot_memberships:record({...relation,role,sourceInvitationId:id,issuerGrantId:id,issuerGrantRevision:integer(),issuerMembershipId:id,issuerMembershipRevision:integer(),revokedAt:nullable(date)}),
 pilot_enrollments:record({...relation,departmentId:id,sourcePendingId:id,reviewerId:id,reviewAuthorityGrantId:id,reviewerMembershipId:id,approvedRevision:integer(),revokedAt:nullable(date)}),
 pilot_pending:record({institutionId:id,departmentId:id,identityId:id,email,emailRevision:integer(),sessionVersion:integer(),state:enumString('prepared','awaiting_code','delivery_failed','email_verified','locked','review_approved','review_denied','enrollment_activated','revoked'),challenge,revision:integer(),emailVerifiedAt:nullable(date),...commonTime},{review,activationReceipt:activeReceipt}),
 pilot_invites:record({institutionId:id,targetIdentityId:id,targetEmail:email,role,...issuer,issuedAt:date,expiresAt:date,state:enumString('prepared','awaiting_code','delivery_failed','locked','email_verified','accepted','revoked'),open:bool,revision:integer(),challenge,emailVerifiedAt:nullable(date),consumedAt:nullable(date),closedAt:nullable(date),...commonTime},{emailProofChallengeId:string(48,'^[a-f0-9]{48}$'),emailProofPurpose:enumString('staff-invite-email-verification'),emailProofConsumedAt:nullable(date),verifiedIdentityId:id,verifiedEmailRevision:integer(),verifiedSessionVersion:integer(),acceptanceReceipt}),
 pilot_email_changes:record({identityId:id,sessionId:id,oldEmail:email,newEmail:email,oldEmailRevision:integer(),oldSessionVersion:integer(),oldEmailVerifiedAt:date,requestedAt:date,expiresAt:date,oldProof:challenge,newProof:challenge,oldVerifiedAt:nullable(date),newVerifiedAt:nullable(date),state:enumString('prepared','awaiting_codes','verified','changed','locked','delivery_failed','revoked','expired'),open:bool,revision:integer(),consumedAt:nullable(date),closedAt:nullable(date),...commonTime},{changeReceipt}),
 pilot_sessions:record({identityId:id,tokenDigest:hex64,csrfDigest:hex64,sessionVersion:integer(),authMethod:enumString('password_totp','passkey_uv'),mfaVerifiedAt:date,createdAt:date,expiresAt:date,revokedAt:nullable(date)},{workflowFence:integer()}),
 // Minimal structured audit only: no unrestricted narrative, raw address or credential fields.
 pilot_audit:record({institutionId:nullable(id),actorId:nullable(id),subjectId:nullable(id),event:enumString('owner_bootstrap','registry_governance','account_provisioned','account_provision_revoked','login','logout','session_revoked','staff_invite_issued','staff_invite_verified','staff_invite_accepted','staff_invite_revoked','student_reviewed','student_activated','email_change_started','email_change_completed','email_change_revoked','membership_revoked','password_changed','passkey_registered','passkey_revoked'),outcome:enumString('success','denied','failed'),createdAt:date}),
 pilot_rate_limits:record({keyHash:hex64,windowStart:date,hits:integer(0,1000000),expiresAt:date}),
 pilot_grievances:record({institutionId:id,studentId:id,enrollmentId:id,departmentId:id,title:string(160),description:string(5000),category:enumString('academic','facilities','administration','technology','other'),state:grievanceState,priority:enumString('low','normal','high','urgent'),revision:integer(0,499),assigneeId:nullable(id),slaPolicyVersion:integer(),slaHours:object({low:integer(1,720),normal:integer(1,720),high:integer(1,720),urgent:integer(1,720)}),slaStartedAt:date,dueAt:date,escalatedAt:nullable(date),feedback:nullable(object({rating:integer(1,5),note:{bsonType:'string',maxLength:2000},submittedAt:date})),createdAt:date,updatedAt:date,events:{bsonType:'array',minItems:1,maxItems:500,items:grievanceEvent}}),
 pilot_grievance_events:record({institutionId:id,caseId:id,kind:grievanceKind,actorRole:grievanceRole,from:nullable(grievanceState),to:grievanceState,revision:integer(0,499),at:date}),
 pilot_migration_marker:object({_id:enumString('canonical-pilot-v8'),schemaVersion:{bsonType:'int',enum:[8]},schemaDigest:hex64,ownershipDigest:hex64,replicaSet:enumString('grsrs'),state:enumString('initializing','ready'),syntheticOnly:{bsonType:'bool',enum:[true]},createdAt:date,readyAt:nullable(date)})
};
if(Object.keys(CATALOG).join()!==Object.keys(schemas).join())throw Error('Pilot catalog contract mismatch');
const ROLE_NAMES=Object.freeze({runtime:'grs_pilot_runtime',migration:'grs_pilot_schema_migrator'});
function roleContract(database,kind){
 if(!/^grs_test_[a-f0-9]{24}$/.test(database)||!Object.hasOwn(ROLE_NAMES,kind))throw Error('Pilot role contract refused');
 const privileges=Object.keys(CATALOG).map(collection=>({resource:{db:database,collection},actions:kind==='runtime'?runtimeActions(collection):['find','createIndex','createCollection',...(collection==='pilot_migration_marker'?['insert','update']:[])]}));
 // Catalog-level inspection actions, no drop, bypassDocumentValidation, grantRole, user admin.
 if(kind==='migration')privileges.push({resource:{db:database,collection:''},actions:['listCollections','listIndexes']});
 return {role:ROLE_NAMES[kind],privileges,roles:[]};
}
function stable(value){
 if(Array.isArray(value))return value.map(stable);
 if(value&&typeof value==='object')return Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k])]));
 return value;
}
function equivalent(a,b){return JSON.stringify(stable(a))===JSON.stringify(stable(b));}
function schemaDigest(){return createHash('sha256').update(JSON.stringify(stable({validators:Object.keys(schemas).map(name=>[name,validatorFor(name)]),catalog:Object.entries(CATALOG).map(([name,indexes])=>[name,indexes.map(i=>({...i,key:Object.entries(i.key)}))]),permissions:Object.keys(CATALOG).map(k=>[k,runtimeActions(k)])}))).digest('hex');}
function validatorFor(collection){
 if(!Object.hasOwn(schemas,collection))throw Error('Pilot collection contract unavailable');
 const validator={$jsonSchema:structuredClone(schemas[collection])};
 if(['pilot_institutions','pilot_departments','pilot_school_signers'].includes(collection))validator.$or=[{active:true,disabledAt:null},{active:false,disabledAt:{$type:'date'}}];
 if(collection==='pilot_owner_ceremonies')validator.$or=[
  {state:'prepared',consumedAt:null,seedCipher:{$exists:true},claimDigest:{$exists:false},ownerApprovalDigest:{$exists:false},ownerSignerId:{$exists:false},ownerSignerRevision:{$exists:false}},
  {state:'claimed',consumedAt:{$type:'date'},seedCipher:{$exists:false},claimDigest:{$exists:true},ownerApprovalDigest:{$exists:false},ownerSignerId:{$exists:false},ownerSignerRevision:{$exists:false}},
  {state:'completed',consumedAt:{$type:'date'},seedCipher:{$exists:false},claimDigest:{$exists:false},ownerApprovalDigest:{$exists:true},ownerSignerId:{$exists:true},ownerSignerRevision:{$exists:true}},
  {state:'failed',consumedAt:{$type:'date'},seedCipher:{$exists:false},claimDigest:{$exists:false},ownerApprovalDigest:{$exists:false},ownerSignerId:{$exists:false},ownerSignerRevision:{$exists:false}}
 ];
 if(collection==='pilot_owner_mailbox_proofs')validator.$or=[{state:{$in:['prepared','awaiting_code']},verifiedAt:null,consumedAt:null,digest:{$exists:true}},{state:{$in:['delivery_failed','locked']},verifiedAt:null,consumedAt:null,digest:{$exists:false}},{state:'verified',verifiedAt:{$type:'date'},consumedAt:null,digest:{$exists:false}},{state:'consumed',verifiedAt:{$type:'date'},consumedAt:{$type:'date'},digest:{$exists:false}}];
 if(collection==='pilot_account_provisioning')validator.$or=[
 {state:{$in:['prepared','awaiting_code']},verifiedAt:null,consumedAt:null,otpDigest:{$exists:true},seedCipher:{$exists:false},identityId:{$exists:false}},
 {state:'verified',verifiedAt:{$type:'date'},consumedAt:null,otpDigest:{$exists:false},seedCipher:{$exists:true},identityId:{$exists:false}},
 {state:{$in:['locked','delivery_failed','revoked']},consumedAt:{$type:'date'},otpDigest:{$exists:false},seedCipher:{$exists:false},identityId:{$exists:false}},
 {state:'completed',verifiedAt:{$type:'date'},consumedAt:{$type:'date'},otpDigest:{$exists:false},seedCipher:{$exists:false},identityId:{$type:'objectId'}}
 ];
 if(collection==='pilot_passkey_challenges')validator.$or=[{purpose:'register',identityId:{$type:'objectId'},sessionId:{$type:'objectId'},sessionVersion:{$type:'number'},credentialRecordId:{$type:'objectId'},label:{$type:'string'}},{purpose:'login',identityId:null,sessionId:null,sessionVersion:null,credentialRecordId:null,label:null},{purpose:'login',identityId:{$type:'objectId'},sessionId:null,sessionVersion:{$type:'number'},credentialRecordId:{$type:'objectId'},label:null}];
 if(collection==='pilot_pending')validator.$or=[
 {state:{$in:['prepared','awaiting_code']},emailVerifiedAt:null,'challenge.digest':{$exists:true},'challenge.consumedAt':null,review:{$exists:false},activationReceipt:{$exists:false}},
 {state:{$in:['delivery_failed','locked']},emailVerifiedAt:null,'challenge.digest':{$exists:false},'challenge.consumedAt':null,review:{$exists:false},activationReceipt:{$exists:false}},
 {state:'email_verified',emailVerifiedAt:{$type:'date'},'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},review:{$exists:false},activationReceipt:{$exists:false}},
 {state:'review_approved',emailVerifiedAt:{$type:'date'},'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},'review.decision':'approve',activationReceipt:{$exists:false}},
 {state:'review_denied',emailVerifiedAt:{$type:'date'},'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},'review.decision':'deny',activationReceipt:{$exists:false}},
 {state:'enrollment_activated',emailVerifiedAt:{$type:'date'},'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},'review.decision':'approve',activationReceipt:{$exists:true}},
 {state:'revoked','challenge.digest':{$exists:false},activationReceipt:{$exists:false}}
 ];
 if(collection==='pilot_invites')validator.$or=[
 {state:{$in:['prepared','awaiting_code']},open:true,emailVerifiedAt:null,closedAt:null,consumedAt:null,'challenge.digest':{$exists:true},'challenge.consumedAt':null,acceptanceReceipt:{$exists:false}},
 {state:{$in:['delivery_failed','locked','revoked']},open:false,closedAt:{$type:'date'},consumedAt:null,'challenge.digest':{$exists:false},acceptanceReceipt:{$exists:false}},
 {state:'email_verified',open:true,emailVerifiedAt:{$type:'date'},closedAt:null,consumedAt:null,'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},emailProofChallengeId:{$type:'string'},emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:{$type:'date'},verifiedIdentityId:{$type:'objectId'},verifiedEmailRevision:{$type:'number'},verifiedSessionVersion:{$type:'number'},acceptanceReceipt:{$exists:false}},
 {state:'accepted',open:false,emailVerifiedAt:{$type:'date'},closedAt:{$type:'date'},consumedAt:{$type:'date'},'challenge.digest':{$exists:false},'challenge.consumedAt':{$type:'number'},emailProofChallengeId:{$type:'string'},emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:{$type:'date'},verifiedIdentityId:{$type:'objectId'},verifiedEmailRevision:{$type:'number'},verifiedSessionVersion:{$type:'number'},acceptanceReceipt:{$exists:true}}
 ];
 if(collection==='pilot_email_changes')validator.$or=[
 {state:'prepared',open:true,oldVerifiedAt:null,newVerifiedAt:null,consumedAt:null,closedAt:null,'oldProof.digest':{$exists:true},'newProof.digest':{$exists:true},'oldProof.consumedAt':null,'newProof.consumedAt':null,changeReceipt:{$exists:false}},
 {state:'awaiting_codes',open:true,consumedAt:null,closedAt:null,changeReceipt:{$exists:false},$or:[{oldVerifiedAt:null,newVerifiedAt:null,'oldProof.digest':{$exists:true},'newProof.digest':{$exists:true},'oldProof.consumedAt':null,'newProof.consumedAt':null},{oldVerifiedAt:{$type:'date'},newVerifiedAt:null,'oldProof.digest':{$exists:false},'newProof.digest':{$exists:true},'oldProof.consumedAt':{$type:'number'},'newProof.consumedAt':null},{oldVerifiedAt:null,newVerifiedAt:{$type:'date'},'oldProof.digest':{$exists:true},'newProof.digest':{$exists:false},'oldProof.consumedAt':null,'newProof.consumedAt':{$type:'number'}}]},
 {state:'verified',open:true,oldVerifiedAt:{$type:'date'},newVerifiedAt:{$type:'date'},consumedAt:null,closedAt:null,'oldProof.digest':{$exists:false},'newProof.digest':{$exists:false},'oldProof.consumedAt':{$type:'number'},'newProof.consumedAt':{$type:'number'},changeReceipt:{$exists:false}},
 {state:'changed',open:false,oldVerifiedAt:{$type:'date'},newVerifiedAt:{$type:'date'},consumedAt:{$type:'date'},closedAt:{$type:'date'},'oldProof.digest':{$exists:false},'newProof.digest':{$exists:false},'oldProof.consumedAt':{$type:'number'},'newProof.consumedAt':{$type:'number'},changeReceipt:{$exists:true}},
 {state:{$in:['locked','delivery_failed','revoked','expired']},open:false,consumedAt:null,closedAt:{$type:'date'},'oldProof.digest':{$exists:false},'newProof.digest':{$exists:false},changeReceipt:{$exists:false}}
 ];
 if(collection==='pilot_memberships'||collection==='pilot_enrollments')validator.$or=[{active:true,revokedAt:null},{active:false,revokedAt:{$type:'date'}}];
 if(collection==='pilot_passkeys')validator.$or=[{active:true,revokedAt:null},{active:false,revokedAt:{$type:'date'}}];
 return validator;
}
module.exports={validatorFor,schemaDigest,roleContract,ROLE_NAMES,equivalent};
