// Explicit isolated operator boundary. No HTTP imports. A later production
// operator requires separate rollout and human verification, not this fixture CLI.
const {normalizeStaffEmail}=require('./policy');
const {hasEdgePreviewEnv}=require('../config/production-reservation');
const URI='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
const validDatabase=v=>typeof v==='string'&&/^grs_test_(?:ui_)?[a-f0-9]{24}$/.test(v);
const validMarker=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const modes=Object.freeze(['create-institution','provision-staff','bootstrap-owner','issue-recovery','revoke-recovery','provision-student','revoke-student','issue-student-recovery','revoke-student-recovery']);
function parseOperator(env,args){
 if(!env||hasEdgePreviewEnv(env)||!['development','test'].includes(env.NODE_ENV)||env.GRS_OPERATOR_CONFIRMATION!=='ISOLATED_SYNTHETIC_OPERATOR_ONLY'||!validDatabase(env.GRS_OPERATOR_DB)||!validMarker(env.GRS_OPERATOR_MARKER)||args.length!==1||!modes.includes(args[0]))throw Error('Operator preflight refused');
 // Ignore any project URI entirely. Only the hardcoded fixture replica-set target is usable.
 return {mode:args[0],name:env.GRS_OPERATOR_DB,marker:env.GRS_OPERATOR_MARKER};
}
function pilotDatabaseConfig(env){
 if(!env||hasEdgePreviewEnv(env)||!['development','test'].includes(env.NODE_ENV)||env.GRS_WORKFLOW_ENABLED!=='true'||env.PUBLIC_REGISTRATION_ENABLED==='true'||env.MONGO_URI!==URI||!validDatabase(env.GRS_OPERATOR_DB)||!validMarker(env.GRS_OPERATOR_MARKER)||env.TRUST_PROXY==='1')throw Error('Isolated pilot database configuration refused');
 return {name:env.GRS_OPERATOR_DB,marker:env.GRS_OPERATOR_MARKER};
}
async function assertTarget(connection,config){
 if(!validDatabase(config.name)||!validMarker(config.marker)||connection.name!==config.name||connection.host!=='127.0.0.1'||connection.port!==27029)throw Error('Operator target refused');
 const hello=await connection.db.admin().command({hello:1});if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true)throw Error('Operator target refused');
 if(!await connection.db.collection('grs_test_owner').findOne({marker:config.marker}))throw Error('Operator ownership marker missing');
}
async function runOperator({config,connection,service,input}){
 if(!config||!modes.includes(config.mode))throw Error('Operator mode refused');await assertTarget(connection,config);
 if(['provision-staff','provision-student'].includes(config.mode)&&!normalizeStaffEmail(input?.email)?.endsWith('.invalid'))throw Error('Only synthetic email domains allowed');
 return config.mode==='create-institution'?service.createInstitution(input):config.mode==='provision-staff'?service.provisionStaff(input):config.mode==='bootstrap-owner'?service.bootstrapOwner(input):config.mode==='issue-recovery'?service.issueRecovery(input):config.mode==='revoke-recovery'?service.revokeRecovery(input):config.mode==='provision-student'?service.provisionStudent(input):config.mode==='revoke-student'?service.revokeStudent(input):config.mode==='issue-student-recovery'?service.issueStudentRecovery(input):service.revokeStudentRecovery(input);
}
module.exports={URI,parseOperator,pilotDatabaseConfig,assertTarget,runOperator};
