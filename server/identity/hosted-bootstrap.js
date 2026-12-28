// Explicit one-time initializer for a dedicated, empty hosted staging DB.
// No HTTP route, no drops, no production/student identity import.
const bcrypt=require('bcrypt');
const {DATABASE,MARKER_ID,assertHostedConnection,assertHostedTarget}=require('../config/hosted-staging');
const {strongPassword}=require('./policy');
const {assertRateLimitIndexes}=require('../middleware/mongoRateLimitStore');
const Admin=require('../model/Admin'),Student=require('../model/student'),College=require('../model/collage'),Membership=require('../model/WorkflowMembership'),Case=require('../model/WorkflowCase');
const Unit=require('../model/InstitutionUnit'),InstitutionEvent=require('../model/InstitutionEvent');
const Owner=require('../model/InstitutionOwner'),Invite=require('../model/StaffInvitation'),MembershipEvent=require('../model/MembershipEvent');
const ProvisionEvent=require('../model/IdentityProvisionEvent'),Recovery=require('../model/StaffRecovery'),RecoveryEvent=require('../model/RecoveryEvent');
const MfaChallenge=require('../model/StaffMfaChallenge'),MfaEvent=require('../model/StaffMfaEvent'),StudentSecurityEvent=require('../model/StudentSecurityEvent');
const InstitutionSlaPolicy=require('../model/InstitutionSlaPolicy'),CaseEvidence=require('../model/CaseEvidence'),RateLimitBucket=require('../model/RateLimitBucket');
const StudentMfaChallenge=require('../model/StudentMfaChallenge'),StudentMfaEvent=require('../model/StudentMfaEvent'),StudentRecovery=require('../model/StudentRecovery'),StudentRecoveryEvent=require('../model/StudentRecoveryEvent');
const models=[Admin,Student,College,Membership,Case,Unit,InstitutionEvent,Owner,Invite,MembershipEvent,ProvisionEvent,Recovery,RecoveryEvent,MfaChallenge,MfaEvent,StudentSecurityEvent,InstitutionSlaPolicy,CaseEvidence,StudentMfaChallenge,StudentMfaEvent,StudentRecovery,StudentRecoveryEvent,RateLimitBucket];
const accounts=Object.freeze([['institution-admin','InstitutionAdmin'],['triage','Triage'],['resolver','Resolver'],['supervisor','Supervisor'],['auditor','Auditor'],['student','Student']]);
const email=label=>`${label}@grs-staging.example.invalid`;
function validatePasswords(passwords){
 if(!passwords||Object.keys(passwords).length!==accounts.length||accounts.some(([label])=>!strongPassword(passwords[label]))||new Set(Object.values(passwords)).size!==accounts.length)throw Error('Distinct synthetic passphrases required');
}
async function initializeHostedStaging(connection,config,passwords){
 validatePasswords(passwords);const replicaSet=await assertHostedConnection(connection,config);
 // Never overwrite or delete anything. A partial initialization remains closed;
 // a reviewer must inspect it before attempting a repair.
 if((await connection.db.listCollections({},{nameOnly:true}).toArray()).length!==0)throw Error('Staging database must be empty');
 const markers=await connection.db.createCollection('grs_hosted_staging_owner');
 await markers.insertOne({_id:MARKER_ID,markerDigest:config.markerDigest,atlasHost:config.host,replicaSet,schemaVersion:1,syntheticOnly:true,state:'initializing'},{writeConcern:{w:'majority'}});
 for(const model of models){await model.createCollection();await model.createIndexes();}
 await assertRateLimitIndexes();
 const hashes={};for(const [label] of accounts)hashes[label]=await bcrypt.hash(passwords[label],12);
 const result=await connection.transaction(async session=>{
  const at=new Date(),create=async(Model,data)=>(await Model.create([data],{session}))[0];
  const institution=await create(College,{name:'GRS Staging Institution',code:'GRS-STAGING'}),institutionId=institution._id;
  const audit=(subjectId,kind,scope=institutionId)=>create(ProvisionEvent,{subjectId,institutionId:scope,kind,actorType:'verified_operator',at});
  await audit(institutionId,'institution_created');
  let ownerId;
  for(const [label,role] of accounts.filter(([,role])=>role!=='Student')){
   const user=await create(Admin,{email:email(label),loginKey:email(label),password:hashes[label],disabled:false,sessionVersion:0,mfaEnabled:false});
   await audit(user._id,'staff_provisioned',null);
   await create(Membership,{institutionId,adminId:user._id,role,active:true,verifiedAt:at});
   if(role==='InstitutionAdmin'){ownerId=user._id;const grant=await create(Owner,{institutionId,adminId:user._id,active:true,verifiedAt:at});await audit(grant._id,'initial_owner_granted');}
  }
  if(!ownerId)throw Error('Staging owner missing');
  const campus=await create(Unit,{institutionId,kind:'campus',code:'STAGING-CAMPUS',name:'Fictional Staging Campus'}),dept=await create(Unit,{institutionId,kind:'department',code:'STAGING-DEPT',name:'Fictional Staging Department',parentCampusId:campus._id});
  for(const unit of [campus,dept])await create(InstitutionEvent,{institutionId,unitId:unit._id,actorId:ownerId,kind:'created',revision:0,at});
  const student=await create(Student,{name:'Fictional Staging Student',email:email('student'),loginKey:email('student'),password:hashes.student,collageId:institutionId,departmentId:dept._id,verifiedEnrollmentAt:at,disabled:false,sessionVersion:0,mfaEnabled:false});await audit(student._id,'student_provisioned');
  const marker=await markers.updateOne({_id:MARKER_ID,markerDigest:config.markerDigest,state:'initializing'},{$set:{state:'ready',initializedAt:at}},{session});if(marker.modifiedCount!==1)throw Error('Staging initialization marker conflict');
  return {database:DATABASE,institution:'GRS-STAGING',accounts:accounts.map(([label,role])=>({email:email(label),role}))};
 },{readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
 await assertHostedTarget(connection,config);return result;
}
module.exports={accounts,email,validatePasswords,initializeHostedStaging};
