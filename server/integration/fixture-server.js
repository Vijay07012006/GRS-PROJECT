// Isolated local browser-verification server. Fixed loopback only, fresh
// marked DB, synthetic identities, no production settings/credentials.
const crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const mongoose=require('mongoose'),bcrypt=require('bcrypt');
const TEST_URI='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
const name='grs_test_ui_'+crypto.randomBytes(12).toString('hex'),marker=crypto.randomBytes(16).toString('hex');
const port=43198;
const mfaFixture=process.env.GRS_FIXTURE_MFA==='true';
const browserOrigin=mfaFixture?'http://localhost:'+port:'http://127.0.0.1:'+port;
Object.assign(process.env,{NODE_ENV:'test',JWT_SECRET:crypto.randomBytes(32).toString('hex'),FRONTEND_URL:browserOrigin,GRS_WORKFLOW_ENABLED:'true',GRS_DISTRIBUTED_RATE_LIMIT:'true',GRS_REQUIRE_STAFF_MFA:String(mfaFixture),GRS_REQUIRE_STUDENT_MFA:String(mfaFixture),...(mfaFixture?{GRS_MFA_ENCRYPTION_KEY:crypto.randomBytes(32).toString('base64url'),GRS_STUDENT_MFA_ENCRYPTION_KEY:crypto.randomBytes(32).toString('base64url')}:{} ),PUBLIC_REGISTRATION_ENABLED:'false',TRUST_PROXY:'0',MONGO_URI:TEST_URI});
const Admin=require('../model/Admin'),Student=require('../model/student'),College=require('../model/collage'),Membership=require('../model/WorkflowMembership'),Case=require('../model/WorkflowCase');
const Unit=require('../model/InstitutionUnit'),InstitutionEvent=require('../model/InstitutionEvent');
const Owner=require('../model/InstitutionOwner'),Invite=require('../model/StaffInvitation'),MembershipEvent=require('../model/MembershipEvent');
const ProvisionEvent=require('../model/IdentityProvisionEvent');
const Recovery=require('../model/StaffRecovery'),RecoveryEvent=require('../model/RecoveryEvent');
const MfaChallenge=require('../model/StaffMfaChallenge'),MfaEvent=require('../model/StaffMfaEvent');
const StudentSecurityEvent=require('../model/StudentSecurityEvent');
const InstitutionSlaPolicy=require('../model/InstitutionSlaPolicy');
const CaseEvidence=require('../model/CaseEvidence');
const RateLimitBucket=require('../model/RateLimitBucket');
const StudentMfaChallenge=require('../model/StudentMfaChallenge'),StudentMfaEvent=require('../model/StudentMfaEvent');
const StudentRecovery=require('../model/StudentRecovery'),StudentRecoveryEvent=require('../model/StudentRecoveryEvent');
const {makeService}=require('../workflow/service'),{createRepository}=require('../workflow/repository');
let server,owned=false,stopping=false;
async function clean(){
 if(stopping)return;stopping=true;
 try{
  if(server)await new Promise(r=>server.close(r));
  if(owned&&mongoose.connection.name===name&&/^grs_test_ui_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
 }finally{await mongoose.disconnect();}
}
async function main(){
 if(!fs.existsSync(path.resolve(__dirname,'../../client/dist/index.html')))throw Error('Build the client first');
 await mongoose.connect(TEST_URI,{dbName:name,serverSelectionTimeoutMS:4000,autoCreate:false,autoIndex:false});
 const hello=await mongoose.connection.db.admin().command({hello:1});
 if(hello.setName!=='grsrs'||mongoose.connection.name!==name||(await mongoose.connection.db.listCollections().toArray()).length)throw Error('Unexpected test database');
 await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
 for(const model of [Admin,Student,College,Membership,Case,Unit,InstitutionEvent,Owner,Invite,MembershipEvent,ProvisionEvent,Recovery,RecoveryEvent,MfaChallenge,MfaEvent,StudentSecurityEvent,InstitutionSlaPolicy,CaseEvidence,StudentRecovery,StudentRecoveryEvent,StudentMfaChallenge,StudentMfaEvent,RateLimitBucket]){await model.createCollection();await model.createIndexes();}
 const college=await College.create({name:'Fictional North Campus',code:'DEMO-NORTH'}),institutionId=String(college._id);
 // A temporary synthetic-only passphrase is supplied by the test runner,
 // never returned, stored in source, printed or used by production.
 const pass=process.env.GRS_FIXTURE_PASSWORD;
 if(typeof pass!=='string'||pass.length<16||Buffer.byteLength(pass)>72)throw Error('Synthetic fixture credential missing');
 const hash=await bcrypt.hash(pass,10);
 const campus=await Unit.create({institutionId:college._id,kind:'campus',code:'BASE-CAMPUS',name:'Fictional base campus'}),department=await Unit.create({institutionId:college._id,kind:'department',code:'BASE-DEPT',name:'Fictional student department',parentCampusId:campus._id});
 const student=await Student.create({name:'Fictional Student',email:'fixture-student@example.invalid',loginKey:'fixture-student@example.invalid',password:hash,collageId:college._id,departmentId:department._id,verifiedEnrollmentAt:new Date()});
 const staff={};
 for(const [label,role] of [['triage','Triage'],['resolver','Resolver'],['supervisor','Supervisor'],['institution-admin','InstitutionAdmin'],['auditor','Auditor']]){
  const account=await Admin.create({email:'fixture-'+label+'@example.invalid',loginKey:'fixture-'+label+'@example.invalid',password:hash});staff[label]=String(account._id);
  await Membership.create({institutionId:college._id,adminId:account._id,role,active:true,verifiedAt:new Date()});
 }
 await Owner.create({institutionId:college._id,adminId:staff['institution-admin'],active:true,verifiedAt:new Date()});
 await Admin.create({email:'fixture-unassigned-staff@example.invalid',loginKey:'fixture-unassigned-staff@example.invalid',password:hash});
 const service=makeService(createRepository()),auth=(id,role)=>({id,role,sessionVersion:0});
 const studentAuth=auth(String(student._id),'Student'),triageAuth=auth(staff.triage,'Admin'),resolverAuth=auth(staff.resolver,'Admin');
 await service.create(studentAuth,institutionId,{title:'Study area Wi-Fi connection',description:'Fictional case for browser verification only.',category:'technology'});
 const assigned=await service.create(studentAuth,institutionId,{title:'Projector image quality',description:'Synthetic classroom scenario.',category:'facilities'});
 await service.transition(triageAuth,institutionId,assigned.id,{action:'triage',expectedRevision:0,input:{priority:'high'}});
 await service.transition(triageAuth,institutionId,assigned.id,{action:'assign',expectedRevision:1,input:{assigneeId:staff.resolver}});
 const proposed=await service.transition(resolverAuth,institutionId,assigned.id,{action:'start',expectedRevision:2,input:{}});
 await service.transition(resolverAuth,institutionId,assigned.id,{action:'propose_resolution',expectedRevision:proposed.revision,input:{note:'Synthetic resolution awaiting review.'}});
 server=require('../index').listen(port,'127.0.0.1',()=>console.log('ISOLATED_UI_FIXTURE_READY'));
 setTimeout(async()=>{await clean();},10*60*1000).unref();
}
process.on('SIGINT',async()=>{await clean();process.exit(0);});process.on('SIGTERM',async()=>{await clean();process.exit(0);});
main().catch(async()=>{console.error('ISOLATED_UI_FIXTURE_REFUSED');await clean();process.exitCode=1;});
