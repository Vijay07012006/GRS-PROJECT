// Intentionally separate from HTTP; prompt for synthetic identity inputs only.
const mongoose=require('mongoose'),readline=require('node:readline'),{Writable}=require('node:stream');
const {URI,parseOperator,assertTarget,runOperator}=require('./identity/operator');
const {createIdentityService}=require('./identity/service');const {createIdentityRepository}=require('./identity/repository');
const {createRecoveryService}=require('./identity/recovery-service');const {createRecoveryRepository}=require('./identity/recovery-repository');
const {createStudentEnrollmentService}=require('./identity/student-enrollment-service');const {createStudentEnrollmentRepository}=require('./identity/student-enrollment-repository');
const {createStudentRecoveryService}=require('./identity/student-recovery-service');const {createStudentRecoveryRepository}=require('./identity/student-recovery-repository');
async function ask(label,secret=false){
 if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Interactive terminal required');
 const output=secret?new Writable({write(_chunk,_encoding,done){done();}}):process.stdout;
 const rl=readline.createInterface({input:process.stdin,output,terminal:true,historySize:0});if(secret)process.stdout.write(label);
 try{return await new Promise((resolve,reject)=>{rl.once('SIGINT',()=>reject(Error('Refused')));rl.once('close',()=>reject(Error('Refused')));rl.question(secret?'':label,resolve);});}finally{rl.close();if(secret)process.stdout.write('\n');}
}
async function main(){
 const config=parseOperator(process.env,process.argv.slice(2));
 try{await mongoose.connect(URI,{dbName:config.name,serverSelectionTimeoutMS:4000,autoCreate:false,autoIndex:false});await assertTarget(mongoose.connection,config);
  let input;if(config.mode==='create-institution')input={name:await ask('Synthetic institution name: '),code:await ask('Synthetic permanent code: ')};
  else if(config.mode==='provision-staff'){const email=await ask('Synthetic verified account email: '),password=await ask('Private synthetic passphrase: ',true),confirm=await ask('Confirm private passphrase: ',true);if(password!==confirm)throw Error('Password confirmation mismatch');input={email,password};}
  else if(config.mode==='bootstrap-owner')input={institutionId:await ask('Verified synthetic institution ID: '),accountId:await ask('Verified synthetic staff account ID: ')};
  else if(config.mode==='issue-recovery'){input={accountId:await ask('Independently verified synthetic staff account ID: ')};if(await ask('Type VERIFIED_SYNTHETIC_IDENTITY to confirm operator verification: ')!=='VERIFIED_SYNTHETIC_IDENTITY')throw Error('Identity verification refused');}
  else if(config.mode==='revoke-recovery')input={accountId:await ask('Verified synthetic staff account ID: '),requestId:await ask('Pending synthetic recovery request ID: ')};
  else if(config.mode==='provision-student'){const institutionId=await ask('Verified synthetic institution ID: '),departmentId=await ask('Verified synthetic active department ID: '),email=await ask('Synthetic student email: '),displayName=await ask('Synthetic display name: '),password=await ask('Private synthetic passphrase: ',true),confirm=await ask('Confirm private passphrase: ',true);if(password!==confirm)throw Error('Password confirmation mismatch');if(await ask('Type VERIFIED_SYNTHETIC_ENROLLMENT to confirm: ')!=='VERIFIED_SYNTHETIC_ENROLLMENT')throw Error('Student verification refused');input={institutionId,departmentId,email,displayName,password};}
  else if(config.mode==='issue-student-recovery'){input={institutionId:await ask('Verified synthetic institution ID: '),accountId:await ask('Independently verified synthetic student account ID: ')};if(await ask('Type VERIFIED_SYNTHETIC_IDENTITY to confirm operator verification: ')!=='VERIFIED_SYNTHETIC_IDENTITY')throw Error('Identity verification refused');}
  else if(config.mode==='revoke-student-recovery')input={institutionId:await ask('Verified synthetic institution ID: '),accountId:await ask('Verified synthetic student account ID: '),requestId:await ask('Pending synthetic student recovery request ID: ')};
  else input={institutionId:await ask('Verified synthetic institution ID: '),accountId:await ask('Verified synthetic student account ID: ')};
  if(await ask('Type EXECUTE_ISOLATED to continue: ')!=='EXECUTE_ISOLATED')throw Error('Operator confirmation refused');
  const identity=createIdentityService(createIdentityRepository()),recovery=createRecoveryService(createRecoveryRepository()),students=createStudentEnrollmentService(createStudentEnrollmentRepository()),studentRecovery=createStudentRecoveryService(createStudentRecoveryRepository());
  const result=await runOperator({config,connection:mongoose.connection,service:{...identity,issueRecovery:recovery.issue,revokeRecovery:recovery.revoke,provisionStudent:students.provision,revokeStudent:students.revoke,issueStudentRecovery:studentRecovery.issue,revokeStudentRecovery:studentRecovery.revoke},input});
  // A synthetic one-time recovery token is shown only in the interactive
  // operator terminal for private delivery, never in the ordinary JSON receipt.
  if(['issue-recovery','issue-student-recovery'].includes(config.mode)){const {token,...receipt}=result;console.log(JSON.stringify(receipt));if(await ask('Type SHOW_PRIVATE_SYNTHETIC_TOKEN to view it once (do not log or screenshot): ')==='SHOW_PRIVATE_SYNTHETIC_TOKEN')process.stdout.write(token+'\n');else console.log('Token hidden; revoke request before reissuing.');}
  else console.log(JSON.stringify(result));
 }finally{await mongoose.disconnect();}
}
if(require.main===module)main().catch(()=>{console.error('Isolated identity provisioning refused; no credential printed.');process.exitCode=1;});
