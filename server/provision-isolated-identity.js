// Intentionally separate from HTTP; prompt for synthetic identity inputs only.
const mongoose=require('mongoose'),readline=require('node:readline'),{Writable}=require('node:stream');
const {URI,parseOperator,assertTarget,runOperator}=require('./identity/operator');
const {createIdentityService}=require('./identity/service');const {createIdentityRepository}=require('./identity/repository');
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
  else input={institutionId:await ask('Verified synthetic institution ID: '),accountId:await ask('Verified synthetic staff account ID: ')};
  if(await ask('Type EXECUTE_ISOLATED to continue: ')!=='EXECUTE_ISOLATED')throw Error('Operator confirmation refused');
  const result=await runOperator({config,connection:mongoose.connection,service:createIdentityService(createIdentityRepository()),input});
  // Returned IDs are synthetic-only, no email, password, secret or marker in output.
  console.log(JSON.stringify(result));
 }finally{await mongoose.disconnect();}
}
if(require.main===module)main().catch(()=>{console.error('Isolated identity provisioning refused; no credential printed.');process.exitCode=1;});
