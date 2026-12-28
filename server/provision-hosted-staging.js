// Run only from a private, interactive operator terminal, never on Render or CI.
// All sensitive values are read without echo; not accepted as command arguments.
const mongoose=require('mongoose'),readline=require('node:readline'),{Writable}=require('node:stream');
const {databaseConfig}=require('./config/hosted-staging');
const {hasEdgePreviewEnv}=require('./config/production-reservation');
const {accounts,email,validatePasswords,initializeHostedStaging}=require('./identity/hosted-bootstrap');
async function ask(label,secret=false){
 if(!process.stdin.isTTY||!process.stdout.isTTY)throw Error('Private interactive terminal required');
 const output=secret?new Writable({write(_chunk,_encoding,done){done();}}):process.stdout;
 const rl=readline.createInterface({input:process.stdin,output,terminal:true,historySize:0});if(secret)process.stdout.write(label);
 try{return await new Promise((resolve,reject)=>{rl.once('SIGINT',()=>reject(Error('Refused')));rl.once('close',()=>reject(Error('Refused')));rl.question(secret?'':label,resolve);});}finally{rl.close();if(secret)process.stdout.write('\n');}
}
async function main(){
 if(process.argv.length!==2||hasEdgePreviewEnv(process.env)||process.env.CI==='true'||process.env.GITHUB_ACTIONS==='true'||process.env.RENDER==='true')throw Error('Operator preflight refused');
 const env={GRS_STAGING_ATLAS_HOST:await ask('Exact Atlas SRV hostname (no scheme or password): '),MONGO_URI:await ask('Private staging MongoDB URI: ',true),GRS_STAGING_MARKER:await ask('Private 64-hex staging marker (save privately for Render): ',true)};
 const config=databaseConfig(env),passwords={};
 for(const [label] of accounts){const pass=await ask(`Unique password for ${email(label)} (at least 16 characters): `,true),confirm=await ask('Confirm password: ',true);if(pass!==confirm)throw Error('Password confirmation refused');passwords[label]=pass;}
 validatePasswords(passwords);if(await ask('Type INITIALIZE_EMPTY_GRS_STAGING to initialize the new empty synthetic database: ')!=='INITIALIZE_EMPTY_GRS_STAGING')throw Error('Operator confirmation refused');
 try{await mongoose.connect(env.MONGO_URI,{dbName:config.name,tls:true,serverSelectionTimeoutMS:12000,maxPoolSize:5,autoCreate:false,autoIndex:false});const result=await initializeHostedStaging(mongoose.connection,config,passwords);console.log(JSON.stringify(result));}
 finally{await mongoose.disconnect();for(const label of Object.keys(passwords))delete passwords[label];delete env.MONGO_URI;delete env.GRS_STAGING_MARKER;}
}
if(require.main===module)main().catch(()=>{console.error('Hosted staging initialization refused; no secrets printed. Do not retry a partially initialized database without review.');process.exitCode=1;});
