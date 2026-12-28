const mongoose=require('mongoose');
const {workflowEnabled}=require('../workflow/feature');
const {pilotDatabaseConfig,assertTarget}=require('../identity/operator');
const {hostedStagingConfig,targetsStagingDatabase,assertHostedTarget}=require('./hosted-staging');
const {assertRateLimitIndexes}=require('../middleware/mongoRateLimitStore');
const {assertLegacyRuntimeNotPilot}=require('./production-reservation');
async function connectDB(){
 assertLegacyRuntimeNotPilot();
 const uri=process.env.MONGO_URI;
 if(typeof uri!=='string'||!/^mongodb(?:\+srv)?:\/\//.test(uri))throw Error('Database configuration unavailable');
 if(process.env.GRS_HOSTED_STAGING_ENABLED==='true'){
  const config=hostedStagingConfig(process.env);
  try{await mongoose.connect(uri,{dbName:config.name,tls:true,serverSelectionTimeoutMS:12000,maxPoolSize:5,autoCreate:false,autoIndex:false});await assertHostedTarget(mongoose.connection,config);await assertRateLimitIndexes();}
  catch(err){await mongoose.disconnect();throw err;}
 }else if(targetsStagingDatabase(uri))throw Error('Hosted staging database refused outside explicit mode');
 else if(workflowEnabled()){
  const config=pilotDatabaseConfig(process.env);
  // Bind to marked disposable database, never default DB or provider URI.
  try{await mongoose.connect(uri,{dbName:config.name,serverSelectionTimeoutMS:5000,autoCreate:false,autoIndex:false});await assertTarget(mongoose.connection,config);await assertRateLimitIndexes();}
  catch(err){await mongoose.disconnect();throw err;}
 }else await mongoose.connect(uri,{serverSelectionTimeoutMS:5000});
 console.log('Database connected');
}
module.exports=connectDB;
