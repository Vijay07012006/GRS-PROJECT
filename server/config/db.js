const mongoose=require('mongoose');
const {workflowEnabled}=require('../workflow/feature');
const {pilotDatabaseConfig,assertTarget}=require('../identity/operator');
const {assertRateLimitIndexes}=require('../middleware/mongoRateLimitStore');
async function connectDB(){
 const uri=process.env.MONGO_URI;
 if(typeof uri!=='string'||!/^mongodb(?:\+srv)?:\/\//.test(uri))throw Error('Database configuration unavailable');
 if(workflowEnabled()){
  const config=pilotDatabaseConfig(process.env);
  // Bind to marked disposable database, never default DB or provider URI.
  try{await mongoose.connect(uri,{dbName:config.name,serverSelectionTimeoutMS:5000,autoCreate:false,autoIndex:false});await assertTarget(mongoose.connection,config);await assertRateLimitIndexes();}
  catch(err){await mongoose.disconnect();throw err;}
 }else await mongoose.connect(uri,{serverSelectionTimeoutMS:5000});
 console.log('Database connected');
}
module.exports=connectDB;
