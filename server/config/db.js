const mongoose=require('mongoose');
async function connectDB(){
 const uri=process.env.MONGO_URI;
 if(typeof uri!=='string'||!/^mongodb(?:\+srv)?:\/\//.test(uri))throw Error('Database configuration unavailable');
 await mongoose.connect(uri,{serverSelectionTimeoutMS:5000});
 console.log('Database connected');
}
module.exports=connectDB;
