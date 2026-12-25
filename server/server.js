require('dotenv').config({quiet:true});
const app=require('./index');
const connectDB=require('./config/db');
const {readRuntime}=require('./config/runtime');
(async()=>{
 try{
  const {port}=readRuntime();
  await connectDB();
  app.listen(port,process.env.NODE_ENV==='production'?'0.0.0.0':'127.0.0.1',()=>console.log('GRS API ready'));
 }catch{console.error('Startup refused: required configuration or database unavailable');process.exitCode=1;}
})();
