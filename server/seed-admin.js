// Explicit, one-time operator CLI. Nothing is imported or run by an HTTP route.
const path=require("path");

async function seed({env,db,Admin,bcrypt}) {
  if(env.GRS_WORKFLOW_ENABLED==='true')throw Error('Legacy bootstrap is disabled for the isolated workflow');
  const {MONGO_URI,ADMIN_BOOTSTRAP_EMAIL,ADMIN_BOOTSTRAP_PASSWORD,ADMIN_BOOTSTRAP_CONFIRMATION}=env;
  if(ADMIN_BOOTSTRAP_CONFIRMATION!=="CREATE_INITIAL_ADMIN_ONLY"||typeof MONGO_URI!=="string"||!MONGO_URI||
     typeof ADMIN_BOOTSTRAP_EMAIL!=="string"||ADMIN_BOOTSTRAP_EMAIL.length>254||! /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(ADMIN_BOOTSTRAP_EMAIL)||
     typeof ADMIN_BOOTSTRAP_PASSWORD!=="string"||ADMIN_BOOTSTRAP_PASSWORD.length<16||Buffer.byteLength(ADMIN_BOOTSTRAP_PASSWORD)>72)throw Error("Bootstrap configuration unavailable or invalid");
  let connected=false;
  try{
    await db.connect(MONGO_URI);connected=true;
    if(await Admin.countDocuments()>0)return "already_exists";
    const hash=await bcrypt.hash(ADMIN_BOOTSTRAP_PASSWORD,12);
    await Admin.create({email:ADMIN_BOOTSTRAP_EMAIL,password:hash});
    return "created";
  } finally {if(connected)await db.disconnect();}
}
async function main(){
  require("dotenv").config({path:path.join(__dirname,".env"),quiet:true});
  try{
    const result=await seed({env:process.env,db:require("mongoose"),Admin:require("./model/Admin"),bcrypt:require("bcrypt")});
    console.log(result==="created"?"Initial administrator created":"Administrator already exists; no change");
  }catch{console.error("Administrator bootstrap failed");process.exitCode=1;}
}
if(require.main===module)main();
module.exports={seed};
