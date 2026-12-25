const test=require("node:test");
const assert=require("node:assert/strict");
const {randomBytes}=require("node:crypto");
const express=require("express");
const jwt=require("jsonwebtoken");
const bcrypt=require("bcrypt");
const Admin=require("../model/Admin");
const {seed}=require("../seed-admin");

test("bootstrap fails closed, never changes existing admin, and stores only a hash",async()=>{
  const env={MONGO_URI:"mongodb://127.0.0.1:27017/synthetic",ADMIN_BOOTSTRAP_CONFIRMATION:"CREATE_INITIAL_ADMIN_ONLY",
    ADMIN_BOOTSTRAP_EMAIL:"admin@example.invalid",ADMIN_BOOTSTRAP_PASSWORD:randomBytes(20).toString("base64url")};
  let calls=[],count=1;
  const db={connect:async()=>calls.push("connect"),disconnect:async()=>calls.push("disconnect")};
  const model={countDocuments:async()=>{calls.push("count");return count;},create:async row=>{calls.push("create");assert.notEqual(row.password,env.ADMIN_BOOTSTRAP_PASSWORD);assert(await bcrypt.compare(env.ADMIN_BOOTSTRAP_PASSWORD,row.password));}};
  await assert.rejects(seed({env:{...env,ADMIN_BOOTSTRAP_CONFIRMATION:undefined},db,Admin:model,bcrypt}));
  assert.deepEqual(calls,[]);
  assert.equal(await seed({env,db,Admin:model,bcrypt}),"already_exists");
  assert.deepEqual(calls,["connect","count","disconnect"]);calls=[];count=0;
  assert.equal(await seed({env,db,Admin:model,bcrypt}),"created");
  assert.deepEqual(calls,["connect","count","create","disconnect"]);
});
test("actual HTTP router has no provisioning or list route; change-password requires admin identity",async()=>{
  const prev=process.env.JWT_SECRET;process.env.JWT_SECRET=randomBytes(32).toString("base64url");
  const old=Admin.findOne,oldById=Admin.findById,oldUpdate=Admin.findOneAndUpdate;
  const id="a".repeat(24),oldPassword=randomBytes(20).toString("hex"),newPassword=randomBytes(20).toString("hex");
  let queries=0,saves=0;const row={_id:id,sessionVersion:0,password:await bcrypt.hash(oldPassword,10),save:async()=>saves++};
  Admin.findOne=async()=>{queries++;return row};
  Admin.findById=actual=>{queries++;assert.equal(actual,id);return {select:async()=>row};};
  Admin.findOneAndUpdate=async(_f,u)=>{row.password=u.$set.password;row.sessionVersion++;saves++;return row};
  const app=express();app.use(express.json());app.use("/api/admin",require("../routes/adminRoute"));
  const server=app.listen(0,"127.0.0.1");await new Promise(r=>server.once("listening",r));
  const root="http://127.0.0.1:"+server.address().port+"/api/admin";
  const post=(path,data,credential)=>fetch(root+path,{method:"POST",headers:{"Content-Type":"application/json",...(credential?{Cookie:"grs_dev_session="+credential}:{})},body:JSON.stringify(data)});
  try{
    assert.equal((await post("/register",{})).status,404);
    assert.equal((await fetch(root+"/seed-temp")).status,404);
    assert.equal((await fetch(root+"/all")).status,404);
    assert.equal((await post("/change-password",{oldPassword,newPassword})).status,401);
    const student=jwt.sign({id,role:"Student"},process.env.JWT_SECRET,{issuer:"grs-api",audience:"grs-web",expiresIn:"1h"});
    assert.equal((await post("/change-password",{oldPassword,newPassword},student)).status,403);
    assert.equal((await post("/login",{email:{$ne:null},password:oldPassword})).status,400);
    assert.equal(queries,0);
    const login=await post("/login",{email:"admin@example.invalid",password:oldPassword});assert.equal(login.status,200);
    const body=await login.json();assert.equal(body.token,undefined);const token=login.headers.get("set-cookie").split(";")[0].split("=")[1];assert.equal(jwt.verify(token,process.env.JWT_SECRET).role,"Admin");
    const update=await post("/change-password",{oldPassword,newPassword},token);assert.equal(update.status,200);assert.equal(saves,1);assert(await bcrypt.compare(newPassword,row.password));
    assert.equal((await post("/change-password",{oldPassword:newPassword,newPassword:oldPassword},token)).status,401);
  }finally{await new Promise(r=>server.close(r));Admin.findOne=old;Admin.findById=oldById;Admin.findOneAndUpdate=oldUpdate;if(prev===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=prev;}
});

test("sensitive routes reject unauthenticated and cross-role/cross-subject requests before handlers",async()=>{
 const prev=process.env.JWT_SECRET;process.env.JWT_SECRET=randomBytes(32).toString("base64url");
 const own="a".repeat(24),other="b".repeat(24);
 const student=jwt.sign({id:own,role:"Student",authVersion:4,sessionVersion:0},process.env.JWT_SECRET,{issuer:"grs-api",audience:"grs-web",expiresIn:"1h"});
 const admin=jwt.sign({id:own,role:"Admin",authVersion:4,sessionVersion:0},process.env.JWT_SECRET,{issuer:"grs-api",audience:"grs-web",expiresIn:"1h"});
 const Student=require("../model/student");const previousStudent=Student.findById,previousAdmin=Admin.findById;
 Student.findById=()=>({select:async()=>({_id:own,sessionVersion:0})});Admin.findById=()=>({select:async()=>({_id:own,sessionVersion:0})});
 const app=express();app.use(express.json());
 for(const [name,file] of Object.entries({student:"studentRoute",complaint:"complaintRoute",forum:"forumRoute",college:"collageRoute","complaint-type":"complaintTypeRoute",session:"sessionRoutes","user-logs":"userLogRoute"}))app.use("/"+name,require("../routes/"+file));
 const server=app.listen(0,"127.0.0.1");await new Promise(r=>server.once("listening",r));
 const url="http://127.0.0.1:"+server.address().port;
 const request=(method,path,credential,data={})=>fetch(url+path,{method,headers:{"Content-Type":"application/json",...(credential?{Cookie:"grs_dev_session="+credential}:{})},...(method==="GET"?{}:{body:JSON.stringify(data)})});
 try{
  const adminOnly=[["GET","/student"],["GET","/complaint"],["PATCH","/complaint/"+other],["DELETE","/complaint/"+other],["POST","/college"],["PUT","/college/"+other],["DELETE","/college/"+other],["POST","/complaint-type"],["PUT","/complaint-type/"+other],["DELETE","/complaint-type/"+other],["POST","/session"],["PATCH","/session/"+other],["DELETE","/session/"+other],["GET","/user-logs"],["POST","/forum/posts/"+other+"/admin-reply"],["DELETE","/forum/posts/"+other]];
  for(const [method,path] of adminOnly){assert.equal((await request(method,path)).status,401,path);assert.equal((await request(method,path,student)).status,403,path);}
  const ownOnly=[["GET","/complaint/student/"+other,{}],["POST","/complaint",{studentId:other}],["PUT","/student/update-profile",{studentId:other}],["POST","/student/change-password",{studentId:other}],["POST","/student/logout",{userId:other}],["POST","/forum/posts",{studentId:other}],["POST","/forum/posts/"+other+"/reply",{studentId:other}]];
  for(const [method,path,data] of ownOnly){assert.equal((await request(method,path,student,data)).status,403,path);assert.equal((await request(method,path,admin,data)).status,403,path);assert.equal((await request(method,path,undefined,data)).status,401,path);}
  assert.equal((await request("GET","/forum/posts")).status,401);
  assert.equal((await request("POST","/user-logs",admin,{})).status,404);
  // Verify positive student ownership with synthetic database method.
  const Complaint=require("../model/Complaint"),original=Complaint.find;let queried=0;
  try{
    Complaint.find=filter=>{queried++;assert.deepEqual(filter,{studentId:own});return {populate:()=>({sort:async()=>[{synthetic:true}]})};};
    const result=await request("GET","/complaint/student/"+own,student);assert.equal(result.status,200);assert.equal(queried,1);
  }finally{Complaint.find=original;}
 }finally{await new Promise(r=>server.close(r));Student.findById=previousStudent;Admin.findById=previousAdmin;if(prev===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=prev;}
});

test("student login, session revocation and disabled account are enforced",async()=>{
 const Student=require("../model/student"),UserLog=require("../model/userLog");
 const prev=process.env.JWT_SECRET;process.env.JWT_SECRET=randomBytes(32).toString("base64url");
 const old={findOne:Student.findOne,findById:Student.findById,findOneAndUpdate:Student.findOneAndUpdate,create:UserLog.create};
 const id="c".repeat(24),password=randomBytes(16).toString("hex"),nextPassword=randomBytes(16).toString("hex");
 const row={_id:id,email:"student@example.invalid",name:"Synthetic Student",password:await bcrypt.hash(password,10),sessionVersion:0};
 Student.findOne=async()=>row;Student.findById=actual=>{assert.equal(actual,id);return Object.assign(Promise.resolve(row),{select:async()=>row});};
 Student.findOneAndUpdate=async(_filter,update)=>{Object.assign(row,update.$set??{});row.sessionVersion+=update.$inc?.sessionVersion??0;return row;};
 UserLog.create=async()=>({});
 const app=express();app.use(express.json());app.use("/student",require("../routes/studentRoute"));
 const server=app.listen(0,"127.0.0.1");await new Promise(r=>server.once("listening",r));
 const root="http://127.0.0.1:"+server.address().port+"/student";
 const post=(path,body,token)=>fetch(root+path,{method:"POST",headers:{"Content-Type":"application/json",...(token?{Cookie:"grs_dev_session="+token}:{})},body:JSON.stringify(body)});
 try{
  const login=await post("/login",{email:row.email,password});assert.equal(login.status,200);
  assert.equal((await login.json()).token,undefined);const token=login.headers.get("set-cookie").split(";")[0].split("=")[1];
  assert.equal((await post("/change-password",{studentId:id,oldPassword:password,newPassword:nextPassword},token)).status,200);
  assert.equal((await post("/logout",{userId:id},token)).status,401);
  const fresh=await post("/login",{email:row.email,password:nextPassword});assert.equal(fresh.status,200);
  assert.equal((await fresh.json()).token,undefined);const freshToken=fresh.headers.get("set-cookie").split(";")[0].split("=")[1];assert.equal((await post("/logout",{userId:id},freshToken)).status,200);
  assert.equal((await post("/logout",{userId:id},freshToken)).status,401);
  row.disabled=true;assert.equal((await post("/login",{email:row.email,password:nextPassword})).status,401);
 }finally{await new Promise(r=>server.close(r));Student.findOne=old.findOne;Student.findById=old.findById;Student.findOneAndUpdate=old.findOneAndUpdate;UserLog.create=old.create;if(prev===undefined)delete process.env.JWT_SECRET;else process.env.JWT_SECRET=prev;}
});
