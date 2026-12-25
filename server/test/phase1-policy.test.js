const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const jwt=require('jsonwebtoken');
const {hasPermission,rolesFor}=require('../middleware/permissions');
const {readRuntime}=require('../config/runtime');
const Admin=require('../model/Admin');
const Type=require('../model/ComplaintType');
const {signSession}=require('../middleware/auth');
test('permission policy denies unknown roles and permissions, including inherited properties',()=>{
 assert.deepEqual(rolesFor('forum:read'),['Student','Admin']);
 assert.deepEqual(rolesFor('complaint:read-own'),['Student']);
 for(const role of ['Triage','Resolver','Supervisor','Auditor','constructor','__proto__','unknown'])assert.equal(hasPermission(role,'catalog:manage'),false);
 assert.equal(hasPermission('Student','audit:read'),false);
 assert.equal(hasPermission('Admin','complaint:read-own'),false);
 assert.throws(()=>rolesFor('nonexistent'));
});
test('runtime config fails safely before database or network startup',()=>{
 const good={NODE_ENV:'production',MONGO_URI:'mongodb://127.0.0.1:27017/synthetic',JWT_SECRET:randomBytes(32).toString('hex'),FRONTEND_URL:'https://frontend.example.invalid',TRUST_PROXY:'0',PUBLIC_REGISTRATION_ENABLED:'false'};
 assert.deepEqual(readRuntime(good),{port:5000,frontendOrigin:good.FRONTEND_URL});
 for(const invalid of [{MONGO_URI:'https://example.invalid'},{JWT_SECRET:''},{FRONTEND_URL:'http://frontend.example.invalid'},{FRONTEND_URL:'https://frontend.example.invalid/path'},{FRONTEND_URL:'https://frontend.example.invalid/'},{TRUST_PROXY:'true'},{PUBLIC_REGISTRATION_ENABLED:'yes'},{PORT:'0'},{PORT:'99999'}])assert.throws(()=>readRuntime({...good,...invalid}));
});
test('actual production HTTP entrypoint rejects forged session, invalid catalog input and unsafe browser origin',async()=>{
 const previousEnv={...process.env};process.env.JWT_SECRET=randomBytes(32).toString('hex');process.env.FRONTEND_URL='https://frontend.example.invalid';process.env.PUBLIC_REGISTRATION_ENABLED='false';
 const id='a'.repeat(24),row={_id:id,sessionVersion:0};const oldFind=Admin.findById,oldTypeFind=Type.findOne,oldCreate=Type.create;
 let queried=0,writes=0;Admin.findById=()=>({select:async()=>row});
 Type.findOne=async filter=>{queried++;assert.deepEqual(filter,{name:'Network'});return null;};
 Type.create=async data=>{writes++;return {...data,_id:id};};
 const app=require('../index');const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const base='http://127.0.0.1:'+server.address().port;
 const valid=signSession(row,'Admin');
 const make=(body,credential=valid,extra={})=>fetch(base+'/api/complaint-type',{method:'POST',headers:{'Content-Type':'application/json',Cookie:'grs_dev_session='+credential,Origin:process.env.FRONTEND_URL,...extra},body:JSON.stringify(body)});
 try{
  for(const config of [{issuer:'alien',audience:'grs-web'},{issuer:'grs-api',audience:'alien'}]){
   const invalid=jwt.sign({id,role:'Admin',authVersion:4,sessionVersion:0},process.env.JWT_SECRET,{...config,expiresIn:'1h'});
   assert.equal((await make({name:'Network'},invalid)).status,401);
  }
  const old=jwt.sign({id,role:'Admin',authVersion:3,sessionVersion:0},process.env.JWT_SECRET,{issuer:'grs-api',audience:'grs-web',expiresIn:'1h'});
  assert.equal((await make({name:'Network'},old)).status,401);
  assert.equal((await make({name:'Network'},valid,{Origin:'https://untrusted.example.invalid'})).status,403);
  assert.equal((await make({name:'Network'},valid,{'Content-Type':'text/plain'})).status,415);
  for(const body of [{name:{$ne:null}},{name:''},{name:'x'.repeat(121)},{name:'Network',role:'Admin'},{name:'Network',description:{html:'bad'}},{name:'Network',isActive:'true'}])assert.equal((await make(body)).status,400);
  const malformed=await fetch(base+'/api/complaint-type/not-an-id',{method:'PUT',headers:{Cookie:'grs_dev_session='+valid,Origin:process.env.FRONTEND_URL,'Content-Type':'application/json'},body:'{"name":"Network"}'});assert.equal(malformed.status,400);
  assert.equal(queried,0);assert.equal(writes,0);
  const success=await make({name:' Network ',description:'Connectivity issue'},valid,{Origin:process.env.FRONTEND_URL});
  assert.equal(success.status,201);assert.equal(success.headers.get('access-control-allow-origin'),process.env.FRONTEND_URL);assert.equal(queried,1);assert.equal(writes,1);
 }finally{await new Promise(r=>server.close(r));Admin.findById=oldFind;Type.findOne=oldTypeFind;Type.create=oldCreate;for(const key of Object.keys(process.env))if(!(key in previousEnv))delete process.env[key];Object.assign(process.env,previousEnv);}
});
