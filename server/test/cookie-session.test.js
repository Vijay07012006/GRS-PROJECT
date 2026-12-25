const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const bcrypt=require('bcrypt');
const jwt=require('jsonwebtoken');
const Admin=require('../model/Admin');
const Student=require('../model/student');
const {signSession}=require('../middleware/auth');

test('first-party login and logout with production cookie; rejects CSRF, bearer, stale, expired and ambiguous credentials',async()=>{
 const env={...process.env};process.env.NODE_ENV='production';process.env.FRONTEND_URL='https://grs.example.invalid';process.env.JWT_SECRET=randomBytes(32).toString('hex');
 const id='a'.repeat(24),password=randomBytes(16).toString('hex');
 const account={_id:id,sessionVersion:0,password:await bcrypt.hash(password,10)};
 const old={findOne:Admin.findOne,findById:Admin.findById,updateOne:Admin.updateOne,studentFind:Student.findById};
 let credentialChecks=0;
 Admin.findOne=async()=>{credentialChecks++;return account;};Admin.findById=()=>({select:async()=>account});
 Admin.updateOne=async()=>{account.sessionVersion++;return {modifiedCount:1};};
 Student.findById=()=>({select:async()=>({_id:id,name:'Synthetic student',sessionVersion:0})});
 const app=require('../index');const listener=app.listen(0,'127.0.0.1');await new Promise(r=>listener.once('listening',r));
 const root='http://127.0.0.1:'+listener.address().port;
 const login=(origin)=>fetch(root+'/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json',...(origin?{Origin:origin}:{})},body:JSON.stringify({email:'fixture@example.invalid',password})});
 const me=(headers={})=>fetch(root+'/api/auth/session',{headers});
 try{
  assert.equal((await login()).status,403);assert.equal((await login('https://evil.example.invalid')).status,403);assert.equal(credentialChecks,0);
  const response=await login(process.env.FRONTEND_URL);assert.equal(response.status,200);const payload=await response.json();assert.equal(payload.token,undefined);assert.equal(payload.role,'Admin');
  const setCookie=response.headers.get('set-cookie');assert.match(setCookie,/^__Host-grs_session=/);assert.match(setCookie,/; HttpOnly/i);assert.match(setCookie,/; Secure/i);assert.match(setCookie,/; SameSite=Strict/i);assert.match(setCookie,/; Path=\//i);assert.doesNotMatch(setCookie,/; Domain=/i);assert.match(setCookie,/Max-Age=1800/i);
  const cookie=setCookie.split(';')[0],token=cookie.slice(cookie.indexOf('=')+1);
  assert.equal((await me()).status,401);
  assert.equal((await me({Authorization:'Bearer '+token})).status,401);
  assert.equal((await me({Cookie:cookie,Authorization:'Bearer '+token})).status,401);
  assert.equal((await me({Cookie:cookie+'; '+cookie})).status,401);
  assert.equal((await me({Cookie:'grs_dev_session='+token})).status,401);
  const expired=jwt.sign({id,role:'Admin',authVersion:4,sessionVersion:0},process.env.JWT_SECRET,{issuer:'grs-api',audience:'grs-web',expiresIn:-1});
  assert.equal((await me({Cookie:'__Host-grs_session='+expired})).status,401);
  const valid=await me({Cookie:cookie});assert.equal(valid.status,200);assert.deepEqual(await valid.json(),{id,role:'Admin',name:'Administrator',workflowEnabled:false});assert.equal(valid.headers.get('cache-control'),'no-store');
  const studentCookie='__Host-grs_session='+signSession({_id:id,sessionVersion:0},'Student');
  assert.equal((await fetch(root+'/api/complaint',{headers:{Cookie:studentCookie}})).status,403);
  // Origin is mandatory for cookie-authenticated mutation and sign-out.
  const refused=await fetch(root+'/api/admin/logout',{method:'POST',headers:{Cookie:cookie}});assert.equal(refused.status,403);
  const logout=await fetch(root+'/api/admin/logout',{method:'POST',headers:{Cookie:cookie,Origin:process.env.FRONTEND_URL}});assert.equal(logout.status,200);assert.match(logout.headers.get('set-cookie'),/Expires=Thu, 01 Jan 1970/i);
  assert.equal((await me({Cookie:cookie})).status,401);

 }finally{await new Promise(r=>listener.close(r));Admin.findOne=old.findOne;Admin.findById=old.findById;Admin.updateOne=old.updateOne;Student.findById=old.studentFind;for(const k of Object.keys(process.env))if(!(k in env))delete process.env[k];Object.assign(process.env,env);}
});

const fs=require('node:fs');const path=require('node:path');
test('compiled SPA and static CSP preserve API and asset 404s',{skip:!fs.existsSync(path.resolve(__dirname,'../../client/dist/index.html'))},async()=>{
 const app=require('../index');const listener=app.listen(0,'127.0.0.1');await new Promise(r=>listener.once('listening',r));
 const root='http://127.0.0.1:'+listener.address().port;
 try{
  const html=await fetch(root+'/admin-dashboard');assert.equal(html.status,200);assert.match(html.headers.get('content-security-policy'),/script-src 'self'/);assert.match(html.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.doesNotMatch(await html.text(),/cdn.jsdelivr.net/);
  assert.equal((await fetch(root+'/api/does-not-exist')).status,404);assert.equal((await fetch(root+'/assets/absent.js')).status,404);
 }finally{await new Promise(r=>listener.close(r));}
});
