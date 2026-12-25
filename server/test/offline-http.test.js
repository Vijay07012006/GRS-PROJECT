const test=require('node:test');
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
test('isolated application returns honest readiness, blocks public registration and bounds login attempts',async()=>{
 const prev={...process.env};
 process.env.JWT_SECRET=randomBytes(32).toString('hex');process.env.FRONTEND_URL='https://fixture.example.invalid';process.env.PUBLIC_REGISTRATION_ENABLED='false';
 const app=require('../index');const server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const base='http://127.0.0.1:'+server.address().port;
 const post=(path,body)=>fetch(base+path,{method:'POST',headers:{'Content-Type':'application/json',Origin:process.env.FRONTEND_URL},body});
 try{
  const health=await fetch(base+'/health');assert.equal(health.status,503);assert.equal(health.headers.get('cache-control'),'no-store');assert.equal(health.headers.get('x-content-type-options'),'nosniff');
  const denied=await fetch(base+'/health',{headers:{Origin:'https://untrusted.example.invalid'}});assert.equal(denied.headers.get('access-control-allow-origin'),null);
  assert.equal((await post('/api/student/register','{}')).status,503);
  assert.equal((await post('/api/admin/login','x')).status,400);
  for(let i=0;i<7;i++)assert.equal((await post('/api/admin/login','{}')).status,400);
  assert.equal((await post('/api/admin/login','{}')).status,429);
 }finally{await new Promise(r=>server.close(r));for(const key of Object.keys(process.env))if(!(key in prev))delete process.env[key];Object.assign(process.env,prev)}
});
