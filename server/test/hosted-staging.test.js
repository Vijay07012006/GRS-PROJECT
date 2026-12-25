const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {databaseConfig,hostedStagingConfig,assertHostedTarget,DATABASE,USER,MARKER_ID}=require('../config/hosted-staging');
const key=()=>randomBytes(32).toString('base64url');
const host='cluster-test.example.mongodb.net';
function config(){return {NODE_ENV:'production',GRS_HOSTED_STAGING_ENABLED:'true',GRS_WORKFLOW_ENABLED:'true',PUBLIC_REGISTRATION_ENABLED:'false',GRS_DISTRIBUTED_RATE_LIMIT:'true',GRS_REQUIRE_STAFF_MFA:'true',GRS_REQUIRE_STUDENT_MFA:'true',RENDER:'true',TRUST_PROXY:'1',FRONTEND_URL:'https://grs-staging-test.onrender.com',RENDER_EXTERNAL_URL:'https://grs-staging-test.onrender.com',GRS_MFA_ENCRYPTION_KEY:key(),GRS_STUDENT_MFA_ENCRYPTION_KEY:key(),JWT_SECRET:randomBytes(32).toString('hex'),GRS_STAGING_MARKER:randomBytes(32).toString('hex'),GRS_STAGING_ACCESS_KEY:randomBytes(32).toString('hex'),GRS_STAGING_ATLAS_HOST:host,MONGO_URI:`mongodb+srv://${USER}:${randomBytes(24).toString('hex')}@${host}/${DATABASE}?retryWrites=true&w=majority&appName=GRS-Staging`};}
test('hosted staging configuration requires exact remote target, HTTPS and enforced protections',()=>{
 const env=config(),parsed=hostedStagingConfig(env);assert.equal(parsed.name,DATABASE);assert.equal(parsed.host,host);assert.equal(parsed.origin,env.FRONTEND_URL);assert.notEqual(parsed.markerDigest,env.GRS_STAGING_MARKER);assert(!JSON.stringify(parsed).includes(env.MONGO_URI));
 for(const delta of [{NODE_ENV:'development'},{GRS_HOSTED_STAGING_ENABLED:'false'},{GRS_WORKFLOW_ENABLED:'false'},{PUBLIC_REGISTRATION_ENABLED:'true'},{GRS_DISTRIBUTED_RATE_LIMIT:'false'},{GRS_REQUIRE_STAFF_MFA:'false'},{GRS_REQUIRE_STUDENT_MFA:'false'},{RENDER:'false'},{TRUST_PROXY:'0'},{FRONTEND_URL:'http://grs-staging-test.onrender.com'},{FRONTEND_URL:'https://other.onrender.com'},{RENDER_EXTERNAL_URL:'https://other.onrender.com'},{FRONTEND_URL:'https://grs-project-8hik.onrender.com',RENDER_EXTERNAL_URL:'https://grs-project-8hik.onrender.com'},{GRS_MFA_ENCRYPTION_KEY:''},{GRS_STUDENT_MFA_ENCRYPTION_KEY:env.GRS_MFA_ENCRYPTION_KEY},{JWT_SECRET:'short'},{JWT_SECRET:env.GRS_STAGING_MARKER},{GRS_STAGING_MARKER:'short'},{GRS_STAGING_ACCESS_KEY:'short'},{GRS_STAGING_ACCESS_KEY:env.JWT_SECRET},{GRS_STAGING_ATLAS_HOST:'other.example.mongodb.net'}])assert.throws(()=>hostedStagingConfig({...env,...delta}),/refused/);
});
test('hosted database refuses other databases, credentials, unapproved options and TLS weakening',()=>{
 const e=config();assert.equal(databaseConfig(e).name,DATABASE);
 for(const uri of [e.MONGO_URI.replace('/grs_staging','/production'),e.MONGO_URI.replace(USER,'atlasAdmin'),e.MONGO_URI.replace('mongodb+srv:','mongodb:'),e.MONGO_URI.replace(host,host+'.example.invalid'),e.MONGO_URI+'&tls=false',e.MONGO_URI+'&tlsInsecure=true',e.MONGO_URI+'&tlsAllowInvalidCertificates=true',e.MONGO_URI+'&readPreference=secondary',e.MONGO_URI+'&retryWrites=true',e.MONGO_URI+'&directConnection=true',e.MONGO_URI+'&authSource=other',e.MONGO_URI+'#fragment'])assert.throws(()=>databaseConfig({...e,MONGO_URI:uri}),/refused/);
});
test('hosted database target marker binds synthetic-only DB, cluster and writable replica primary',async()=>{
 const c=hostedStagingConfig(config());const marker={_id:MARKER_ID,markerDigest:c.markerDigest,atlasHost:c.host,replicaSet:'fixture-rs',schemaVersion:1,syntheticOnly:true,state:"ready"};
 const conn=(changes={})=>({name:DATABASE,getClient:()=>({options:{srvHost:c.host}}),db:{admin:()=>({command:async()=>({setName:'fixture-rs',isWritablePrimary:true,...changes.hello})}),collection:()=>({findOne:async()=>changes.marker===null?null:{...marker,...changes.marker}})},...changes.conn});
 await assertHostedTarget(conn(),c);for(const change of [{conn:{name:'other'}},{conn:{getClient:()=>({options:{srvHost:'other.example.mongodb.net'}})}},{hello:{isWritablePrimary:false}},{hello:{setName:'other'}},{marker:null},{marker:{syntheticOnly:false}},{marker:{atlasHost:'other.example.mongodb.net'}},{marker:{schemaVersion:2}},{marker:{state:'initializing'}},{marker:{markerDigest:randomBytes(32).toString('hex')}}])await assert.rejects(assertHostedTarget(conn(change),c),/refused/);
});

test('only valid hosted mode activates workflow; ordinary production remains refused',()=>{
 const {workflowEnabled}=require('../workflow/feature'),{readRuntime}=require('../config/runtime');const env=config();assert.equal(workflowEnabled(env),true);assert.equal(readRuntime(env).frontendOrigin,env.FRONTEND_URL);
 for(const delta of [{GRS_HOSTED_STAGING_ENABLED:'false'},{GRS_HOSTED_STAGING_ENABLED:'false',GRS_WORKFLOW_ENABLED:'false'},{GRS_REQUIRE_STAFF_MFA:'false'},{GRS_WORKFLOW_ENABLED:'false'},{GRS_STAGING_ATLAS_HOST:'other.example.mongodb.net'},{PUBLIC_REGISTRATION_ENABLED:'true'}]){const bad={...env,...delta};assert.equal(workflowEnabled(bad),false);assert.throws(()=>readRuntime(bad),/refused|isolated/);}
});

test('hosted staging gate fails closed, requires exact origin, issues independent secure cookie',async()=>{
 const {COOKIE,token,validToken,requestAccess}=require('../middleware/stagingAccess');const Bucket=require('../model/RateLimitBucket');const saved={...process.env},originalIndexes=Bucket.collection.indexes,originalUpdate=Bucket.collection.findOneAndUpdate;
 const env=config(),key=env.GRS_STAGING_ACCESS_KEY,now=Date.now(),t=token(key,now);assert(validToken(key,t,now));assert(!validToken(key,t,now+6*60*60*1000));assert(!validToken(randomBytes(32).toString('hex'),t,now));assert(!requestAccess({get:()=>`${COOKIE}=${t}; ${COOKIE}=${t}`},key));
 Object.assign(process.env,env);Bucket.collection.indexes=async()=>[{key:{keyHash:1,windowStart:1},unique:true},{key:{expiresAt:1},expireAfterSeconds:0}];Bucket.collection.findOneAndUpdate=async()=>({hits:1});
 delete require.cache[require.resolve('../index')];let server;
 try{const app=require('../index');server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const base='http://127.0.0.1:'+server.address().port;
  const root=await fetch(base+'/',{redirect:'manual'});assert.equal(root.status,303);assert.equal(root.headers.get('location'),'/staging-access');
  const api=await fetch(base+'/api/v2/context',{redirect:'manual'});assert.equal(api.status,403);assert.deepEqual(await api.json(),{error:'STAGING_ACCESS_REQUIRED'});
  const page=await fetch(base+'/staging-access');assert.equal(page.status,200);const html=await page.text();assert(!html.includes(key));assert.equal(page.headers.get('cache-control'),'no-store');assert.equal(page.headers.get('referrer-policy'),'same-origin');assert.match(html,/Welcome to GRS/);assert.match(html,/name="key" type="password"/);assert.match(page.headers.get('content-security-policy'),/default-src 'none'; style-src 'sha256-/);
  const body=new URLSearchParams({key}),headers={'content-type':'application/x-www-form-urlencoded'};
  for(const origin of [undefined,'null','https://other.example.invalid']){const rejected=await fetch(base+'/staging-access',{method:'POST',body,headers:{...headers,...(origin?{origin}:{})},redirect:'manual'});assert.equal(rejected.status,403);assert.equal(rejected.headers.get('set-cookie'),null);assert.match(await rejected.text(),/request could not be verified/);}
  const wrong=await fetch(base+'/staging-access',{method:'POST',body:new URLSearchParams({key:randomBytes(32).toString('hex')}),headers:{...headers,origin:env.FRONTEND_URL},redirect:'manual'});assert.equal(wrong.status,401);assert.equal(wrong.headers.get('set-cookie'),null);assert.match(await wrong.text(),/Access key not accepted/);
  const open=await fetch(base+'/staging-access',{method:'POST',body,headers:{...headers,origin:env.FRONTEND_URL},redirect:'manual'});assert.equal(open.status,303);const cookie=open.headers.get('set-cookie');assert(cookie.startsWith(COOKIE+'='));assert.match(cookie,/HttpOnly/i);assert.match(cookie,/Secure/i);assert.match(cookie,/SameSite=Strict/i);assert(!cookie.includes(key));
  const signed=await fetch(base+'/api/auth/session',{headers:{cookie:cookie.split(';')[0]}});assert.equal(signed.status,401);assert.deepEqual(await signed.json(),{msg:'Unauthorized'});
  const legacy=await fetch(base+'/api/college',{headers:{cookie:cookie.split(';')[0]}});assert.equal(legacy.status,404);
  Bucket.collection.indexes=async()=>[];const fail=await fetch(base+'/staging-access',{method:'POST',body,headers:{...headers,origin:env.FRONTEND_URL},redirect:'manual'});assert.equal(fail.status,503);
 }finally{if(server)await new Promise(r=>server.close(r));Bucket.collection.indexes=originalIndexes;Bucket.collection.findOneAndUpdate=originalUpdate;for(const k of Object.keys(process.env))if(!(k in saved))delete process.env[k];Object.assign(process.env,saved);}
});

test('hosted bootstrap requires six distinct strong synthetic role passphrases before any DB access',async()=>{
 const {accounts,validatePasswords,initializeHostedStaging}=require('../identity/hosted-bootstrap');const passwords=Object.fromEntries(accounts.map(([label])=>[label,randomBytes(24).toString('hex')]));assert.doesNotThrow(()=>validatePasswords(passwords));
 for(const invalid of [{...passwords,student:'short'},{...passwords,student:passwords.triage},{...passwords,unexpected:randomBytes(24).toString('hex')}])await assert.rejects(initializeHostedStaging(null,null,invalid),/Distinct synthetic/);
 const configParsed=databaseConfig(config());const connection={name:DATABASE,getClient:()=>({options:{srvHost:host}}),db:{admin:()=>({command:async()=>({setName:'fixture-rs',isWritablePrimary:true})}),listCollections:()=>({toArray:async()=>[{name:'existing'}]})}};
 await assert.rejects(initializeHostedStaging(connection,configParsed,passwords),/empty/);
});
