'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
// Actual compiled React + canonical v6 HTTP + owned disposable Mongo. The
// static entry is served only by this loopback test wrapper; no runtime edit.
const {chromium}=require('playwright'),assert=require('node:assert/strict'),http=require('node:http'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),{pathToFileURL}=require('node:url'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const fixtureRoot=path.join(__dirname,'fixtures','canon-student-react'),clientRoot=path.resolve(__dirname,'../../client');
async function buildAssets(){
 const outDir=await fs.mkdtemp(path.join(os.tmpdir(),'grs-student-react-'));
 try{
  const {build}=await import(pathToFileURL(require.resolve('vite',{paths:[clientRoot]})).href),{default:react}=await import(pathToFileURL(require.resolve('@vitejs/plugin-react',{paths:[clientRoot]})).href);
  await build({root:fixtureRoot,configFile:false,base:'/canon-student/',publicDir:false,plugins:[react()],logLevel:'silent',resolve:{alias:{react:path.join(clientRoot,'node_modules/react'),'react-dom':path.join(clientRoot,'node_modules/react-dom')}},build:{outDir,emptyOutDir:false,assetsInlineLimit:0,sourcemap:false}});
  const html=await fs.readFile(path.join(outDir,'index.html'));assert(html.length<100000);
  const assets=new Map(),dir=path.join(outDir,'assets');
  assets.set('/canon-student/',{type:'text/html; charset=utf-8',bytes:html});
  for(const entry of await fs.readdir(dir,{withFileTypes:true})){
   assert(entry.isFile()&&/^[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(js|css)$/.test(entry.name));const bytes=await fs.readFile(path.join(dir,entry.name));assert(bytes.length>0&&bytes.length<5*1024*1024);
   assets.set('/canon-student/assets/'+entry.name,{type:entry.name.endsWith('.css')?'text/css; charset=utf-8':'application/javascript; charset=utf-8',bytes});
  }
  assert(assets.size>=3&&assets.size<=24);return assets;
 }finally{await fs.rm(outDir,{recursive:true,force:true});}
}
function seedFromBase32(value){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const char of value){assert(alphabet.includes(char));acc=(acc<<5)|alphabet.indexOf(char);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);}
const wait=e=>e.waitFor({state:'visible',timeout:25000});
async function fill(form,fields){for(const [name,value] of Object.entries(fields))await form.locator('[name="'+name+'"]').fill(String(value));}
async function clearProof(form){for(const input of await form.locator('input[type=password]').all())assert.equal(await input.inputValue(),'');}
let stage='compile',viewportChecks=0;
async function matrix(page){
 const old=page.viewportSize();
 for(const width of [320,390,600,768,1024,1280,1920]){
  await page.setViewportSize({width,height:900});await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2||Array.from(document.querySelectorAll('button,input,select')).some(el=>{const b=el.getBoundingClientRect();return b.width>0&&b.height>0&&(b.left< -2||b.right>innerWidth+2);}));
  assert.equal(overflow,false,'Student fixture viewport reflow');viewportChecks++;
 }
 if(old)await page.setViewportSize(old);
}
async function actualResponse(page,path,button,method='POST'){
 const [response]=await Promise.all([page.waitForResponse(r=>new URL(r.url()).pathname===path&&r.request().method()===method),button.click()]);
 assert.equal(response.headers()['cache-control'],'no-store');return response;
}
async function receipt(page,response,state){
 assert.equal(response.status(),200);const value=await response.json();assert.equal(value.state,state);
 for(const k of ['email','otp','challenge','currentPassword','authenticatorCode','eligibility','identityId','signature'])assert.equal(Object.hasOwn(value,k),false);
 await wait(page.locator('.grs-student-receipt'));await page.waitForFunction(()=>document.activeElement?.classList.contains('grs-student-receipt')===true);return value;
}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'&&process.env.GRS_ISOLATED_BROWSER_TEST!=='true')throw Error('Explicit isolated browser test required');
 const compileOnly=process.argv.includes('--compile-only');if(compileOnly&&process.env.GITHUB_ACTIONS==='true')throw Error('Actual CI browser may not be skipped');
 const assets=await buildAssets();if(compileOnly){console.log('CANONICAL_STUDENT_REACT_COMPILE_OK ('+assets.size+' exact assets)');return;}
 const mongoose=require('mongoose'),{openDisposable,closeDisposable}=require('../identity/production-migration-disposable'),{migrate}=require('../identity/production-identity-migration'),{createCanonicalPilotAuth}=require('../identity/production-auth-core'),{createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
 const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof'),{provisioningPayload,createProvisioningCapture,TTL}=require('../identity/production-account-provisioning'),{createMembershipCapture,eligibilityPayload}=require('../identity/production-memberships'),{ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy'),{totp}=require('../identity/mfa-crypto');
 const oid=()=>String(new mongoose.Types.ObjectId());let fixture,core,server,browser;const contexts=[],seeds=[];
 try{
  stage='owned replica migration';fixture=await openDisposable();const {connection,marker,db}=fixture;await migrate(connection,marker);
  let app,origin;server=http.createServer((req,res)=>{
   const asset=req.method==='GET'?assets.get(req.url):null;
   if(asset){
    if(!origin||req.headers.host!==new URL(origin).host||!['127.0.0.1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress)||['forwarded','x-forwarded-host','x-forwarded-for','x-forwarded-proto','x-forwarded-port','x-real-ip'].some(k=>req.headers[k])||req.headers.origin!==undefined&&req.headers.origin!==origin||req.headers['sec-fetch-site']!==undefined&&!['none','same-origin'].includes(req.headers['sec-fetch-site'])){res.writeHead(403,{'Cache-Control':'no-store'});res.end();return;}
    res.writeHead(200,{'Content-Type':asset.type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});res.end(asset.bytes);return;
   }
   if(!app){res.writeHead(503,{'Cache-Control':'no-store'});res.end();return;}app(req,res);
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});origin='http://localhost:'+server.address().port;
  let now=Date.now();const institutionId=oid(),foreignInstitution=oid(),departmentId=oid(),wrongDepartment=oid();
  const platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519'),records=generateKeyPairSync('ed25519'),provisionCodes=new Map(),membershipCodes=new Map();
  core=await createCanonicalPilotAuth({connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,provisioningMaterial:randomBytes(32),provisioningDelivery:createProvisioningCapture(m=>{provisionCodes.set(m.email,m.otp);return true;}),membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(m=>{membershipCodes.set(m.purpose+':'+m.email,m.otp);return true;}),clock:()=>now});
  app=createCanonicalPilotHttp({core,origin});
  const fresh=actor=>{now+=30000;return totp(actor.seed,Math.floor(now/30000));};
  const freshBody=actor=>({currentPassword:actor.password,authenticatorCode:fresh(actor)});
  const pair=(key,payload,encode)=>({payload,signature:sign(null,encode(payload),key.privateKey).toString('base64url')});
  const foreignOwner=generateKeyPairSync('ed25519');await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,provisioning:registrar.publicKey,eligibility:records.publicKey,departmentIds:[departmentId],now});await registerFixtureSchool(core,{platform,institutionId:foreignInstitution,owner:foreignOwner.publicKey,now});
  async function createOwner(inst,email){
   const setup=await core.prepareOwner({institutionId:inst,email}),seed=seedFromBase32(setup.setupKey),password=randomBytes(24).toString('base64url');seeds.push(seed);
   const fields={institutionId:inst,email,ceremonyId:setup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
   const value=await core.bootstrapOwner(setup.handle,{approval:pair(inst===foreignInstitution?foreignOwner:school,{...fields,purpose:'institution-owner-approval'},proofPayload),possession:pair(mail,{...fields,purpose:'mailbox-owner-possession'},proofPayload),password,authenticatorCode:totp(seed,Math.floor(now/30000))});
   return {email,seed,password,identityId:value.identityId};
  }
  // Account establishment uses the actual private HTTP ceremony rather than
  // minting any membership or inserting an enabled student in Mongo.
  function accountClient(){
   const cookies=new Map();
   return (endpoint,body)=>new Promise((resolve,reject)=>{
    const payload=JSON.stringify(body),req=http.request({hostname:'127.0.0.1',port:server.address().port,path:'/api/pilot/account/'+endpoint,method:'POST',headers:{Host:new URL(origin).host,Origin:origin,'X-GRS-Pilot':'1','Content-Type':'application/json','Content-Length':Buffer.byteLength(payload),Cookie:[...cookies].map(([k,v])=>k+'='+v).join('; '),...(cookies.has(COOKIE.accountCsrf)?{'X-GRS-Account-CSRF':cookies.get(COOKIE.accountCsrf)}:{})}},res=>{
     let text='';res.on('data',part=>text+=part);res.on('end',()=>{for(const line of res.headers['set-cookie']||[]){const pair=line.split(';')[0],at=pair.indexOf('='),key=pair.slice(0,at),value=pair.slice(at+1);if(value)cookies.set(key,value);else cookies.delete(key);}try{resolve({status:res.statusCode,value:JSON.parse(text),noStore:res.headers['cache-control']==='no-store'});}catch{reject(Error('Fixture account response invalid'));}});
    });req.on('error',reject);req.end(payload);
   });
  }
  async function createStudent(email){
   const call=accountClient(),payload={purpose:'student-account',institutionId,email,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL};
   const prepared=await call('prepare',{approval:pair(registrar,payload,provisioningPayload)});assert.equal(prepared.status,201);assert.equal(prepared.value.state,'awaiting_code');assert(prepared.noStore);
   const code=provisionCodes.get(email);assert(/^\d{6}$/.test(code));const verified=await call('verify',{code});assert.equal(verified.status,200);assert.equal(verified.value.state,'verified');
   const seed=seedFromBase32(verified.value.setupKey),password=randomBytes(24).toString('base64url');seeds.push(seed);
   const complete=await call('complete',{password,authenticatorCode:totp(seed,Math.floor(now/30000))});assert.equal(complete.status,201);assert.equal(complete.value.purpose,'student-account');assert.equal(Object.hasOwn(complete.value,'role'),false);
   return {email,seed,password,identityId:complete.value.identityId};
  }
  stage='actual independent fixture accounts';const owner=await createOwner(institutionId,'react-student-owner@example.invalid'),foreign=await createOwner(foreignInstitution,'react-student-foreign@example.invalid'),student=await createStudent('react-student-applicant@example.invalid'),outsider=await createStudent('react-student-outsider@example.invalid');
  assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);
  const executablePath=process.env.GITHUB_ACTIONS!=='true'?process.env.GRS_LOCAL_BROWSER_EXECUTABLE:undefined;
  browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{})});let external=0,errors=0;
  async function newPage(actor,intent){
   const context=await browser.newContext({viewport:{width:390,height:900}});contexts.push(context);await context.route(url=>url.origin!==origin,route=>{external++;return route.abort();});
   const page=await context.newPage();page.on('pageerror',()=>errors++);const response=await page.goto(origin+'/canon-student/');assert.equal(response.status(),200);assert.match(response.headers()['content-security-policy'],/script-src 'self'/);assert.equal(response.headers()['cache-control'],'no-store');
   const login=page.getByRole('form',{name:'Sign in to canonical student fixture'});await wait(login);assert.equal(await page.locator('.grs-student-enrollment').count(),0);
   await fill(login,{email:actor.email,password:actor.password,authenticatorCode:fresh(actor)});await login.getByRole('button',{name:'Sign in',exact:true}).click();await wait(page.getByRole('heading',{name:'Authenticated student fixture workspace'}));
   const cookies=await context.cookies();assert(cookies.some(c=>c.name===COOKIE.session&&c.httpOnly&&c.secure&&c.sameSite==='Strict'));assert(cookies.some(c=>c.name===COOKIE.csrf&&!c.httpOnly&&c.secure&&c.sameSite==='Strict'));
   const operation=page.getByRole('form',{name:'Select student fixture operation'});await operation.getByLabel('Fixture operation').selectOption(intent);await operation.getByRole('button',{name:'Open fixture workflow'}).click();await wait(page.getByRole('heading',{name:'Select the approved school scope'}));
   return {page,context};
  }
  async function scope(page,org=institutionId,dept=departmentId){
   const form=page.getByRole('form',{name:'Select approved school scope'});await wait(form);await fill(form,{institutionId:org,departmentId:dept});await form.getByRole('button',{name:'Continue to selected scope'}).click();
  }
  const prefix='/api/pilot/memberships';
  async function openPending(page,pendingId,reviewer=true,org=institutionId,dept=departmentId){
   await scope(page,org,dept);const form=page.getByRole('form',{name:reviewer?'Find pending eligibility application':'Resume pending enrollment'});await wait(form);await fill(form,{pendingId});return actualResponse(page,prefix+'/student/status/'+org+'/'+dept+'/'+pendingId,form.getByRole('button',{name:'Check application status'}),'GET');
  }
  const api=(page,endpoint,body,csrf=true)=>page.evaluate(async({endpoint,body,csrf,csrfName})=>{
   const token=document.cookie.split(';').map(v=>v.trim()).find(v=>v.startsWith(csrfName+'='))?.slice(csrfName.length+1);
   const response=await fetch('/api/pilot/'+endpoint,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'X-GRS-Pilot':'1',...(body===undefined?{}:{'Content-Type':'application/json'}),...(body!==undefined&&csrf&&token?{'X-GRS-CSRF':token}:{})},...(body===undefined?{}:{body:JSON.stringify(body)})});
   return response.status;
  },{endpoint,body,csrf,csrfName:COOKIE.csrf});
  stage='actual applicant login and approved scope';const applicant=await newPage(student,'student');await matrix(applicant.page);await scope(applicant.page);const begin=applicant.page.getByRole('form',{name:'Start enrollment mailbox proof'});await wait(begin);await matrix(applicant.page);
  assert.equal(await begin.locator('[name=email],[name=role],[name=identityId]').count(),0);assert.equal(await api(applicant.page,'memberships/student/begin',{},false),403);
  await fill(begin,freshBody(student));const begun=await receipt(applicant.page,await actualResponse(applicant.page,prefix+'/student/begin',begin.getByRole('button',{name:'Request mailbox code'})),'awaiting_code');await matrix(applicant.page);
  const pendingId=begun.pendingId,code=membershipCodes.get('student-email-verification:'+student.email);assert(/^\d{6}$/.test(code));
  stage='foreign and unrelated pending status denial';const outsiderUi=await newPage(outsider,'student'),foreignUi=await newPage(foreign,'reviewer');
  for(const [ui,reviewer] of [[outsiderUi,false],[foreignUi,true]]){const denied=await openPending(ui.page,pendingId,reviewer);assert.equal(denied.status(),401);await wait(ui.page.getByRole('alert'));assert.equal(await ui.page.locator('.grs-student-receipt').count(),0);}
  stage='wrong department pending status denial';await outsiderUi.page.getByRole('button',{name:'Change approved school or department'}).click();const badDepartment=await openPending(outsiderUi.page,pendingId,false,institutionId,wrongDepartment);assert.equal(badDepartment.status(),401);
  stage='mailbox wrong then correct proof';const verify=applicant.page.getByRole('form',{name:'Verify student mailbox'});assert.equal(await verify.getByLabel('Mailbox verification code').getAttribute('type'),'password');await clearProof(verify);
  await fill(verify,{code:code==='000000'?'111111':'000000',...freshBody(student)});const wrong=await actualResponse(applicant.page,prefix+'/student/verify',verify.getByRole('button',{name:'Verify mailbox code'}));assert.equal(wrong.status(),401);await wait(applicant.page.getByRole('alert'));await clearProof(verify);
  await receipt(applicant.page,await actualResponse(applicant.page,prefix+'/student/status/'+institutionId+'/'+departmentId+'/'+pendingId,applicant.page.getByRole('button',{name:'Refresh application status'}),'GET'),'awaiting_code');
  await fill(verify,{code,...freshBody(student)});const verified=await receipt(applicant.page,await actualResponse(applicant.page,prefix+'/student/verify',verify.getByRole('button',{name:'Verify mailbox code'})),'email_verified');await matrix(applicant.page);
  assert.equal(await applicant.page.getByRole('form',{name:'Activate approved student enrollment'}).count(),0);assert.equal(await api(applicant.page,'memberships/context/'+institutionId+'/student'),401);
  stage='independent owner status and signed review';const reviewer=await newPage(owner,'reviewer');const status=await openPending(reviewer.page,pendingId,true);assert.equal(status.status(),200);await receipt(reviewer.page,status,'email_verified');await matrix(reviewer.page);
  const account=await db.collection('pilot_accounts').findOne({_id:new mongoose.Types.ObjectId(student.identityId)});const payload={institutionId,departmentId,pendingId,identityId:student.identityId,email:student.email,emailRevision:account.emailRevision,sessionVersion:account.sessionVersion,expectedRevision:verified.revision,decision:'approve',reason:'enrollment_verified',issuedAt:now,expiresAt:now+ACTIVATION_WINDOW_MS};
  const eligible=pair(records,payload,eligibilityPayload),untrusted=pair(school,payload,eligibilityPayload),review=reviewer.page.getByRole('form',{name:'Submit independent eligibility review'});
  assert.equal(await review.locator('[name=role],[name=decision],[name=expectedRevision]').count(),0);assert.equal(await review.getByLabel('Signed school eligibility receipt (private)').getAttribute('type'),'password');
  await fill(review,{eligibility:JSON.stringify(untrusted),...freshBody(owner)});const rejected=await actualResponse(reviewer.page,prefix+'/student/review',review.getByRole('button',{name:'Submit signed review'}));assert.equal(rejected.status(),401);await wait(reviewer.page.getByRole('alert'));await clearProof(review);
  await fill(review,{eligibility:JSON.stringify(eligible),...freshBody(owner)});const approved=await receipt(reviewer.page,await actualResponse(reviewer.page,prefix+'/student/review',review.getByRole('button',{name:'Submit signed review'})),'review_approved');assert.equal(approved.revision,verified.revision+1);await matrix(reviewer.page);assert.equal(await reviewer.page.getByRole('form',{name:'Activate approved student enrollment'}).count(),0);
  stage='applicant refreshes exact approval and activates';const refreshed=await receipt(applicant.page,await actualResponse(applicant.page,prefix+'/student/status/'+institutionId+'/'+departmentId+'/'+pendingId,applicant.page.getByRole('button',{name:'Refresh application status'}),'GET'),'review_approved');assert.equal(refreshed.revision,approved.revision);await matrix(applicant.page);
  const activate=applicant.page.getByRole('form',{name:'Activate approved student enrollment'});assert.equal(await activate.locator('[name=role],[name=expectedRevision]').count(),0);await clearProof(activate);
  await fill(activate,{eligibility:JSON.stringify(eligible),...freshBody(student)});const activated=await receipt(applicant.page,await actualResponse(applicant.page,prefix+'/student/activate',activate.getByRole('button',{name:'Activate approved enrollment'})),'enrollment_activated');assert.equal(activated.revision,approved.revision+1);await matrix(applicant.page);
  assert.equal(await applicant.page.getByText('Current verified role: Student.',{exact:true}).count(),0);
  stage='actual read-only role context';const ctxResponse=await actualResponse(applicant.page,prefix+'/context/'+institutionId+'/student',applicant.page.getByRole('button',{name:'Check current school access'}),'GET');assert.equal(ctxResponse.status(),200);const ctx=await ctxResponse.json();assert.equal(ctx.role,'Student');assert.equal(ctx.enrollmentId,activated.enrollmentId);assert.equal(ctx.departmentId,departmentId);await wait(applicant.page.getByText('Current verified role: Student.',{exact:true}));await matrix(applicant.page);
  assert.equal(await api(applicant.page,'memberships/context/'+foreignInstitution+'/student'),401);
  assert.equal(await db.collection('pilot_enrollments').countDocuments(),1);
  stage='revocation removes current role confirmation';assert.equal(await api(reviewer.page,'memberships/revoke',{institutionId,kind:'student',relationId:activated.enrollmentId,expectedRevision:ctx.revision,...freshBody(owner)}),200);
  const revoked=await actualResponse(applicant.page,prefix+'/context/'+institutionId+'/student',applicant.page.getByRole('button',{name:'Check current school access'}),'GET');assert.equal(revoked.status(),401);await wait(applicant.page.getByRole('alert'));assert.equal(await applicant.page.getByText('Current verified role: Student.',{exact:true}).count(),0);
  stage='session isolation and no private retention';for(const ui of [applicant,reviewer,foreignUi,outsiderUi]){
   assert.equal(await ui.page.evaluate(name=>document.cookie.includes(name),COOKIE.session),false);
   assert.equal(await ui.page.evaluate(()=>localStorage.length+sessionStorage.length),0);
   for(const name of [eligible.signature,student.email,student.password,owner.password])assert.equal(await ui.page.getByText(name,{exact:false}).count(),0);
  }
  const ownCookie=(await reviewer.context.cookies()).find(c=>c.name===COOKIE.session),studentCookie=(await applicant.context.cookies()).find(c=>c.name===COOKIE.session);assert(Boolean(ownCookie&&studentCookie&&ownCookie.value!==studentCookie.value));
  await applicant.page.getByRole('button',{name:'Sign out',exact:true}).click();await wait(applicant.page.getByRole('form',{name:'Sign in to canonical student fixture'}));assert.equal((await applicant.context.cookies()).some(c=>c.name===COOKIE.session),false);assert.equal(await api(reviewer.page,'session'),200);
  assert.equal(external,0);assert.equal(errors,0);
  console.log('CANONICAL_STUDENT_REACT_BROWSER_OK ('+viewportChecks+' viewport states)');
 }finally{
  try{for(const context of contexts)await context.close();await browser?.close();}
  finally{try{if(server){server.closeAllConnections();await new Promise(resolve=>server.close(()=>resolve()));}core?.dispose();seeds.forEach(s=>s.fill(0));}finally{if(fixture)await closeDisposable(fixture,{drop:true});}}
 }
}
main().catch(e=>{console.error('Canonical student React fixture failed at '+stage+' ('+(typeof e?.name==='string'&&/^[A-Za-z]+$/.test(e.name)?e.name:'Error')+')');process.exitCode=1;});
