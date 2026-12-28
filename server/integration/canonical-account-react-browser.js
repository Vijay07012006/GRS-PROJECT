'use strict';
// Real compiled nonowner account React UI + v7 governed canonical HTTP + owned
// disposable Mongo. No real providers, mail/data or runtime UI route.
const {chromium}=require('playwright'),assert=require('node:assert/strict'),http=require('node:http'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),{pathToFileURL}=require('node:url'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const fixtureRoot=path.join(__dirname,'fixtures','canon-account-react'),clientRoot=path.resolve(__dirname,'../../client');
async function buildAssets(){
 const outDir=await fs.mkdtemp(path.join(os.tmpdir(),'grs-account-react-'));
 try{
  const {build}=await import(pathToFileURL(require.resolve('vite',{paths:[clientRoot]})).href),{default:react}=await import(pathToFileURL(require.resolve('@vitejs/plugin-react',{paths:[clientRoot]})).href);
  await build({root:fixtureRoot,configFile:false,base:'/canon-account/',publicDir:false,plugins:[react()],logLevel:'silent',resolve:{alias:{react:path.join(clientRoot,'node_modules/react'),'react-dom':path.join(clientRoot,'node_modules/react-dom'),'qrcode-generator':path.join(clientRoot,'node_modules/qrcode-generator')}},build:{outDir,emptyOutDir:false,assetsInlineLimit:0,sourcemap:false}});
  const html=await fs.readFile(path.join(outDir,'index.html'));assert(html.length<100000);
  const assets=new Map(),dir=path.join(outDir,'assets');
  assets.set('/canon-account/',{type:'text/html; charset=utf-8',bytes:html});
  for(const entry of await fs.readdir(dir,{withFileTypes:true})){
   assert(entry.isFile()&&/^[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(js|css)$/.test(entry.name));const bytes=await fs.readFile(path.join(dir,entry.name));assert(bytes.length>0&&bytes.length<5*1024*1024);
   assets.set('/canon-account/assets/'+entry.name,{type:entry.name.endsWith('.css')?'text/css; charset=utf-8':'application/javascript; charset=utf-8',bytes});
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
  const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2||Array.from(document.querySelectorAll('button,input,select,svg')).some(el=>{const b=el.getBoundingClientRect();return b.width>0&&b.height>0&&(b.left< -2||b.right>innerWidth+2);}));
  assert.equal(overflow,false,'Approved account fixture viewport reflow');viewportChecks++;
 }
 if(old)await page.setViewportSize(old);
}
async function actualResponse(page,path,button){
 const [response]=await Promise.all([page.waitForResponse(r=>new URL(r.url()).pathname===path&&r.request().method()==='POST'),button.click()]);
 assert.equal(response.headers()['cache-control'],'no-store');return response;
}
async function focus(page,text){await wait(page.getByText(text,{exact:false}));await page.waitForFunction(()=>document.activeElement?.classList.contains('grs-canonical-receipt')===true);}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'&&process.env.GRS_ISOLATED_BROWSER_TEST!=='true')throw Error('Explicit isolated browser test required');
 const compileOnly=process.argv.includes('--compile-only');if(compileOnly&&process.env.GITHUB_ACTIONS==='true')throw Error('Actual CI browser may not be skipped');
 const assets=await buildAssets();if(compileOnly){console.log('CANONICAL_ACCOUNT_REACT_COMPILE_OK ('+assets.size+' exact assets)');return;}
 const mongoose=require('mongoose'),{openDisposable,closeDisposable}=require('../identity/production-migration-disposable'),{migrate}=require('../identity/production-identity-migration'),{createCanonicalPilotAuth}=require('../identity/production-auth-core'),{createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
 const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof'),{provisioningPayload,createProvisioningCapture,TTL}=require('../identity/production-account-provisioning'),{createMembershipCapture}=require('../identity/production-memberships'),{registerFixtureSchool}=require('./canonical-registry-fixture'),{totp}=require('../identity/mfa-crypto');
 const oid=()=>String(new mongoose.Types.ObjectId());let fixture,core,server,browser;const contexts=[],seeds=[];
 try{
  stage='owned registry and replica';fixture=await openDisposable();const {connection,marker,db}=fixture;await migrate(connection,marker);
  let app,origin;server=http.createServer((req,res)=>{
   const asset=req.method==='GET'?assets.get(req.url):null;
   if(asset){
    if(!origin||req.headers.host!==new URL(origin).host||!['127.0.0.1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress)||['forwarded','x-forwarded-host','x-forwarded-for','x-forwarded-proto','x-forwarded-port','x-real-ip'].some(k=>req.headers[k])||req.headers.origin!==undefined&&req.headers.origin!==origin||req.headers['sec-fetch-site']!==undefined&&!['none','same-origin'].includes(req.headers['sec-fetch-site'])){res.writeHead(403,{'Cache-Control':'no-store'});res.end();return;}
    res.writeHead(200,{'Content-Type':asset.type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});res.end(asset.bytes);return;
   }
   if(!app){res.writeHead(503,{'Cache-Control':'no-store'});res.end();return;}app(req,res);
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});origin='http://localhost:'+server.address().port;
  let now=Date.now();const institutionId=oid(),departmentId=oid(),platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),registrar=generateKeyPairSync('ed25519'),records=generateKeyPairSync('ed25519'),provisionCodes=new Map(),membershipCodes=new Map();
  core=await createCanonicalPilotAuth({connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,provisioningMaterial:randomBytes(32),provisioningDelivery:createProvisioningCapture(m=>{provisionCodes.set(m.email,m.otp);return true;}),membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(m=>{membershipCodes.set(m.purpose+':'+m.email,m.otp);return true;}),clock:()=>now});
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,provisioning:registrar.publicKey,eligibility:records.publicKey,departmentIds:[departmentId],now});app=createCanonicalPilotHttp({core,origin});
  const pair=(authority,payload,encode)=>({payload,signature:sign(null,encode(payload),authority.privateKey).toString('base64url')});
  const ownerEmail='react-account-owner@example.invalid',ownerSetup=await core.prepareOwner({institutionId,email:ownerEmail}),ownerSeed=seedFromBase32(ownerSetup.setupKey);seeds.push(ownerSeed);
  const ownerFields={institutionId,email:ownerEmail,ceremonyId:ownerSetup.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  await core.bootstrapOwner(ownerSetup.handle,{approval:pair(school,{...ownerFields,purpose:'institution-owner-approval'},proofPayload),possession:pair(mail,{...ownerFields,purpose:'mailbox-owner-possession'},proofPayload),password:randomBytes(24).toString('base64url'),authenticatorCode:totp(ownerSeed,Math.floor(now/30000))});
  const fresh=seed=>{now+=30000;return totp(seed,Math.floor(now/30000));};
  const approval=(email,purpose,authority=registrar)=>pair(authority,{purpose,institutionId,email,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL},provisioningPayload);
  const executablePath=process.env.GITHUB_ACTIONS!=='true'?process.env.GRS_LOCAL_BROWSER_EXECUTABLE:undefined;browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{})});let external=0,errors=0;
  async function newPage(){
   const context=await browser.newContext({viewport:{width:390,height:900}});contexts.push(context);await context.route(url=>url.origin!==origin,route=>{external++;return route.abort();});
   const page=await context.newPage();page.on('pageerror',()=>errors++);const response=await page.goto(origin+'/canon-account/');
   assert.equal(response.status(),200);assert.equal(response.headers()['cache-control'],'no-store');assert.match(response.headers()['content-security-policy'],/script-src 'self'/);
   await wait(page.getByRole('form',{name:'Submit signed account approval'}));return {page,context};
  }
  const base='/api/pilot/account';
  async function prepare(page,signed){
   const form=page.getByRole('form',{name:'Submit signed account approval'});await wait(form);const input=form.getByLabel('Signed school account approval (private)');assert.equal(await input.getAttribute('type'),'password');await input.fill(JSON.stringify(signed));return actualResponse(page,base+'/prepare',form.getByRole('button',{name:'Request mailbox verification code'}));
  }
  async function verify(page,code){
   const form=page.getByRole('form',{name:'Verify setup mailbox'});await wait(form);const input=form.getByLabel('Mailbox verification code');assert.equal(await input.getAttribute('type'),'password');await input.fill(code);return actualResponse(page,base+'/verify',form.getByRole('button',{name:'Verify mailbox code'}));
  }
  const getApi=(page,path)=>page.evaluate(async endpoint=> (await fetch('/api/pilot/'+endpoint,{credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'X-GRS-Pilot':'1'}})).status,path);
  async function assertCeremony(context,present){
   const cookies=await context.cookies(),handle=cookies.find(c=>c.name===COOKIE.account),csrf=cookies.find(c=>c.name===COOKIE.accountCsrf);
   if(present){assert(handle?.httpOnly&&handle.secure&&handle.sameSite==='Strict');assert(csrf&&!csrf.httpOnly&&csrf.secure&&csrf.sameSite==='Strict');}
   else assert(!handle&&!csrf);
  }
  async function verifiedSeed(ui,code,visual=true){
   const response=await verify(ui.page,code);assert.equal(response.status(),200);const value=await response.json();assert.equal(value.state,'verified');assert(/^[A-Z2-7]{32}$/.test(value.setupKey));let seed=seedFromBase32(value.setupKey);seeds.push(seed);
   await focus(ui.page,'Mailbox ownership confirmed.');assert.equal(await ui.page.locator('svg[aria-label="Private authenticator enrollment QR code"]').count(),0);assert.equal(await ui.page.getByLabel('Private authenticator setup key').count(),0);
   if(visual){await matrix(ui.page);await ui.page.getByRole('button',{name:'Show QR code',exact:true}).click();await wait(ui.page.locator('svg[aria-label="Private authenticator enrollment QR code"]'));assert.equal(await ui.page.evaluate(()=>document.body.outerHTML.includes('otpauth://')),false);assert.equal(await ui.page.getByLabel('Private authenticator setup key').count(),0);await matrix(ui.page);
    await ui.page.getByRole('button',{name:'Show setup key',exact:true}).click();assert.equal(await ui.page.locator('svg[aria-label="Private authenticator enrollment QR code"]').count(),0);assert(await ui.page.getByLabel('Private authenticator setup key').inputValue()===value.setupKey);await ui.page.getByRole('button',{name:'Hide setup key',exact:true}).click();}
   return seed;
  }
  async function complete(ui,seed,purpose,visual=true){
   const form=ui.page.getByRole('form',{name:'Complete approved account setup'}),password=randomBytes(24).toString('base64url');
   if(visual){await fill(form,{password,confirmation:randomBytes(24).toString('base64url'),authenticatorCode:totp(seed,Math.floor(now/30000))});await form.getByRole('button',{name:'Create approved account'}).click();await wait(ui.page.getByRole('alert'));await clearProof(form);}
   await fill(form,{password,confirmation:password,authenticatorCode:totp(seed,Math.floor(now/30000))});
   if(visual)await ui.page.getByRole('button',{name:'Show QR code',exact:true}).click();
   const response=await actualResponse(ui.page,base+'/complete',form.getByRole('button',{name:'Create approved account'}));assert.equal(response.status(),201);const result=await response.json();
   assert.equal(result.status,'created');assert.equal(result.purpose,purpose);assert.equal(result.institutionId,institutionId);
   for(const field of ['role','membership','enrollment','session','setupKey','email'])assert.equal(Object.hasOwn(result,field),false);
   await focus(ui.page,'The server confirmed your global account was created.');assert.equal(await ui.page.locator('svg[aria-label="Private authenticator enrollment QR code"],input[type=password]').count(),0);await assertCeremony(ui.context,false);assert.equal((await ui.context.cookies()).some(c=>c.name===COOKIE.session),false);
   if(visual)await matrix(ui.page);
   return {identityId:result.identityId,password,seed};
  }
  async function separateSignIn(ui,actor,email){
   await ui.page.getByRole('button',{name:'Go to separate sign-in'}).click();const form=ui.page.getByRole('form',{name:'Separate approved account sign-in'});await wait(form);
   await fill(form,{email,password:actor.password,authenticatorCode:fresh(actor.seed)});const response=await actualResponse(ui.page,'/api/pilot/login',form.getByRole('button',{name:'Sign in',exact:true}));assert.equal(response.status(),200);await wait(ui.page.getByRole('heading',{name:'Authenticated global account'}));
   const cookies=await ui.context.cookies();assert(cookies.some(c=>c.name===COOKIE.session&&c.httpOnly&&c.secure&&c.sameSite==='Strict'));assert.equal(await getApi(ui.page,'session'),200);
  }
  stage='wrong school signer denied; no delivery/setup cookie';const studentUi=await newPage();await matrix(studentUi.page);
  const studentEmail='react-approved-student@example.invalid',staffEmail='react-approved-staff@example.invalid';
  const unauthorized=await prepare(studentUi.page,approval(studentEmail,'student-account',school));assert.equal(unauthorized.status(),401);await focus(studentUi.page,'The server outcome could not be confirmed.');assert.equal(provisionCodes.has(studentEmail),false);await assertCeremony(studentUi.context,false);
  await studentUi.page.reload();await wait(studentUi.page.getByRole('form',{name:'Submit signed account approval'}));
  stage='actual approved student mailbox start and CSRF';const signedStudent=approval(studentEmail,'student-account'),begun=await prepare(studentUi.page,signedStudent);assert.equal(begun.status(),201);assert.deepEqual(Object.keys(await begun.json()).sort(),['expiresAt','state']);await focus(studentUi.page,'The controlled mailbox request was accepted.');await assertCeremony(studentUi.context,true);await matrix(studentUi.page);
  const code=provisionCodes.get(studentEmail);assert(/^\d{6}$/.test(code));const denied=await studentUi.page.evaluate(async()=> (await fetch('/api/pilot/account/verify',{method:'POST',credentials:'same-origin',headers:{'X-GRS-Pilot':'1','Content-Type':'application/json'},body:JSON.stringify({code:'000000'})})).status);assert.equal(denied,403);
  stage='bounded wrong then correct mailbox proof and local QR';const wrong=await verify(studentUi.page,code==='000000'?'111111':'000000');assert.equal(wrong.status(),200);assert.equal((await wrong.json()).state,'awaiting_code');await wait(studentUi.page.getByText('Attempts remaining: 4',{exact:true}));await clearProof(studentUi.page.getByRole('form',{name:'Verify setup mailbox'}));await matrix(studentUi.page);
  const studentSeed=await verifiedSeed(studentUi,code,true);
  stage='account creation has no role or session';const student=await complete(studentUi,studentSeed,'student-account',true);assert.equal(await db.collection('pilot_memberships').countDocuments(),0);assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);
  assert(await db.collection('pilot_accounts').findOne({_id:new mongoose.Types.ObjectId(student.identityId),disabled:false}));assert.equal(await getApi(studentUi.page,'session'),403);
  await separateSignIn(studentUi,student,studentEmail);assert.equal(await getApi(studentUi.page,'memberships/context/'+institutionId+'/student'),401);assert.equal(await getApi(studentUi.page,'memberships/context/'+institutionId+'/staff'),401);
  stage='actual student enrollment UI is separate';await studentUi.page.getByRole('button',{name:'Open student enrollment workflow'}).click();const scope=studentUi.page.getByRole('form',{name:'Select approved school scope'});await wait(scope);await fill(scope,{institutionId,departmentId});await scope.getByRole('button',{name:'Continue to selected scope'}).click();
  const application=studentUi.page.getByRole('form',{name:'Start enrollment mailbox proof'});await wait(application);await fill(application,{currentPassword:student.password,authenticatorCode:fresh(student.seed)});const applicationResponse=await actualResponse(studentUi.page,'/api/pilot/memberships/student/begin',application.getByRole('button',{name:'Request mailbox code'}));assert.equal(applicationResponse.status(),200);assert.equal((await applicationResponse.json()).state,'awaiting_code');await wait(studentUi.page.getByText('The controlled delivery request was accepted.',{exact:false}));assert.equal(typeof membershipCodes.get('student-email-verification:'+studentEmail),'string');assert.equal(await db.collection('pilot_enrollments').countDocuments(),0);await matrix(studentUi.page);
  stage='independent staff account creation and separate sign-in';const staffUi=await newPage(),staffStart=await prepare(staffUi.page,approval(staffEmail,'staff-account'));assert.equal(staffStart.status(),201);await focus(staffUi.page,'The controlled mailbox request was accepted.');const staffSeed=await verifiedSeed(staffUi,provisionCodes.get(staffEmail),false);const staff=await complete(staffUi,staffSeed,'staff-account',false);await separateSignIn(staffUi,staff,staffEmail);
  assert.equal(await getApi(staffUi.page,'memberships/context/'+institutionId+'/staff'),401);assert.equal(await getApi(staffUi.page,'memberships/context/'+institutionId+'/student'),401);assert.equal(await db.collection('pilot_memberships').countDocuments(),0);
  stage='reload cannot recover opaque ceremony; explicit revoke and replay refusal';const revokeUi=await newPage(),revokeEmail='react-approved-revoke@example.invalid',signedRevoke=approval(revokeEmail,'student-account');
  const revokeStart=await prepare(revokeUi.page,signedRevoke);assert.equal(revokeStart.status(),201);await focus(revokeUi.page,'The controlled mailbox request was accepted.');await assertCeremony(revokeUi.context,true);
  await revokeUi.page.reload();await focus(revokeUi.page,'An existing setup session cannot be safely resumed');assert.equal(await revokeUi.page.getByRole('form',{name:'Submit signed account approval'}).count(),0);await matrix(revokeUi.page);
  const revoked=await actualResponse(revokeUi.page,base+'/revoke',revokeUi.page.getByRole('button',{name:'Revoke private setup'}));assert.equal(revoked.status(),200);assert.equal((await revoked.json()).status,'revoked');await focus(revokeUi.page,'The server confirmed that the setup was revoked.');await assertCeremony(revokeUi.context,false);
  await revokeUi.page.reload();await wait(revokeUi.page.getByRole('form',{name:'Submit signed account approval'}));const replay=await prepare(revokeUi.page,signedRevoke);assert.equal(replay.status(),401);assert.equal(await db.collection('pilot_accounts').countDocuments({canonicalEmail:revokeEmail}),0);
  stage='server expiry denies proof and no account';const expiredUi=await newPage(),expiredEmail='react-approved-expired@example.invalid',expiredStart=await prepare(expiredUi.page,approval(expiredEmail,'student-account'));assert.equal(expiredStart.status(),201);await focus(expiredUi.page,'The controlled mailbox request was accepted.');now+=TTL+1;
  const expired=await verify(expiredUi.page,provisionCodes.get(expiredEmail));assert.equal(expired.status(),401);await focus(expiredUi.page,'The server outcome could not be confirmed.');assert.equal(await expiredUi.page.getByRole('form',{name:'Complete approved account setup'}).count(),0);assert.equal(await db.collection('pilot_accounts').countDocuments({canonicalEmail:expiredEmail}),0);
  stage='no private storage and independent sign-out';for(const ui of [studentUi,staffUi,revokeUi,expiredUi]){
   assert.equal(await ui.page.evaluate(names=>document.cookie.split(';').some(part=>names.includes(part.trim().split('=')[0])),[COOKIE.account,COOKIE.session]),false);assert.equal(await ui.page.evaluate(()=>localStorage.length+sessionStorage.length),0);
   for(const secret of [signedStudent.signature,student.password,staff.password])assert.equal(await ui.page.getByText(secret,{exact:false}).count(),0);
  }
  await staffUi.page.getByRole('button',{name:'Sign out',exact:true}).click();await wait(staffUi.page.getByRole('form',{name:'Separate approved account sign-in'}));assert.equal((await staffUi.context.cookies()).some(c=>c.name===COOKIE.session),false);assert.equal(await getApi(studentUi.page,'session'),200);
  assert.equal(external,0);assert.equal(errors,0);
  console.log('CANONICAL_ACCOUNT_REACT_BROWSER_OK ('+viewportChecks+' viewport states)');
 }finally{
  try{for(const context of contexts)await context.close();await browser?.close();}
  finally{try{if(server){server.closeAllConnections();await new Promise(resolve=>server.close(()=>resolve()));}core?.dispose();seeds.forEach(s=>s.fill(0));}finally{if(fixture)await closeDisposable(fixture,{drop:true});}}
 }
}
main().catch(e=>{console.error('Canonical account React fixture failed at '+stage+' ('+(typeof e?.name==='string'&&/^[A-Za-z]+$/.test(e.name)?e.name:'Error')+')');process.exitCode=1;});
