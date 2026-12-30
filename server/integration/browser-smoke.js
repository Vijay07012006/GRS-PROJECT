// CI-only, disposable loopback fixture. No external sites, real credentials,
// production records, screenshots of MFA or persistent browser sessions.
const {chromium}=require('playwright'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),{spawn}=require('node:child_process'),fs=require('node:fs/promises'),path=require('node:path'),express=require('express');
const userPass=()=>randomBytes(32).toString('hex');
const protectedOrigin='http://127.0.0.1:43198',staticOrigin='http://127.0.0.1:43199';
let stage='startup',fixture,staticServer,browser;
function startFixture(pass,mfa=false){
 return new Promise((resolve,reject)=>{
  fixture=spawn(process.execPath,[path.join(__dirname,'fixture-server.js')],{env:{...process.env,GRS_FIXTURE_PASSWORD:pass,GRS_FIXTURE_MFA:String(mfa)},stdio:['ignore','pipe','pipe']});
  const timer=setTimeout(()=>reject(Error('Fixture readiness timeout')),45000);let output='';
  fixture.stdout.on('data',chunk=>{output=(output+chunk.toString()).slice(-300);if(output.includes('ISOLATED_UI_FIXTURE_READY')){clearTimeout(timer);resolve();}});
  fixture.stderr.on('data',()=>{});fixture.once('exit',()=>{clearTimeout(timer);reject(Error('Fixture exited'));});
 });
}
async function stopFixture(){if(fixture){const old=fixture;fixture=null;await new Promise((resolve,reject)=>{if(old.exitCode!==null)return resolve();const timer=setTimeout(()=>reject(Error('Fixture shutdown timeout')),15000);old.once('exit',()=>{clearTimeout(timer);resolve();});old.kill('SIGTERM');});}}
const waitVisible=locator=>locator.waitFor({state:'visible',timeout:15000});
const assertNoOverflow=async page=>{const widths=await page.evaluate(()=>({doc:document.documentElement.scrollWidth,viewport:window.innerWidth}));assert(widths.doc<=widths.viewport+2,'horizontal overflow '+widths.doc+'/'+widths.viewport);};
// Explicit reflow matrix: narrow phone through ultrawide laptop. Check actual
// grid/form control geometry, never hide horizontal overflow or log field data.
const responsiveWidths=[320,390,600,768,1024,1280,1920];
async function assertResponsive(page){
 const old=page.viewportSize();
 for(const width of responsiveWidths){
  await page.setViewportSize({width,height:844});
  await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  await assertNoOverflow(page);
  const outside=await page.locator('.grs-workspace button,.grs-workspace input:not([type=hidden]),.grs-workspace select,.grs-workspace textarea,.grs-landing a,.auth-shell input:not([type=hidden]),.auth-shell button').evaluateAll(nodes=>nodes.filter(el=>{const r=el.getBoundingClientRect();return r.width>0&&r.height>0&&(r.left<-2||r.right>innerWidth+2||r.width>innerWidth);}).length);
  assert.equal(outside,0,'Visible controls must remain within horizontal viewport');
 }
 if(old)await page.setViewportSize(old);
}
async function assertConsentAlignment(page){
 for(const width of responsiveWidths){
  await page.setViewportSize({width,height:844});
  const geometry=await page.locator('.grs-check-option').evaluate(label=>{
   const input=label.querySelector('input[type=checkbox]'),span=label.querySelector('span'),a=label.getBoundingClientRect(),b=input.getBoundingClientRect(),c=span.getBoundingClientRect();
   return {labelWidth:a.width,inputWidth:b.width,inputHeight:b.height,labelHeight:a.height,deltaX:c.left-b.right,deltaY:Math.abs(c.top-b.top)};
  });
  assert(geometry.inputWidth>=16&&geometry.inputWidth<=24&&geometry.inputHeight>=16&&geometry.inputHeight<=24,'Native consent checkbox size');
  assert(geometry.deltaX>=4&&geometry.deltaX<=20&&geometry.deltaY<=6&&geometry.labelHeight>=44,'Consent text must sit beside its checkbox and offer a usable target');
  await assertNoOverflow(page);
 }
 await page.setViewportSize({width:390,height:844});
}

async function publicChecks(){
 stage='public static artifact inspection';
 const assetDir=path.join(__dirname,'../../client/dist-demo/assets'),js=(await fs.readdir(assetDir)).filter(name=>name.endsWith('.js'));assert(js.length>0);
 for(const name of js){const code=await fs.readFile(path.join(assetDir,name),'utf8');for(const marker of ['/api/v2/','/api/auth/session','/api/student/login','/api/admin/login','/student-recovery/reset'])assert(!code.includes(marker),'Protected API marker in static bundle');}
 stage='public static host';
 const app=express();app.disable('x-powered-by');app.use(express.static(path.join(__dirname,'../../client/dist-demo'),{dotfiles:'ignore'}));app.use((_q,r)=>r.sendStatus(404));
 staticServer=app.listen(43199,'127.0.0.1');await new Promise(resolve=>staticServer.once('listening',resolve));
 assert.equal((await fetch(staticOrigin+'/api/v2/context')).status,404);
 const context=await browser.newContext({viewport:{width:390,height:844}});const page=await context.newPage();
 let apiRequests=0,externalRequests=0,errors=0;page.on('request',r=>{const url=new URL(r.url());if(['http:','https:'].includes(url.protocol)&&url.origin!==staticOrigin)externalRequests++;if(url.pathname.startsWith('/api'))apiRequests++;});page.on('pageerror',()=>errors++);
 try{
  await page.goto(staticOrigin);await waitVisible(page.getByRole('link',{name:/Explore interactive demo/}));assert.equal(await page.getByRole('link',{name:/sign in/i}).count(),0);await assertResponsive(page);
  await page.getByRole('link',{name:/Explore interactive demo/}).click();await waitVisible(page.getByRole('heading',{name:'Grievance operations'}));
  await page.getByRole('link',{name:'Skip to case workspace'}).focus();await page.keyboard.press('Enter');assert(await page.getByRole('heading',{name:'Grievance operations'}).evaluate(e=>document.activeElement===e));
  const role=page.getByLabel('Explore a role');const entries=[['Student',3],['Triage',2],['Resolver',3],['Supervisor',5],['Auditor',5],['InstitutionAdmin',0]];
  for(const [name,count] of entries){
   stage='public fictional '+name+' role selection';await role.selectOption(name);stage='public fictional '+name+' role rows';
   if(count>0){await waitVisible(page.locator('.grs-list button').first());assert.equal(await page.locator('.grs-list button').count(),count);await page.locator('.grs-list button').first().click();await waitVisible(page.locator('.grs-detail h2'));if(name==='Auditor'){assert.equal(await page.getByText('Audit evidence',{exact:true}).count(),1);assert.equal(await page.locator('.grs-description').count(),0);}}
   else {await waitVisible(page.getByRole('heading',{name:'Institution settings',exact:true}).first());assert.equal(await page.locator('.grs-list button').count(),0);}
   stage='public fictional '+name+' responsive layout';await assertResponsive(page);
  }
  stage='public fictional student role reselect';await role.selectOption('Student');
  stage='public fictional create form open';await page.getByRole('button',{name:'+ New grievance',exact:true}).click();
  const form=page.locator('section.grs-create form');await waitVisible(form);
  stage='public fictional subject input';await form.getByRole('textbox',{name:'Subject',exact:true}).fill('Fictional browser test');
  stage='public fictional details input';await form.getByRole('textbox',{name:/^Details/}).fill('Synthetic example');
  stage='public fictional case submit';await form.getByRole('button',{name:'Submit case',exact:true}).click();
  stage='public fictional case appears';await waitVisible(page.locator('.grs-list').getByRole('button',{name:/Fictional browser test/}));
  stage='public fictional reset search filter';
  await page.getByRole('textbox',{name:'Search loaded cases'}).fill('Fictional browser test');
  stage='public fictional reset status filter';await page.getByRole('combobox',{name:'Status',exact:true}).selectOption('submitted');
  stage='public fictional reset draft setup';await page.getByRole('button',{name:'+ New grievance',exact:true}).click();
  await page.getByRole('textbox',{name:'Subject',exact:true}).fill('Unsaved fictional draft');
  stage='public fictional reset restore';await page.getByRole('button',{name:'Reset fictional data'}).click();
  await page.getByRole('button',{name:/Fictional browser test/}).waitFor({state:'detached'});
  assert.equal(await page.getByRole('textbox',{name:'Search loaded cases'}).inputValue(),'');
  assert.equal(await page.getByRole('combobox',{name:'Status',exact:true}).inputValue(),'all');
  assert.equal(await page.locator('.grs-create').count(),0);
  assert.equal(await page.locator('.grs-list button').count(),3);
  await assertResponsive(page);
  stage='public fictional navigation and network isolation';assert.equal(await page.getByRole('link',{name:/Open protected (?:pilot|workspace)|Sign in/i}).count(),0);assert.equal(await page.getByRole('button',{name:'Account & security'}).count(),0);
  assert.equal(apiRequests,0);assert.equal(externalRequests,0);assert.equal(errors,0);
 }finally{await context.close();}
}
// Use a native browser form, not handcrafted Origin headers. Helmet's default
// no-referrer used to turn this navigation POST Origin into null. The gate
// page alone now uses same-origin referrer policy while still refusing null.
async function stagingGateBrowserChecks(){
 stage='staging gate native browser form';
 const helmet=require('helmet'),{stagingAccess,COOKIE}=require('../middleware/stagingAccess'),Bucket=require('../model/RateLimitBucket');
 const prevIndexes=Bucket.collection.indexes,prevUpdate=Bucket.collection.findOneAndUpdate;
 const key=randomBytes(32).toString('hex'),secret=randomBytes(32).toString('hex');
 Bucket.collection.indexes=async()=>[{key:{keyHash:1,windowStart:1},unique:true},{key:{expiresAt:1},expireAfterSeconds:0}];
 Bucket.collection.findOneAndUpdate=async()=>({hits:1});
 const app=express();app.use(helmet());let seenOrigin,server;
 app.use((req,_res,next)=>{if(req.method==='POST'&&req.path==='/staging-access')seenOrigin=req.get('origin');next();});
 try{
  server=app.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));const origin='http://127.0.0.1:'+server.address().port;
  app.use(stagingAccess({FRONTEND_URL:origin,GRS_STAGING_ACCESS_KEY:key,JWT_SECRET:secret}));
  app.get('/',(_req,res)=>res.send('<h1>Protected fixture</h1>'));
  for(const width of [390,1280]){
   const context=await browser.newContext({viewport:{width,height:844}});const page=await context.newPage();
   try{
    const response=await page.goto(origin);assert.equal(response.status(),200);assert.equal(response.headers()['referrer-policy'],'same-origin');
    assert.equal(await page.getByRole('heading',{name:'Welcome to GRS.'}).count(),1);
    await assertNoOverflow(page);assert.equal(await page.locator('body').evaluate(e=>getComputedStyle(e).backgroundColor),'rgb(241, 246, 243)');
    await page.getByLabel('Private staging access key').fill(randomBytes(32).toString('hex'));
    const [wrong]=await Promise.all([page.waitForResponse(r=>r.request().method()==='POST'),page.getByRole('button',{name:'Continue to GRS'}).click()]);
    assert.equal(wrong.status(),401);assert.equal(seenOrigin,origin);await waitVisible(page.getByRole('alert'));assert.equal((await context.cookies()).some(c=>c.name===COOKIE),false);
    await page.getByLabel('Private staging access key').fill(key);
    const [accepted]=await Promise.all([page.waitForResponse(r=>r.request().method()==='POST'),page.getByRole('button',{name:'Continue to GRS'}).click()]);
    assert.equal(accepted.status(),303);assert.equal(seenOrigin,origin);await page.waitForURL(origin+'/');await waitVisible(page.getByRole('heading',{name:'Protected fixture'}));
    assert((await context.cookies()).some(c=>c.name===COOKIE&&c.httpOnly&&c.secure&&c.sameSite==='Strict'));assert.equal(await page.evaluate(name=>document.cookie.includes(name),COOKIE),false);
   }finally{await context.close();}
  }
  console.log('Staging native browser POST, denial states, secure cookie and two viewport checks passed.');
 }finally{if(server)await new Promise(r=>server.close(r));Bucket.collection.indexes=prevIndexes;Bucket.collection.findOneAndUpdate=prevUpdate;}
}
async function protectedChecks(pass){
 stage='protected fixture startup';await startFixture(pass);
 const roles=[['student','Student'],['triage','Triage'],['resolver','Resolver'],['supervisor','Supervisor'],['auditor','Auditor'],['institution-admin','InstitutionAdmin']];
 for(const [account,role] of roles){
  stage='protected sign-in '+role;
  const context=await browser.newContext({viewport:{width:390,height:844},acceptDownloads:true}),page=await context.newPage();let errors=0;page.on('pageerror',()=>errors++);
  try{
   const student=role==='Student';await page.goto(protectedOrigin+(student?'/login':'/admin-login'));
   await page.getByPlaceholder(student?'Enter your email':'Enter Email',{exact:true}).fill('fixture-'+account+'@example.invalid');
   await page.getByPlaceholder(student?'Enter your password':'Enter password',{exact:true}).fill(pass);
   await page.getByRole('button',{name:student?'Sign In to Portal':'Admin Login',exact:true}).click();
   await page.waitForURL('**/workflow');await waitVisible(page.getByLabel('Verified institution'));await page.getByLabel('Verified institution').locator('option:checked').filter({hasText:'Fictional North Campus'}).waitFor({state:'attached',timeout:15000});assert.match(await page.getByLabel('Verified institution').locator('option:checked').innerText(),/Fictional North Campus/);
   await waitVisible(page.getByText('Staging environment',{exact:true}));await assertResponsive(page);assert.equal(await page.getByRole('link',{name:/Explore public demo/i}).count(),0);assert.equal(await page.getByText('Authenticated pilot',{exact:true}).count(),0);assert.equal(await page.getByText('PRIVATE PILOT',{exact:true}).count(),0);
   const cookies=await context.cookies();assert(cookies.some(c=>c.name==='grs_dev_session'&&c.httpOnly&&c.sameSite==='Strict'));assert.equal(await page.evaluate(()=>document.cookie.includes('grs_dev_session')),false);
   if(role==='InstitutionAdmin'){
    await waitVisible(page.getByRole('heading',{name:'Institution administration'}));assert.equal(await page.locator('.grs-register').count(),0);assert.equal(await page.locator('[aria-label="Cases"] button').count(),0);assert.equal(await page.getByText('Study area Wi-Fi connection',{exact:true}).count(),0);await page.getByRole('button',{name:'SLA policy'}).click();await waitVisible(page.getByRole('heading',{name:'Resolution targets'}));
    // Controlled email-test panel UI contract, mock-only; no provider request.
    stage='controlled email delivery panel mock';let testState='ready',sent=0,verified=0;const otp=String(require('node:crypto').randomInt(0,1000000)).padStart(6,'0');
    await page.route('**/api/v2/institutions/*/administration/email-test**',async route=>{
     const path=new URL(route.request().url()).pathname;
     if(path.endsWith('/start')){const body=route.request().postDataJSON();assert.deepEqual(Object.keys(body).sort(),['authenticatorCode','confirm','currentPassword']);assert.equal(body.confirm,true);assert.equal(body.currentPassword,pass);sent++;testState='awaiting_code';}
     if(path.endsWith('/verify')){assert.deepEqual(route.request().postDataJSON(),{code:otp});verified++;testState='verified';}
     await route.fulfill({json:{state:testState,...(testState==='awaiting_code'?{expiresAt:Date.now()+600000,attemptsRemaining:5}:{})}});
    });
    await page.getByRole('button',{name:'Staff memberships'}).click();await waitVisible(page.getByRole('heading',{name:'Email delivery verification'}));await assertConsentAlignment(page);
    await page.getByLabel('Current account password',{exact:true}).fill(pass);await page.getByLabel('Fresh authenticator code',{exact:true}).fill('000000');
    assert.equal(await page.getByRole('button',{name:'Send test code',exact:true}).isEnabled(),false);
    await page.getByLabel('Send one real test email to the configured private mailbox.').check();await page.getByRole('button',{name:'Send test code',exact:true}).click();await waitVisible(page.getByLabel('Email verification code'));
    await page.getByLabel('Email verification code').fill(otp);await page.getByRole('button',{name:'Verify email code'}).click();await waitVisible(page.getByText('Email ownership confirmed for this staging test. No enrollment or login permission changed.'));assert.equal(sent,1);assert.equal(verified,1);
    await assertNoOverflow(page);

   }else{
    await waitVisible(page.locator('.grs-list button').first());
    const expected=role==='Triage'||role==='Resolver'?1:2;assert.equal(await page.locator('.grs-list button').count(),expected);
    if(role==='Auditor'){assert.equal(await page.getByText('Study area Wi-Fi connection',{exact:true}).count(),0);await page.locator('.grs-list button').first().click();await waitVisible(page.getByRole('heading',{name:'Audit evidence'}));assert.equal(await page.locator('.grs-description').count(),0);}
    if(role==='Resolver')assert.equal(await page.getByRole('button',{name:/Study area Wi-Fi connection/}).count(),0);
    if(role==='Triage')assert.equal(await page.getByRole('button',{name:/Projector image quality/}).count(),0);
    stage='protected report '+role;
    await page.getByRole('button',{name:'View scoped report'}).click();await waitVisible(page.getByRole('heading',{name:'Case activity snapshot'}));await waitVisible(page.locator('.grs-report-bars'));assert.equal(await page.locator('.grs-report-overview .grs-metric strong').first().innerText(),String(expected));
    if(role==='Auditor')assert.equal(await page.getByText('SLA unknown',{exact:true}).count(),0);
    await page.getByRole('button',{name:'Hide scoped report'}).click();
    if(student){
     stage='protected student evidence upload and download';await page.getByRole('button',{name:/Study area Wi-Fi connection/}).click();await waitVisible(page.getByRole('heading',{name:/Private case evidence/}));
     await page.getByLabel('Attach a fictional text file').setInputFiles({name:'fictional-note.txt',mimeType:'text/plain',buffer:Buffer.from('Synthetic browser evidence only')});
     await page.getByRole('button',{name:'Attach evidence',exact:true}).click();const link=page.getByRole('link',{name:'fictional-note.txt'});await waitVisible(link);
     const [download]=await Promise.all([page.waitForEvent('download'),link.click()]);assert.equal(download.suggestedFilename(),'fictional-note.txt');assert.equal(await fs.readFile(await download.path(),'utf8'),'Synthetic browser evidence only');
    }
   }
   stage='protected account preferences '+role;
   await page.getByRole('button',{name:'Account & security',exact:true}).click();
   await waitVisible(page.getByRole('heading',{name:'Profile details',exact:true}));
   await waitVisible(page.getByText('fixture-'+account+'@example.invalid',{exact:true}));
   await waitVisible(page.getByRole('heading',{name:'Appearance',exact:true}));
   await waitVisible(page.getByRole('heading',{name:'Security activity',exact:true}));
   await waitVisible(page.getByText(/Password changes require an enrolled, verified authenticator/));
   assert.equal(await page.locator('#grs-current-password').count(),0);
   await page.locator('input[name="grs-theme"][value="dark"]').check();
   await page.locator('.grs-workspace[data-theme="dark"]').waitFor();
   await assertResponsive(page);
   if(student){await page.reload();await page.locator('.grs-workspace[data-theme="dark"]').waitFor();await page.getByRole('button',{name:'Account & security',exact:true}).click();await waitVisible(page.getByRole('heading',{name:'Appearance',exact:true}));}
   await page.locator('input[name="grs-theme"][value="light"]').check();
   await page.locator('.grs-workspace[data-theme="light"]').waitFor();
   await assertResponsive(page);assert.equal(errors,0);
   stage='protected sign-out '+role;await page.getByRole('button',{name:'Sign out'}).click();await page.waitForURL(protectedOrigin+'/');assert.equal((await context.cookies()).some(c=>c.name==='grs_dev_session'),false);
  }finally{await context.close();}
 }
 stage='protected recovery route';const page=await browser.newPage();try{await page.goto(protectedOrigin+'/recover-student');await waitVisible(page.getByRole('heading',{name:'Reset student password'}));await assertResponsive(page);}finally{await page.close();}
}
// Real browser enrollment and WebAuthn with a disposable, user-verified
// Chromium virtual authenticator. Neither the QR nor its setup key is logged.
function decodeSetupKey(text){
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let n=0,bits=0;const bytes=[];
 if(typeof text!=='string'||! /^[A-Z2-7]{32}$/.test(text))throw Error('Unexpected synthetic enrollment key');
 for(const c of text){n=(n<<5)|alphabet.indexOf(c);bits+=5;if(bits>=8){bits-=8;bytes.push((n>>>bits)&255);n&=(1<<bits)-1;}}
 return Buffer.from(bytes);
}
async function mfaAccountChecks(student){
 stage='MFA and passkey fixture startup';const password=userPass(),newPassword=userPass();await startFixture(password,true);
 const origin='http://localhost:43198',loginPath=student?'/login':'/admin-login',email='fixture-'+(student?'student':'institution-admin')+'@example.invalid';
 const ctx=await browser.newContext({viewport:{width:390,height:844}}),page=await ctx.newPage();let secret,last=-1,errors=0,external=0;
 page.on('pageerror',()=>errors++);page.on('request',r=>{const u=new URL(r.url());if(['http:','https:'].includes(u.protocol)&&u.origin!==origin)external++;});
 const fresh=async()=>{const {totp}=require('../identity/mfa-crypto');for(let a=0;a<35;a++){const now=Math.floor(Date.now()/30000),step=Math.max(now,last+1);if(step<=now+1){last=step;return totp(secret,step);}await new Promise(r=>setTimeout(r,1000));}throw Error('Synthetic TOTP time window unavailable');};
 try{
  stage='MFA enrollment and reveal '+email.split('@')[0];await page.goto(origin+loginPath);
  await page.locator('#auth-email').fill(email);await page.locator('#auth-password').fill(password);
  await page.getByRole('button',{name:student?'Sign In to Portal':'Admin Login',exact:true}).click();
  await waitVisible(page.getByRole('heading',{name:'Set up your authenticator'}));
  assert.equal(await page.locator('#auth-setup-key').inputValue(),'');assert.equal(await page.locator('svg[aria-label="Private authenticator enrollment QR code"]').count(),0);
  await page.getByRole('button',{name:'Show QR code',exact:true}).click();await waitVisible(page.locator('svg[aria-label="Private authenticator enrollment QR code"]'));
  assert.equal(await page.locator('#auth-setup-key').inputValue(),'');assert.equal(await page.locator('body').evaluate(el=>el.outerHTML.includes('otpauth://')),false);
  await assertNoOverflow(page);
  await page.getByRole('button',{name:'Show key',exact:true}).click();secret=decodeSetupKey(await page.locator('#auth-setup-key').inputValue());assert.equal(await page.locator('svg[aria-label="Private authenticator enrollment QR code"]').count(),0);
  await page.getByRole('button',{name:'Hide key',exact:true}).click();assert.equal(await page.locator('#auth-setup-key').inputValue(),'');
  await page.locator('#auth-code').fill(await fresh());await page.getByRole('button',{name:'Verify and sign in',exact:false}).click();await page.waitForURL(origin+'/workflow');
  await page.getByRole('button',{name:'Account & security',exact:true}).click();await waitVisible(page.locator('#grs-current-password'));await waitVisible(page.getByText('Enrolled',{exact:true}));
  stage='virtual authenticator registration';
  const cdp=await ctx.newCDPSession(page);await cdp.send('WebAuthn.enable');const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await page.getByRole('button',{name:'Register a passkey',exact:true}).click();const enroll=page.getByRole('form',{name:'Register a passkey'});
  await enroll.getByLabel('Device label').fill('SyntheticVirtualDeviceLabel'.repeat(2));await enroll.getByLabel('Current password').fill(password);await enroll.getByLabel('Fresh authenticator code').fill(await fresh());
  await enroll.getByRole('button',{name:'Verify and register',exact:true}).click();await waitVisible(page.getByText('SyntheticVirtualDeviceLabel'.repeat(2),{exact:true}));
  const authKeys=await cdp.send('WebAuthn.getCredentials',{authenticatorId});assert.equal(authKeys.credentials.length,1);
  await assertResponsive(page);
  stage='passkey sign-in';await page.getByRole('button',{name:'Sign out',exact:true}).click();await page.waitForURL(origin+'/');await page.goto(origin+loginPath);
  await page.locator('#auth-email').fill(email);await page.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();await page.waitForURL(origin+'/workflow');
  await page.getByRole('button',{name:'Account & security',exact:true}).click();await waitVisible(page.getByText('SyntheticVirtualDeviceLabel'.repeat(2),{exact:true}));
  stage='password change and session revocation';const currentCookie=(await ctx.cookies()).find(c=>c.name==='grs_dev_session');assert(currentCookie?.httpOnly);
  await page.locator('#grs-current-password').fill(password);await page.locator('#grs-new-password').fill(newPassword);await page.locator('#grs-confirm-password').fill(newPassword);await page.locator('#grs-password-code').fill(await fresh());
  await page.getByRole('button',{name:'Change password and sign out all sessions',exact:true}).click();await page.waitForURL(origin+loginPath);await waitVisible(page.getByText(/Password changed. Please sign in again/));
  assert.equal((await ctx.cookies()).some(c=>c.name==='grs_dev_session'),false);
  const stale=await fetch(origin+'/api/auth/session',{headers:{Cookie:'grs_dev_session='+currentCookie.value}});assert.equal(stale.status,401);
  stage='new password login';await page.locator('#auth-email').fill(email);await page.locator('#auth-password').fill(newPassword);await page.getByRole('button',{name:student?'Sign In to Portal':'Admin Login',exact:true}).click();await waitVisible(page.getByRole('heading',{name:'Verify your sign-in'}));
  assert.equal(await page.locator('#auth-setup-key').count(),0);await page.locator('#auth-code').fill(await fresh());await page.getByRole('button',{name:'Verify and sign in',exact:false}).click();await page.waitForURL(origin+'/workflow');
  await page.getByRole('button',{name:'Account & security',exact:true}).click();await waitVisible(page.getByText('Password changed',{exact:true}));
  stage='passkey removal';await waitVisible(page.getByText('SyntheticVirtualDeviceLabel'.repeat(2),{exact:true}));await page.getByRole('button',{name:'Remove',exact:true}).click();const removal=page.getByRole('form',{name:'Remove a passkey'});await removal.getByLabel('Current password').fill(newPassword);await removal.getByLabel('Fresh authenticator code').fill(await fresh());await removal.getByRole('button',{name:'Remove passkey and sign out',exact:true}).click();await page.waitForURL(origin+loginPath);
  assert.equal((await ctx.cookies()).some(c=>c.name==='grs_dev_session'),false);assert.equal(errors,0);assert.equal(external,0);
  await cdp.send('WebAuthn.removeVirtualAuthenticator',{authenticatorId});await cdp.detach();
 }finally{secret?.fill(0);await ctx.close();await stopFixture();}
}
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'&&process.env.GRS_ISOLATED_BROWSER_TEST!=='true')throw Error('Explicit isolated browser check required');
 const publicOnly=process.argv.includes('--public-only');
 if(process.env.GITHUB_ACTIONS==='true'&&publicOnly)throw Error('CI cannot skip protected tests');
 const executablePath=process.env.GITHUB_ACTIONS!=='true'&&process.env.GRS_ISOLATED_BROWSER_TEST==='true'?process.env.GRS_LOCAL_BROWSER_EXECUTABLE:undefined;
 browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{})});
 try{await stagingGateBrowserChecks();await publicChecks();if(publicOnly)console.log('Local public fictional browser checks passed');else{await protectedChecks(userPass());await stopFixture();await mfaAccountChecks(true);await mfaAccountChecks(false);console.log('Account settings, QR enrollment, virtual passkey registration/sign-in/removal, and password change verified in student and staff browsers.');console.log('Browser smoke passed: public six-role simulation, protected six-role scopes, reports, evidence download, mobile layout, session and recovery route.');}}
 finally{await browser.close();if(staticServer)await new Promise(r=>staticServer.close(r));await stopFixture();}
}
main().catch(e=>{console.error('Isolated browser verification failed at '+stage+' ('+(e?.name||'Error')+')');if(/strict mode violation/i.test(String(e?.message)))console.error('Locator matched multiple elements');if(/timeout/i.test(String(e?.message)))console.error('Locator or operation timed out');if(e?.code==='ERR_ASSERTION'){const line=String(e.stack).split('\n').find(x=>/browser-smoke\.js:[0-9]+:[0-9]+/.test(x));if(line)console.error(line.trim());if(typeof e.actual==='number'&&typeof e.expected==='number')console.error('Numeric assertion: '+e.actual+' expected '+e.expected);if(/^horizontal overflow [0-9]+\/[0-9]+$/.test(e.message))console.error(e.message);}process.exitCode=1;});
