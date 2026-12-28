'use strict';
// Chromium verifies delivered real-owner asset behavior, separate from the
// Mongo-backed HTTP integration. All routes are intercepted; no live host,
// school identity, or email provider is contacted.
const assert=require('node:assert/strict'),{chromium}=require('playwright'),{randomBytes}=require('node:crypto'),fs=require('node:fs');
const {activationHtml,activationJs,sessionHtml,sessionJs,memberSessionHtml,memberSessionJs,css}=require('../identity/private-owner-browser');
const member=require('../identity/private-member-browser');
const {encodeBase32}=require('../identity/mfa-crypto');
const origin='https://owner-browser.example.invalid',id=randomBytes(12).toString('hex'),email='owner@example.invalid',password=randomBytes(24).toString('base64url'),proof=randomBytes(32).toString('base64url'),ceremonyId=randomBytes(32).toString('base64url'),seed=encodeBase32(randomBytes(20));
let stage='launch';
async function main(){
 const browser=await chromium.launch({headless:true,...(process.env.GRS_BROWSER_TEST_EXECUTABLE?{executablePath:process.env.GRS_BROWSER_TEST_EXECUTABLE}:{})});
 try{
  const context=await browser.newContext({viewport:{width:390,height:844}}),page=await context.newPage();let phase='new',memberPhase='new',memberSignedIn=false,external=0,errors=0,loggedIn=false,revoked=false;
  page.on('pageerror',()=>errors++);
  await context.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());if(url.origin!==origin){external++;return route.abort();}
   const path=url.pathname,headers={'cache-control':'no-store','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"};
   const asset=(type,body)=>route.fulfill({status:200,contentType:type,headers,body});
   if(req.method()==='GET'){if(path==='/member-sign-in')return asset('text/html',memberSessionHtml);if(path==='/member-session.js')return asset('application/javascript',memberSessionJs);if(path==='/member-session.css')return asset('text/css',css);if(path==='/member/setup')return asset('text/html',member.HTML);if(path==='/member.css')return asset('text/css',member.css);if(path==='/member.js')return asset('application/javascript',member.JS);if(path==='/member-qr.js')return asset('application/javascript',fs.readFileSync(require.resolve('qrcode-generator'),'utf8'));if(path==='/owner')return asset('text/html',activationHtml);if(path==='/owner-sign-in')return asset('text/html',sessionHtml);if(path==='/owner.css')return asset('text/css',css);if(path==='/owner.js')return asset('application/javascript',activationJs);if(path==='/owner-session.js')return asset('application/javascript',sessionJs);if(path==='/owner-qr.js')return asset('application/javascript',fs.readFileSync(require.resolve('qrcode-generator'),'utf8'));}
   const reply=(value,status=200)=>route.fulfill({status,contentType:'application/json',headers:{...headers,date:new Date().toUTCString()},body:JSON.stringify(value)});
   if(req.headers()['x-grs-pilot']!=='1')return reply({},403);const body=req.method()==='POST'?req.postDataJSON():null;
   const cookie=async(name,httpOnly)=>context.addCookies([{name,value:proof,url:origin,secure:true,httpOnly,sameSite:'Strict'}]);
   if(path==='/api/pilot/member-session/session')return memberSignedIn?reply({institutionId:id,purpose:'student-account',access:'pending',role:null,expiresAt:new Date(Date.now()+300000).toISOString()}):reply({},403);
   if(path==='/api/pilot/member-session/login'){assert.deepEqual(body,{email,password,authenticatorCode:'654321'});memberSignedIn=true;await cookie('__Host-grs_real_member_session_csrf',false);await cookie('__Host-grs_real_member_session',true);return reply({status:'authenticated'});}
   if(path==='/api/pilot/member-session/logout'){assert(memberSignedIn);assert.equal(req.headers()['x-grs-csrf'],proof);memberSignedIn=false;return reply({status:'revoked'});}
   if(path==='/api/pilot/member/begin'){assert.equal(memberPhase,'new');assert.equal(body.approval.payload.email,email);memberPhase='sent';await cookie('__Host-grs_real_member_csrf',false);return reply({state:'awaiting_code',expiresAt:new Date(Date.now()+300000).toISOString()});}
   if(path.startsWith('/api/pilot/member/'))assert.equal(req.headers()['x-grs-member-csrf'],proof);
   if(path==='/api/pilot/member/verify'){assert.equal(memberPhase,'sent');if(body.code!=='123456')return reply({state:'awaiting_code',attemptsRemaining:4});memberPhase='verified';return reply({state:'verified',setupKey:seed});}
   if(path==='/api/pilot/member/complete'){assert.equal(memberPhase,'verified');assert.deepEqual(body,{password,authenticatorCode:'654321'});memberPhase='completed';return reply({status:'created'});}
   if(path==='/api/pilot/owner/prepare'){assert.equal(phase,'new');assert.deepEqual(body,{institutionId:id,email});phase='prepared';await cookie('__Host-grs_real_owner_ceremony_csrf',false);return reply({ceremonyId,setupKey:seed,expiresAt:new Date(Date.now()+300000).toISOString()});}
   if(path.startsWith('/api/pilot/owner/'))assert.equal(req.headers()['x-grs-ceremony-csrf'],proof);
   if(path==='/api/pilot/owner/mailbox/start'){assert.equal(phase,'prepared');phase='sent';return reply({state:'awaiting_code',expiresAt:new Date(Date.now()+300000).toISOString()});}
   if(path==='/api/pilot/owner/mailbox/verify'){assert.equal(phase,'sent');if(body.code!=='123456')return reply({state:'awaiting_code',attemptsRemaining:4});phase='verified';return reply({state:'verified'});}
   if(path==='/api/pilot/owner/complete'){assert.equal(phase,'verified');assert.equal(body.password,password);assert.equal(body.authenticatorCode,'654321');assert.equal(body.approval.payload.ceremonyId,ceremonyId);phase='completed';return reply({status:'created'});}
   if(path==='/api/pilot/session')return loggedIn?reply({role:'InstitutionAdmin',institutionId:id,expiresAt:new Date(Date.now()+300000).toISOString()}):reply({},403);
   if(path==='/api/pilot/login'){assert.deepEqual(body,{email,password,authenticatorCode:'654321'});loggedIn=true;await cookie('__Host-grs_real_owner_csrf',false);await cookie('__Host-grs_real_owner_session',true);return reply({status:'authenticated'});}
   if(path==='/api/pilot/revoke-all'||path==='/api/pilot/logout'){assert(loggedIn);assert.equal(req.headers()['x-grs-csrf'],proof);if(path.endsWith('revoke-all')){assert.deepEqual(body,{currentPassword:password,authenticatorCode:'654321'});revoked=true;}else assert.deepEqual(body,{});loggedIn=false;return reply({status:'revoked'});}
   return reply({},404);
  });
  const reflow=async()=>{for(const width of [320,390,768,1280]){await page.setViewportSize({width,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));}await page.setViewportSize({width:390,height:844});};
  stage='owner-setup';await page.goto(origin+'/owner');await page.getByRole('heading',{name:'Secure owner setup'}).waitFor();await reflow();
  await page.getByLabel('Institution reference').fill(id);await page.getByLabel('Owner email').fill(email);await page.getByRole('button',{name:'Begin secure setup'}).click();await page.getByRole('button',{name:'Request code'}).click();
  await page.getByLabel('Verification code').fill('000000');await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('status').filter({hasText:'Attempts remaining: 4'}).waitFor();
  await page.getByLabel('Verification code').fill('123456');await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('button',{name:'Show authenticator setup'}).click();assert.equal(await page.getByLabel('Private setup key').inputValue(),seed);assert(await page.locator('#qr').evaluate(c=>c.getContext('2d').getImageData(0,0,c.width,c.height).data.some((v,i)=>i%4===0&&v<50)));await reflow();await page.getByRole('button',{name:'Hide authenticator setup'}).click();assert.equal(await page.getByLabel('Private setup key').inputValue(),'');
  await page.getByLabel('Independently signed institution approval receipt (JSON)').fill(JSON.stringify({payload:{ceremonyId}}));await page.getByLabel('Create a strong password').fill(password);await page.getByLabel('Current authenticator code').fill('654321');await page.getByRole('button',{name:'Complete verified owner setup'}).click();await page.getByRole('heading',{name:'Owner setup complete'}).waitFor();assert.equal(phase,'completed');assert.equal(await page.getByLabel('Create a strong password').inputValue(),'');
  stage='owner-session';await page.goto(origin+'/owner-sign-in');await page.getByRole('heading',{name:'Sign in',exact:true}).waitFor();await reflow();
  const signIn=async()=>{await page.getByLabel('Verified email').fill(email);await page.locator('#password').fill(password);await page.locator('#code').fill('654321');await page.getByRole('button',{name:'Sign in securely'}).click();await page.getByRole('heading',{name:'Institution account'}).waitFor();assert.equal(await page.locator('#institution').textContent(),id);assert.equal(await page.locator('#role').textContent(),'Institution administrator');assert.equal(await page.locator('#password').inputValue(),'');assert(!await page.evaluate(()=>document.cookie.includes('__Host-grs_real_owner_session=')));};
  await signIn();await reflow();await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('status').filter({hasText:'current session has been signed out'}).waitFor();await signIn();
  await page.getByLabel('Current password').fill(password);await page.getByLabel('Current authenticator code').fill('654321');await page.getByRole('button',{name:'Revoke all sessions'}).click();await page.getByRole('status').filter({hasText:'All sessions have been revoked'}).waitFor();assert(revoked);
  stage='member-setup';await page.goto(origin+'/member/setup');await page.getByRole('heading',{name:'Verified account setup'}).waitFor();await reflow();
  await page.getByLabel('Signed account approval (JSON)').fill(JSON.stringify({payload:{email}}));await page.getByRole('button',{name:'Request verification code'}).click();
  await page.getByLabel('Verification code').fill('000000');await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('status').filter({hasText:'Attempts remaining: 4'}).waitFor();
  await page.getByLabel('Verification code').fill('123456');await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('button',{name:'Show authenticator setup'}).click();assert.equal(await page.getByLabel('Private setup key').inputValue(),seed);await reflow();
  await page.getByRole('button',{name:'Hide authenticator setup'}).click();assert.equal(await page.getByLabel('Private setup key').inputValue(),'');
  await page.getByLabel('Create password').fill(password);await page.getByLabel('Authenticator code', {exact:true}).fill('654321');await page.getByRole('button',{name:'Create verified account'}).click();await page.getByRole('heading',{name:'Account created'}).waitFor();assert.equal(memberPhase,'completed');assert.equal(await page.getByLabel('Create password').inputValue(),'');
  stage='member-session';await page.goto(origin+'/member-sign-in');await page.getByRole('heading',{name:'Sign in',exact:true}).waitFor();await reflow();await page.getByLabel('Verified email').fill(email);await page.locator('#password').fill(password);await page.getByLabel('Authenticator code',{exact:true}).fill('654321');await page.getByRole('button',{name:'Sign in securely'}).click();await page.getByRole('heading',{name:'Member account'}).waitFor();assert.equal(await page.locator('#role').textContent(),'Pending institution approval');await reflow();await page.getByRole('button',{name:'Sign out'}).click();await page.getByRole('status').filter({hasText:'current session has been signed out'}).waitFor();assert.equal(external,0);assert.equal(errors,0);
  console.log('PRIVATE_OWNER_BROWSER_ASSETS_OK');
 }finally{await browser.close();}
}
main().catch(error=>{const kind=['TimeoutError','AssertionError'].includes(error?.name)?error.name:'TestError';console.error('PRIVATE_OWNER_BROWSER_ASSETS_FAILED',stage,kind);process.exitCode=1;});
