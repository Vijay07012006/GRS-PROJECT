'use strict';
// Actual Chromium + Express + owned disposable Mongo; no external requests or OTP output.
const {chromium}=require('playwright'),assert=require('node:assert/strict');
const {openCanonicalStaffHttpFixture}=require('./fixtures/canonical-staff-http-harness');
const read=page=>page.locator('#result').evaluate(el=>JSON.parse(el.textContent));
async function waitResult(page,key,value){await page.waitForFunction(({key,value})=>{try{return JSON.parse(document.getElementById('result').textContent)[key]===value;}catch{return false;}},{key,value},{timeout:20000});}
async function fill(form,values){for(const [name,value] of Object.entries(values))await form.locator('[name="'+name+'"]').fill(String(value));}
async function signIn(page,f,label){const form=page.locator('#login');await form.waitFor({state:'visible'});await fill(form,f.login(label));await form.getByRole('button',{name:'Sign in'}).click();await waitResult(page,'state','authenticated');await page.locator('#workspace').waitFor({state:'visible'});}
async function reflow(page){
 for(const width of [320,390,768,1280]){
  await page.setViewportSize({width,height:900});await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  const bad=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2||Array.from(document.querySelectorAll('input,button,select')).some(el=>{const r=el.getBoundingClientRect();return r.width>0&&r.height>0&&(r.left< -2||r.right>innerWidth+2);}));
  assert.equal(bad,false,'Visible fixture controls reflow');
 }
}
let f,browser,ownerContext,staffContext,stage='fixture startup';
async function main(){
 try{
  f=await openCanonicalStaffHttpFixture();browser=await chromium.launch({headless:true});
  ownerContext=await browser.newContext({viewport:{width:1280,height:900}});staffContext=await browser.newContext({viewport:{width:390,height:900}});
  const owner=await ownerContext.newPage(),staff=await staffContext.newPage();let external=0,errors=0;
  for(const page of [owner,staff]){page.on('request',r=>{if(new URL(r.url()).origin!==f.origin)external++;});page.on('pageerror',()=>errors++);}
  stage='owner login and responsive UI';await owner.goto(f.origin);await owner.getByRole('heading',{name:'Staff onboarding'}).waitFor();await signIn(owner,f,'owner');await reflow(owner);
  // Session proof at login is consumed. A fresh step is mandatory for each operation.
  stage='owner issue actual invitation';f.step();const issue=owner.locator('#issue');
  await fill(issue,{institutionId:f.school,targetEmail:f.email('staff'),...f.credential('owner')});await issue.getByLabel('Operational role').selectOption('Resolver');await issue.getByRole('button',{name:'Issue invitation'}).click();await waitResult(owner,'state','awaiting_code');
  const invitation=await read(owner);assert.equal(Object.hasOwn(invitation,'otp'),false);assert.equal(Object.hasOwn(invitation,'targetEmail'),false);assert.equal(typeof f.mail('staff'),'string');
  assert.equal((await issue.locator('[name="currentPassword"]').inputValue()).length,0);assert.equal((await issue.locator('[name="authenticatorCode"]').inputValue()).length,0);
  stage='separate recipient session';await staff.goto(f.origin);await signIn(staff,f,'staff');await reflow(staff);
  const ownerCookies=await ownerContext.cookies(),staffCookies=await staffContext.cookies();
  assert.equal(ownerCookies.some(c=>c.name==='grs_fixture_session'&&c.httpOnly&&c.sameSite==='Strict'),true);
  assert.equal(staffCookies.some(c=>c.name==='grs_fixture_session'&&c.httpOnly&&c.sameSite==='Strict'),true);
  assert.equal(ownerCookies.find(c=>c.name==='grs_fixture_session')?.value!==staffCookies.find(c=>c.name==='grs_fixture_session')?.value,true);
  stage='recipient private email proof';f.step();const verify=staff.locator('#verify');
  await fill(verify,{institutionId:f.school,invitationId:invitation.invitationId,code:f.mail('staff'),...f.credential('staff')});await verify.getByRole('button',{name:'Verify email'}).click();await waitResult(staff,'state','email_verified');
  const proof=await read(staff);assert.equal(Object.hasOwn(proof,'code'),false);assert.equal((await verify.locator('[name="code"]').inputValue()).length,0);
  stage='recipient accepts persisted invitation';f.step();const accept=staff.locator('#accept');
  assert.equal(await accept.locator('[name="expectedRevision"]').inputValue(),String(proof.revision));
  await fill(accept,f.credential('staff'));await accept.getByRole('button',{name:'Accept invitation'}).click();await waitResult(staff,'state','accepted');
  const accepted=await read(staff);
  stage='real role context';const ctx=staff.locator('#context');await fill(ctx,{institutionId:f.school});await ctx.getByRole('button',{name:'Check my access'}).click();await waitResult(staff,'role','Resolver');assert.equal((await read(staff)).membershipId,accepted.membershipId);await reflow(staff);
  await fill(ctx,{institutionId:f.otherSchool});await ctx.getByRole('button',{name:'Check my access'}).click();await waitResult(staff,'error','FORBIDDEN');
  stage='browser logout isolation';await staff.getByRole('button',{name:'Sign out'}).click();await waitResult(staff,'state','signed_out');await staff.locator('#login').waitFor({state:'visible'});assert.equal(await owner.locator('#workspace').isVisible(),true);
  assert.equal(await owner.evaluate(async()=>(await fetch('/api/fixture/session',{credentials:'same-origin'})).status),200);
  assert.equal(external,0);assert.equal(errors,0);
  console.log('CANONICAL_STAFF_BROWSER_OK');
 }finally{
  try{if(ownerContext)await ownerContext.close();if(staffContext)await staffContext.close();if(browser)await browser.close();}finally{if(f)await f.close();}
 }
}
main().catch(e=>{console.error('Canonical staff browser fixture failed at '+stage+' ('+(typeof e?.name==='string'&&/^[A-Za-z]+$/.test(e.name)?e.name:'Error')+')');process.exitCode=1;});
