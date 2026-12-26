'use strict';
// Real React component + real fixture HTTP/Mongo and Chromium. No network
// provider, screenshots, production data, captured credentials or API mocks.
const {chromium}=require('playwright'),assert=require('node:assert/strict'),fs=require('node:fs/promises'),path=require('node:path'),os=require('node:os'),{pathToFileURL}=require('node:url'),{randomBytes}=require('node:crypto');
const {openCanonicalStaffHttpFixture}=require('./fixtures/canonical-staff-http-harness');
const fixtureRoot=path.join(__dirname,'fixtures','canon-react'),clientRoot=path.resolve(__dirname,'../../client');
async function buildAssets(){
 const outDir=await fs.mkdtemp(path.join(os.tmpdir(),'grs-canon-react-'));
 try{
  const {build}=await import(pathToFileURL(require.resolve('vite',{paths:[clientRoot]})).href);
  const {default:react}=await import(pathToFileURL(require.resolve('@vitejs/plugin-react',{paths:[clientRoot]})).href);
  await build({root:fixtureRoot,configFile:false,base:'/canon-react/',publicDir:false,plugins:[react()],logLevel:'silent',resolve:{alias:{react:path.join(clientRoot,'node_modules/react'),'react-dom':path.join(clientRoot,'node_modules/react-dom')}},build:{outDir,emptyOutDir:false,assetsInlineLimit:0,sourcemap:false}});
  const html=await fs.readFile(path.join(outDir,'index.html'),'utf8'),assets=new Map(),dir=path.join(outDir,'assets');
  for(const entry of await fs.readdir(dir,{withFileTypes:true})){
   assert.equal(entry.isFile(),true);assert.match(entry.name,/^[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(?:js|css)$/);
   assets.set(entry.name,await fs.readFile(path.join(dir,entry.name)));
  }
  assert(assets.size>=2);
  return {html,assets};
 }finally{await fs.rm(outDir,{recursive:true,force:true});}
}
const wait=locator=>locator.waitFor({state:'visible',timeout:20000});
async function fill(form,values){for(const [name,value] of Object.entries(values))await form.locator('[name="'+name+'"]').fill(String(value));}
const pending=page=>page.getByRole('status').filter({hasText:'Invitation prepared.'});
const error=page=>page.getByRole('alert');
async function clearProof(form){for(const input of await form.locator('input[type=password]').all())assert.equal(await input.inputValue(),'');}
async function signIn(page,f,label){
 const form=page.getByRole('form',{name:'Sign in to fixture'});await wait(form);await fill(form,f.login(label));
 await form.getByRole('button',{name:'Sign in',exact:true}).click();await wait(page.getByRole('heading',{name:'Authenticated fixture workspace'}));
}
async function operation(page,school,intent){
 const existing=page.getByRole('button',{name:'Change fixture operation',exact:true});
 if(await existing.isVisible())await existing.click();
 const form=page.getByRole('form',{name:'Select fixture operation'});await wait(form);
 await fill(form,{institutionId:school});await form.getByLabel('Fixture operation').selectOption(intent);
 await form.getByRole('button',{name:'Open fixture operation'}).click();
}
async function checkedPost(page,form,button,pathname){
 const response=page.waitForResponse(r=>new URL(r.url()).pathname===pathname&&r.request().method()==='POST');
 await form.getByRole('button',{name:button,exact:true}).click();
 return response;
}
async function issue(page,f,label,target,school=f.school){
 await operation(page,school,'issue');
 const form=page.getByRole('form',{name:'Issue staff invitation'});await wait(form);
 await fill(form,{targetEmail:f.email(target),...f.credential(label)});await form.getByLabel('Operational role').selectOption('Resolver');
 return checkedPost(page,form,'Issue invitation','/api/fixture/invitations');
}
async function verify(page,f,label,invite,code,school=f.school){
 await operation(page,school,'accept');
 const form=page.getByRole('form',{name:'Verify invited mailbox'});await wait(form);
 await fill(form,{invitationId:invite,code,...f.credential(label)});
 return checkedPost(page,form,'Verify invited mailbox','/api/fixture/invitations/'+invite+'/verify');
}
async function reflow(page){
 const old=page.viewportSize();
 for(const width of [320,390,600,768,1024,1280,1920]){
  await page.setViewportSize({width,height:900});await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
  const invalid=await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2||Array.from(document.querySelectorAll('input,button,select')).some(el=>{const r=el.getBoundingClientRect();return r.width>0&&r.height>0&&(r.left< -2||r.right>innerWidth+2);}));
  assert.equal(invalid,false,'React fixture controls must reflow');viewportChecks++;
 }
 if(old)await page.setViewportSize(old);
}
async function receipt(page,response,state){
 assert.equal(response.status(),200);const value=await response.json();
 assert.equal(value.state,state);assert.equal(Object.hasOwn(value,'csrfToken'),false);assert.equal(Object.hasOwn(value,'code'),false);assert.equal(Object.hasOwn(value,'otp'),false);assert.equal(Object.hasOwn(value,'targetEmail'),false);
 const status=page.locator('.grs-canonical-receipt');await wait(status);await page.waitForFunction(()=>document.activeElement?.classList.contains('grs-canonical-receipt')===true);
 return value;
}
async function noStorage(page){
 assert.equal(await page.evaluate(()=>document.cookie.includes('grs_fixture_session')),false);
 const clean=await page.evaluate(()=>localStorage.length===0&&sessionStorage.length===0);assert.equal(clean,true);
}
let f,browser,stage='compile fixture-only React entry',viewportChecks=0;
const contexts=[];
async function main(){
 if(process.env.GITHUB_ACTIONS!=='true'&&process.env.GRS_ISOLATED_BROWSER_TEST!=='true')throw Error('Explicit isolated browser check required');
 const compileOnly=process.argv.includes('--compile-only');if(compileOnly&&process.env.GITHUB_ACTIONS==='true')throw Error('CI may not skip actual browser fixture');
 const reactAssets=await buildAssets();if(compileOnly){console.log('CANONICAL_REACT_FIXTURE_COMPILE_OK ('+reactAssets.assets.size+' allowlisted assets)');return;}let external=0,errors=0;
 try{
  stage='start owned Mongo-backed fixture';f=await openCanonicalStaffHttpFixture({reactAssets,loginLimit:16,sourceLimit:135,sessionLimit:40});
  const executablePath=process.env.GITHUB_ACTIONS!=='true'?process.env.GRS_LOCAL_BROWSER_EXECUTABLE:undefined;
  browser=await chromium.launch({headless:true,...(executablePath?{executablePath}:{})});
  async function newPage(){
   const context=await browser.newContext({viewport:{width:390,height:900}});contexts.push(context);
   await context.route(url=>url.origin!==f.origin,route=>{external++;return route.abort();});
   const page=await context.newPage();page.on('pageerror',()=>errors++);
   const response=await page.goto(f.origin+'/canon-react/');assert.equal(response.status(),200);assert.equal(response.headers()['cache-control'],'no-store');assert.match(response.headers()['content-security-policy'],/script-src 'self'/);
   assert.equal(await page.locator('script:not([src])').count(),0);assert.equal(await page.locator('style').count(),0);await wait(page.getByRole('form',{name:'Sign in to fixture'}));
   return {context,page};
  }
  stage='anonymous entry and hidden operations';const owner=await newPage(),staff=await newPage(),outsider=await newPage();
  assert.equal(await owner.page.locator('.grs-canonical').count(),0);await reflow(owner.page);
  assert.equal((await fetch(f.origin+'/canon-react/assets/not-allowlisted.js')).status,404);
  stage='failed login clears masked proof';const login=owner.page.getByRole('form',{name:'Sign in to fixture'});
  await fill(login,{email:f.email('owner'),currentPassword:randomBytes(24).toString('hex'),authenticatorCode:f.credential('owner').authenticatorCode});
  await login.getByRole('button',{name:'Sign in',exact:true}).click();await wait(error(owner.page));await clearProof(login);
  stage='independent owner/staff login and CSRF gate';await signIn(owner.page,f,'owner');await signIn(staff.page,f,'staff');await reflow(owner.page);
  const cookies=async c=>(await c.cookies()).find(x=>x.name==='grs_fixture_session');
  const ownCookie=await cookies(owner.context),staffCookie=await cookies(staff.context);
  assert(Boolean(ownCookie?.httpOnly&&staffCookie?.httpOnly&&ownCookie.sameSite==='Strict'&&staffCookie.sameSite==='Strict'&&ownCookie.value!==staffCookie.value));
  const denied=await owner.page.evaluate(async()=> (await fetch('/api/fixture/invitations',{method:'POST',headers:{'Content-Type':'application/json','X-GRS-Fixture':'1'},body:'{}',credentials:'same-origin',redirect:'error'})).status);
  assert.equal(denied,403);
  stage='owner issues actual invitation';f.step();
  const issuedResponse=await issue(owner.page,f,'owner','staff');const issued=await receipt(owner.page,issuedResponse,'awaiting_code');
  await wait(pending(owner.page));await reflow(owner.page);assert.equal(typeof f.mail('staff'),'string');
  await clearProof(owner.page.getByRole('form',{name:'Revoke issued invitation'}));
  stage='wrong recipient fails without activating';await signIn(outsider.page,f,'outsider');f.step();
  const wrong=await verify(outsider.page,f,'outsider',issued.invitationId,f.mail('staff'));assert([400,403,409].includes(wrong.status()));await wait(error(outsider.page));await clearProof(outsider.page.getByRole('form',{name:'Verify invited mailbox'}));assert.equal(await outsider.page.locator('.grs-canonical-receipt').count(),0);
  await outsider.page.getByRole('button',{name:'Check current school access'}).click();await wait(outsider.page.getByText('School access not confirmed.',{exact:true}));
  stage='wrong-school recipient fails closed';f.step();
  const wrongSchool=await verify(staff.page,f,'staff',issued.invitationId,f.mail('staff'),f.otherSchool);assert([400,403,409].includes(wrongSchool.status()));await wait(error(staff.page));assert.equal(await staff.page.locator('.grs-canonical-receipt').count(),0);
  stage='correct recipient verifies then accepts exact receipt';f.step();
  const valid=await verify(staff.page,f,'staff',issued.invitationId,f.mail('staff'));await receipt(staff.page,valid,'email_verified');await wait(staff.page.getByText('Invited mailbox verified. Membership is not yet active.',{exact:true}));await reflow(staff.page);
  const accept=staff.page.getByRole('form',{name:'Accept verified invitation'});assert.equal(await accept.locator('[name=expectedRevision],select[name=role]').count(),0);await clearProof(accept);f.step();await fill(accept,f.credential('staff'));
  const accepted=await receipt(staff.page,await checkedPost(staff.page,accept,'Accept verified invitation','/api/fixture/invitations/'+issued.invitationId+'/accept'),'accepted');
  await wait(staff.page.getByText('The server confirmed the invitation was accepted.',{exact:true}));await reflow(staff.page);
  const [contextResponse]=await Promise.all([staff.page.waitForResponse(r=>new URL(r.url()).pathname==='/api/fixture/context/'+f.school),staff.page.getByRole('button',{name:'Check current school access'}).click()]);
  const context=await contextResponse.json();assert.equal(contextResponse.status(),200);assert.equal(context.role,'Resolver');assert.equal(context.membershipId,accepted.membershipId);await wait(staff.page.getByText('Verified school role: Resolution officer',{exact:true}));
  stage='stale revoke does not undo accepted membership';f.step();const stale=owner.page.getByRole('form',{name:'Revoke issued invitation'});await fill(stale,f.credential('owner'));const staleResponse=await checkedPost(owner.page,stale,'Revoke issued invitation','/api/fixture/invitations/'+issued.invitationId+'/revoke');assert([400,403,409].includes(staleResponse.status()));await wait(error(owner.page));await clearProof(stale);
  stage='actual revoke prevents recipient activation';f.step();const another=await receipt(owner.page,await issue(owner.page,f,'owner','expired'),'awaiting_code');f.step();const revoke=owner.page.getByRole('form',{name:'Revoke issued invitation'});await fill(revoke,f.credential('owner'));
  await receipt(owner.page,await checkedPost(owner.page,revoke,'Revoke issued invitation','/api/fixture/invitations/'+another.invitationId+'/revoke'),'revoked');await wait(owner.page.getByText('The server confirmed the invitation was revoked.',{exact:true}));await reflow(owner.page);
  const expired=await newPage();await signIn(expired.page,f,'expired');f.step();const closed=await verify(expired.page,f,'expired',another.invitationId,f.mail('expired'));assert([400,403,409].includes(closed.status()));await wait(error(expired.page));assert.equal(await expired.page.locator('.grs-canonical-receipt').count(),0);
  stage='foreign owner cannot issue in another school';const foreign=await newPage();await signIn(foreign.page,f,'foreignowner');f.step();const foreignIssue=await issue(foreign.page,f,'foreignowner','outsider');assert([400,403,409].includes(foreignIssue.status()));await wait(error(foreign.page));assert.equal(await foreign.page.locator('.grs-canonical-receipt').count(),0);
  stage='foreign school context and sign-out isolation';await operation(staff.page,f.otherSchool,'accept');await staff.page.getByRole('button',{name:'Check current school access'}).click();await wait(staff.page.getByText('School access not confirmed.',{exact:true}));
  for(const p of [owner.page,staff.page,outsider.page,expired.page,foreign.page])await noStorage(p);
  await staff.page.getByRole('button',{name:'Sign out',exact:true}).click();await wait(staff.page.getByRole('form',{name:'Sign in to fixture'}));assert.equal(await cookies(staff.context),undefined);assert.equal(await owner.page.getByRole('heading',{name:'Authenticated fixture workspace'}).isVisible(),true);assert.equal(await owner.page.evaluate(async()=> (await fetch('/api/fixture/session',{credentials:'same-origin'})).status),200);
  assert.equal(external,0);assert.equal(errors,0);
  console.log('CANONICAL_REACT_BROWSER_OK ('+viewportChecks+' viewport states)');
 }finally{try{for(const context of contexts)await context.close();if(browser)await browser.close();}finally{if(f)await f.close();}}
}
main().catch(e=>{console.error('Canonical React browser fixture failed at '+stage+' ('+(typeof e?.name==='string'&&/^[A-Za-z]+$/.test(e.name)?e.name:'Error')+')');process.exitCode=1;});
