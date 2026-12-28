'use strict';
const {registerFixtureSchool}=require('./canonical-registry-fixture');
const {chromium}=require('playwright'),assert=require('node:assert/strict'),http=require('node:http');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate}=require('../identity/production-identity-migration');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createCanonicalPilotHttp,COOKIE}=require('../identity/production-auth-http');
const {createOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {proofPayload,PROOF_TTL}=require('../identity/production-owner-proof');
const {totp}=require('../identity/mfa-crypto');
const seedFromBase32=value=>{const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let acc=0,n=0;const bytes=[];for(const c of value){acc=(acc<<5)|alphabet.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);};
let stage='setup';
async function main(){
 const fixture=await openDisposable();let core,server,browser,seed;
 try{
  const {db,connection,marker}=fixture;await migrate(connection,marker);
  let app;server=http.createServer((req,res)=>app(req,res));await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const origin='http://localhost:'+server.address().port,now=Date.now(),platform=generateKeyPairSync('ed25519'),school=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),captured=new Map();
  const config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),mailboxProofKey:randomBytes(32),mailboxPrivateKey:mail.privateKey,mailboxDelivery:createOwnerMailboxCapture({capture:message=>{captured.set(message.email,message.otp);return true;}}),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,clock:()=>now};
  core=await createCanonicalPilotAuth(config);app=createCanonicalPilotHttp({core,origin});
  stage='browser';browser=await chromium.launch({headless:true});const context=await browser.newContext({viewport:{width:390,height:844}}),page=await context.newPage();
  let external=0,errors=0;page.on('pageerror',()=>errors++);page.on('request',r=>{const u=new URL(r.url());if(['http:','https:'].includes(u.protocol)&&u.origin!==origin)external++;});
  await page.goto(origin+'/owner');await page.getByRole('heading',{name:'Secure owner setup'}).waitFor();const workspaceLink=page.getByRole('link',{name:'Sign in to private workspace',exact:true});assert(await workspaceLink.isVisible());assert.equal(await workspaceLink.getAttribute('href'),'/preview');
  async function reflow(){for(const width of [320,390,768,1280]){await page.setViewportSize({width,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));}await page.setViewportSize({width:390,height:844});}
  await reflow();
  const institutionId=String(new mongoose.Types.ObjectId()),email='ui-owner@example.invalid',password=randomBytes(24).toString('base64url');
  await registerFixtureSchool(core,{platform,institutionId,owner:school.publicKey,now});
  stage='prepare';await page.getByLabel('Institution reference').fill(institutionId);await page.getByLabel('Owner email').fill(email);await page.getByRole('button',{name:'Begin secure setup'}).click();await page.getByRole('button',{name:'Request code'}).waitFor();await page.getByRole('timer').waitFor();assert.match(await page.getByRole('timer').textContent(),/^(?:05:00|0[0-4]:[0-5][0-9])$/);
  const cookies=await context.cookies();assert(cookies.some(c=>c.name===COOKIE.ceremony&&c.httpOnly&&c.secure&&c.sameSite==='Strict'));assert(cookies.some(c=>c.name===COOKIE.ceremonyCsrf&&!c.httpOnly&&c.secure));
  assert.equal(await page.evaluate(n=>document.cookie.includes(n+'='),COOKIE.ceremony),false);
  stage='mailbox';await page.getByRole('button',{name:'Request code'}).click();await page.getByLabel('Verification code').waitFor();assert(await page.getByRole('button',{name:'Code requested'}).isDisabled());
  const otp=captured.get(email);assert.match(otp,/^\d{6}$/);
  await page.getByLabel('Verification code').fill(otp==='000000'?'111111':'000000');await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('status').filter({hasText:'Attempts remaining: 4'}).waitFor();
  await page.getByLabel('Verification code').fill(otp);await page.getByRole('button',{name:'Verify code'}).click();await page.getByRole('heading',{name:'Account security'}).waitFor();
  stage='setup key and QR';assert.equal(await page.getByLabel('Private setup key').inputValue(),'');
  await page.getByRole('button',{name:'Show authenticator setup'}).click();await page.getByRole('img',{name:'Private authenticator setup QR code'}).waitFor();
  const setupKey=await page.getByLabel('Private setup key').inputValue();seed=seedFromBase32(setupKey);assert.equal(seed.length,20);assert(await page.locator('#qr').evaluate(canvas=>canvas.getContext('2d').getImageData(0,0,canvas.width,canvas.height).data.some((v,i)=>i%4===0&&v<50)));
  await reflow();await page.getByRole('button',{name:'Hide authenticator setup'}).click();assert.equal(await page.getByLabel('Private setup key').inputValue(),'');
  assert.equal(await page.locator('body').evaluate(el=>el.outerHTML.includes('otpauth://')),false);
  stage='institution proof and complete';
  const ceremonyId=await page.locator('#ceremony-ref').textContent(),payload={purpose:'institution-owner-approval',institutionId,email,ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};
  const approval={payload,signature:sign(null,proofPayload(payload),school.privateKey).toString('base64url')};
  await page.getByLabel('Independently signed institution approval receipt (JSON)').fill(JSON.stringify(approval));await page.getByLabel('Create a strong password').fill(password);await page.getByLabel('Current authenticator code').fill(totp(seed,Math.floor(now/30000)));await page.getByRole('button',{name:'Complete verified owner setup'}).click();
  await page.getByRole('heading',{name:'Owner setup complete'}).waitFor();assert.equal(await page.getByLabel('Private setup key').inputValue(),'');assert.equal(await page.getByLabel('Create a strong password').inputValue(),'');assert(await page.getByRole('timer').isHidden());
  const proof=await db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId});assert.equal(proof.state,'consumed');assert(!Object.hasOwn(proof,'digest'));assert.equal(await db.collection('pilot_accounts').countDocuments(),1);
  const audit=JSON.stringify(await db.collection('pilot_audit').find({}).toArray());for(const v of [password,setupKey,email,approval.signature])assert(!audit.includes(v));
  stage='timer expiry and explicit restart';const expiryPage=await context.newPage();await expiryPage.clock.install({time:now});await expiryPage.goto(origin+'/owner');let prepares=0,requests=0;expiryPage.on('request',r=>{if(r.method()==='POST'&&r.url().endsWith('/owner/prepare'))prepares++;if(r.method()==='POST'&&r.url().endsWith('/owner/mailbox/start'))requests++});
  await expiryPage.getByLabel('Institution reference').fill(institutionId);await expiryPage.getByLabel('Owner email').fill('expiry-owner@example.invalid');await expiryPage.getByRole('button',{name:'Begin secure setup'}).click();await expiryPage.getByRole('timer').waitFor();await expiryPage.clock.fastForward(PROOF_TTL+2000);await expiryPage.getByRole('status').filter({hasText:'Setup expired'}).waitFor();assert.equal(await expiryPage.getByRole('timer').textContent(),'00:00');assert(await expiryPage.getByRole('button',{name:'Request code'}).isDisabled());assert.equal(await expiryPage.getByLabel('Private setup key').inputValue(),'');const expiredSignIn=expiryPage.getByRole('link',{name:'Sign in to private workspace',exact:true});assert(await expiredSignIn.isVisible());assert.equal(await expiredSignIn.getAttribute('href'),'/preview');
  expiryPage.once('dialog',dialog=>dialog.accept());await expiryPage.getByRole('button',{name:'Start a new setup'}).click();await expiryPage.getByRole('heading',{name:'Institution identity'}).waitFor();assert.equal(prepares,1);assert.equal(requests,0);await expiryPage.close();
  assert.equal(external,0);assert.equal(errors,0);await context.close();console.log('CANONICAL_OWNER_UI_BROWSER_OK');
 }finally{seed?.fill(0);if(browser)await browser.close();if(server)await new Promise(r=>server.close(r));core?.dispose();await closeDisposable(fixture,{drop:true});}
}
main().catch(e=>{console.error('Canonical owner UI rehearsal failed: '+stage+' '+String(e?.name||'Error'));process.exitCode=1;});
