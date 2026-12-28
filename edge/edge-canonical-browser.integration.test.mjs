// Guarded CI-only actual F2 canonical runtime. Errors intentionally redacted.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {openCanonicalEdgeBrowser} from './edge-canonical-browser-transport.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
const {totp}=require('./identity/mfa-crypto');
const hex=()=>randomBytes(32).toString('hex'),sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms)),p='/api/pilot',m=p+'/memberships';
function seedFromBase32(v){assert(typeof v==='string'&&/^[A-Z2-7]{32}$/.test(v));let acc=0,n=0;const bytes=[];for(const c of v){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);n+=5;if(n>=8){n-=8;bytes.push((acc>>>n)&255);}}return Buffer.from(bytes);}
function actor(email,setupKey){return {email,password:hex(),seed:seedFromBase32(setupKey),lastStep:-1};}
async function fresh(env,a){
 await env.waitBudget();
 let step=Math.floor(Date.now()/30000);
 if(step<=a.lastStep||Date.now()%30000>26000){await sleep((Math.max(step,a.lastStep)+1)*30000-Date.now()+700);step=Math.floor(Date.now()/30000);}
 assert(step>a.lastStep);a.lastStep=step;return totp(a.seed,step);
}
const fixtureEmail=(ctx,name)=>{const expected=['owner','triage','resolver','supervisor','auditor','student','student-new'].map(x=>x+'@grs-edge-preview.invalid');assert.deepEqual(ctx.emails,expected);const value=name+'@grs-edge-preview.invalid';assert(expected.includes(value));return value;};
const credentials=async(env,a)=>({currentPassword:a.password,authenticatorCode:await fresh(env,a)});
const good=(r,status=200)=>{assert.equal(r.status,status);return r.value;};
const denied=r=>assert([401,403].includes(r.status));
function scoped(org,kind){return p+'/grievances/'+org+'/'+kind+'/cases';}
async function bootstrap(env,actors){
 const ui=await env.openPage(),op=await env.operator(ui),ctx=good(await env.call(op,'/api/preview/operator/context'));assert.equal(ctx.syntheticOnly,true);
 // Real owner document/compiled assets; direct browser calls below use exact
 // public canonical routes and native cookie transport, not private core APIs.
 await ui.page.goto(env.origin+'/owner');assert(await ui.page.getByRole('heading').count()>0);
 const email=fixtureEmail(ctx,'owner'),setup=good(await env.call(ui.page,p+'/owner/prepare',{institutionId:ctx.institutionId,email}),201);
 const owner=actor(email,setup.setupKey);actors.push(owner);
 assert.equal(good(await env.call(ui.page,p+'/owner/mailbox/start',{})).state,'awaiting_code');
 const mailbox=good(await env.call(op,'/api/preview/operator/mailbox',{email,purpose:'mailbox-owner-possession'}));assert.match(mailbox.code,/^[0-9]{6}$/);
 assert.equal(good(await env.call(ui.page,p+'/owner/mailbox/verify',{code:mailbox.code})).state,'verified');
 const approval=good(await env.call(op,'/api/preview/operator/proof',{kind:'owner',email,ceremonyId:setup.ceremonyId}));
 good(await env.call(ui.page,p+'/owner/complete',{approval,password:owner.password,authenticatorCode:await fresh(env,owner)}),201);
 await login(env,ui,owner);owner.ui=ui;
 assert.equal(good(await env.call(ui.page,p+'/context/'+ctx.institutionId)).role,'InstitutionAdmin');
 return {owner,op,ctx};
}
async function login(env,ui,a){good(await env.call(ui.page,p+'/login',{email:a.email,password:a.password,authenticatorCode:await fresh(env,a)}));const session=good(await env.call(ui.page,p+'/session'));assert.equal(typeof session.identityId,'string');a.identityId=session.identityId;a.ui=ui;return session;}
async function provision(env,op,email,actors){
 const ui=await env.openPage(),purpose=email.startsWith('student')?'student-account':'staff-account';
 const approval=good(await env.call(op,'/api/preview/operator/proof',{kind:'provisioning',email,purpose}));
 good(await env.call(ui.page,p+'/account/prepare',{approval}),201);
 const code=good(await env.call(op,'/api/preview/operator/mailbox',{email,purpose})).code;
 const verified=good(await env.call(ui.page,p+'/account/verify',{code}));assert.equal(verified.state,'verified');
 const a=actor(email,verified.setupKey);actors.push(a);
 good(await env.call(ui.page,p+'/account/complete',{password:a.password,authenticatorCode:await fresh(env,a)}),201);
 await login(env,ui,a);return a;
}
async function invite(env,op,ctx,owner,a,role){
 denied(await env.call(a.ui.page,m+'/context/'+ctx.institutionId+'/staff'));
 const invited=good(await env.call(owner.ui.page,m+'/staff/issue',{institutionId:ctx.institutionId,targetEmail:a.email,role,...await credentials(env,owner)}));
 assert.equal(invited.state,'awaiting_code');
 const code=good(await env.call(op,'/api/preview/operator/mailbox',{email:a.email,purpose:'staff-invite-email-verification'})).code;
 const verified=good(await env.call(a.ui.page,m+'/staff/verify',{institutionId:ctx.institutionId,invitationId:invited.invitationId,code,...await credentials(env,a)}));assert.equal(verified.state,'email_verified');
 const accepted=good(await env.call(a.ui.page,m+'/staff/accept',{institutionId:ctx.institutionId,invitationId:invited.invitationId,expectedRevision:verified.revision,...await credentials(env,a)}));assert.equal(accepted.state,'accepted');
 const current=good(await env.call(a.ui.page,m+'/context/'+ctx.institutionId+'/staff'));assert.equal(current.role,role);a.roleContext=current;
}
async function enroll(env,op,ctx,owner,a){
 const scope={institutionId:ctx.institutionId,departmentId:ctx.departmentId};
 denied(await env.call(a.ui.page,m+'/context/'+ctx.institutionId+'/student'));
 const pending=good(await env.call(a.ui.page,m+'/student/begin',{...scope,...await credentials(env,a)}));assert.equal(pending.state,'awaiting_code');
 const code=good(await env.call(op,'/api/preview/operator/mailbox',{email:a.email,purpose:'student-email-verification'})).code;
 const verified=good(await env.call(a.ui.page,m+'/student/verify',{...scope,pendingId:pending.pendingId,code,...await credentials(env,a)}));assert.equal(verified.state,'email_verified');
 const eligibility=good(await env.call(op,'/api/preview/operator/proof',{kind:'eligibility',pendingId:pending.pendingId,decision:'approve'}));
 const review=good(await env.call(owner.ui.page,m+'/student/review',{...scope,pendingId:pending.pendingId,expectedRevision:verified.revision,eligibility,...await credentials(env,owner)}));assert.equal(review.state,'review_approved');
 const activated=good(await env.call(a.ui.page,m+'/student/activate',{...scope,pendingId:pending.pendingId,expectedRevision:review.revision,eligibility,...await credentials(env,a)}));assert.equal(activated.state,'enrollment_activated');
 a.roleContext=good(await env.call(a.ui.page,m+'/context/'+ctx.institutionId+'/student'));assert.equal(a.roleContext.role,'Student');
}
async function webAuthn(page,options,register){
 return page.evaluate(async({options,register})=>{const decode=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));const pk={...options,challenge:decode(options.challenge)};
  if(register){pk.user={...options.user,id:decode(options.user.id)};pk.excludeCredentials=(options.excludeCredentials||[]).map(c=>({...c,id:decode(c.id)}));}else pk.allowCredentials=(options.allowCredentials||[]).map(c=>({...c,id:decode(c.id)}));
  const result=register?await navigator.credentials.create({publicKey:pk}):await navigator.credentials.get({publicKey:pk});return result.toJSON();
 },{options,register});
}
async function verifiedCookies(ui){
 const cookies=await ui.context.cookies();for(const name of ['__Host-grs_edge_access','__Host-grs_edge_session','__Host-grs_edge_csrf']){const c=cookies.find(v=>v.name===name);assert(c&&c.secure&&c.sameSite==='Strict'&&c.path==='/');assert.equal(c.httpOnly,!name.endsWith('_csrf'));}
 assert(cookies.every(c=>!c.name.startsWith('__Host-grs_pilot_')&&!c.name.startsWith('__Host-grs_preview_')));
 assert.equal(await ui.page.evaluate(()=>localStorage.length+sessionStorage.length),0);
}
async function gateLogout(env,ui,actor,stage){
 stage('gate logout current active session');const before=await env.sessionEvidence(actor.identityId);assert.equal(before.active,1);
 await env.waitBudget();
 stage('gate logout browser opaque redirect');
 const result=await ui.page.evaluate(async()=>{
  const key='__Host-grs_edge_csrf=',matches=document.cookie.split(';').map(v=>v.trim()).filter(v=>v.startsWith(key));
  if(matches.length!==1)throw Error('FIXTURE_REFUSED');
  const r=await fetch('/access/logout',{method:'POST',headers:{'Content-Type':'application/json','X-GRS-Pilot':'1','X-GRS-CSRF':matches[0].slice(key.length)},credentials:'same-origin',cache:'no-store',redirect:'manual',body:'{}'});
  return r.type;
 });
 assert.equal(result,'opaqueredirect');
 stage('gate logout actual signed response status and origin');const evidence=env.takeLogoutEvidence();
 assert.equal(evidence.status,303);assert.equal(evidence.locationMatches,true);assert.equal(evidence.originMatches,true);assert.equal(evidence.pilotPresent,true);assert.equal(evidence.csrfPresent,true);assert.equal(evidence.sessionPresent,true);
 stage('gate logout actual eight deletion header names and flags');
 const expected=['access','operator','session','csrf','ceremony','ceremony_csrf','account','account_csrf'].map(x=>'__Host-grs_edge_'+x).sort();
 assert.equal(evidence.cookieCount,8);assert.equal(evidence.exactDeletionLines,true);assert.deepEqual(evidence.names,expected);
 stage('gate logout browser cookie jar cleared');assert(!(await ui.context.cookies()).some(c=>expected.includes(c.name)));
 stage('gate logout server-side session revoked');const after=await env.sessionEvidence(actor.identityId);assert.equal(after.active,0);assert.equal(after.revoked,before.revoked+1);
 stage('gate logout subsequent session denied');denied(await env.call(ui.page,p+'/session'));assert.equal(env.metrics().gateLogoutCount,1);
}
async function flow(run){
 let env,stage='startup';const actors=[];
 try{env=await openCanonicalEdgeBrowser();await run(env,actors,v=>{stage=v;});const stats=env.metrics();assert.equal(stats.external,0);assert.equal(stats.pageErrors,0);assert(stats.originCalls>0);}
 catch{throw Error('F4 canonical browser refused at '+stage);}
 finally{for(const a of actors)a.seed.fill(0);await env?.close();}
}
test('guarded full edge owner/password/TOTP/passkey registration, login, revoke and logout',{timeout:900000},async()=>flow(async(env,actors,stage)=>{
 stage('owner bootstrap');const {owner,ctx}=await bootstrap(env,actors);const ui=owner.ui;await verifiedCookies(ui);
 stage('virtual authenticator');const cdp=await ui.context.newCDPSession(ui.page);await cdp.send('WebAuthn.enable');const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
 try{
  stage('passkey registration');const reg=good(await env.call(ui.page,p+'/passkeys/register/options',{password:owner.password,authenticatorCode:await fresh(env,owner),label:'Synthetic browser passkey'}));assert.equal(reg.options.rp.id,new URL(env.origin).hostname);
  const wrong={...reg.options,rp:{...reg.options.rp,id:'grs-canonical-edge-preview-fixture.onrender.com'}};
  await assert.rejects(webAuthn(ui.page,wrong,true));const credential=await webAuthn(ui.page,reg.options,true);good(await env.call(ui.page,p+'/passkeys/register/verify',{response:credential}));
  denied(await env.call(ui.page,p+'/passkeys/register/verify',{response:credential}));
  stage('logout and passkey sign-in');good(await env.call(ui.page,p+'/logout',{}));assert(!(await ui.context.cookies()).some(c=>c.name==='__Host-grs_edge_session'));
  const challenge=good(await env.call(ui.page,p+'/passkeys/login/options',{email:owner.email}));assert.equal(challenge.options.rpId,new URL(env.origin).hostname);
  const assertion=await webAuthn(ui.page,challenge.options,false);good(await env.call(ui.page,p+'/passkeys/login/verify',{email:owner.email,response:assertion}));denied(await env.call(ui.page,p+'/passkeys/login/verify',{email:owner.email,response:assertion}));
  assert.equal(good(await env.call(ui.page,p+'/context/'+ctx.institutionId)).role,'InstitutionAdmin');
  stage('passkey revoke');good(await env.call(ui.page,p+'/passkeys/revoke',{credentialId:credential.id,password:owner.password,authenticatorCode:await fresh(env,owner)}));assert(!(await ui.context.cookies()).some(c=>c.name==='__Host-grs_edge_session'));
  const next=good(await env.call(ui.page,p+'/passkeys/login/options',{email:owner.email})),revoked=await webAuthn(ui.page,next.options,false);denied(await env.call(ui.page,p+'/passkeys/login/verify',{email:owner.email,response:revoked}));
  stage('password login after passkey revoke');await login(env,ui,owner);stage('password login restored edge cookies');await verifiedCookies(ui);await gateLogout(env,ui,owner,stage);
 }finally{await cdp.send('WebAuthn.removeVirtualAuthenticator',{authenticatorId});await cdp.detach();}
}));
test('guarded full edge onboarding, student grievance lifecycle, role and wrong-scope denial',{timeout:1200000},async()=>flow(async(env,actors,stage)=>{
 stage('owner bootstrap');const {owner,op,ctx}=await bootstrap(env,actors),org=ctx.institutionId;
 stage('student account and approval');const student=await provision(env,op,fixtureEmail(ctx,'student'),actors);await enroll(env,op,ctx,owner,student);
 stage('student grievance submission');const studentBase=scoped(org,'student'),staffBase=scoped(org,'staff'),title='Synthetic school concern',description='Synthetic transport-only grievance. No real student material.';
 const created=good(await env.call(student.ui.page,studentBase,{title,description,category:'technology'}),201);assert.equal(created.revision,0);
 denied(await env.call(student.ui.page,scoped(randomBytes(12).toString('hex'),'student')+'/'+created.id));denied(await env.call(student.ui.page,staffBase+'/'+created.id));
 const staff={};
 for(const [role,email] of [['Triage',fixtureEmail(ctx,'triage')],['Resolver',fixtureEmail(ctx,'resolver')],['Supervisor',fixtureEmail(ctx,'supervisor')],['Auditor',fixtureEmail(ctx,'auditor')]]){
  stage('staff onboarding '+role);const a=await provision(env,op,email,actors);await invite(env,op,ctx,owner,a,role);staff[role]=a;
 }
 const endpoint=staffBase+'/'+created.id+'/transition';
 const transition=async(a,action,expectedRevision,input)=>good(await env.call(a.ui.page,endpoint,{action,expectedRevision,input}));
 stage('triage and assignment');denied(await env.call(staff.Triage.ui.page,scoped(randomBytes(12).toString('hex'),'staff')+'/'+created.id));const tri=await transition(staff.Triage,'triage',0,{priority:'urgent'});assert.equal(tri.revision,1);
 denied(await env.call(staff.Triage.ui.page,endpoint,{action:'assign',expectedRevision:1,input:{assigneeId:randomBytes(12).toString('hex')}}));
 const assignment=await transition(staff.Triage,'assign',1,{assigneeId:staff.Resolver.identityId});assert.equal(assignment.revision,2);
 stage('resolver and supervisor approval');assert.equal((await transition(staff.Resolver,'start',2,{})).revision,3);
 assert.equal((await transition(staff.Resolver,'propose_resolution',3,{note:'Synthetic internal proposal'})).revision,4);
 denied(await env.call(staff.Resolver.ui.page,endpoint,{action:'approve_resolution',expectedRevision:4,input:{note:'Forbidden approval'}}));
 assert.equal((await transition(staff.Supervisor,'approve_resolution',4,{note:'Synthetic approved resolution'})).revision,5);
 stage('student redaction and audit');const detail=good(await env.call(student.ui.page,studentBase+'/'+created.id));assert.equal(detail.revision,5);assert(!JSON.stringify(detail).includes('Synthetic internal proposal'));assert(JSON.stringify(detail).includes('Synthetic approved resolution'));
 const audit=good(await env.call(staff.Auditor.ui.page,staffBase+'/'+created.id+'/audit'));assert.equal(audit.events.length,6);assert(audit.events.every(e=>!Object.hasOwn(e,'note')&&!Object.hasOwn(e,'actorId')&&!Object.hasOwn(e,'studentMessage')));
 denied(await env.call(student.ui.page,staffBase+'/'+created.id+'/audit'));
 stage('actual owner enrollment revoke');const relation=student.roleContext;good(await env.call(owner.ui.page,m+'/revoke',{institutionId:org,kind:'student',relationId:relation.enrollmentId,expectedRevision:relation.revision,...await credentials(env,owner)}));
 denied(await env.call(student.ui.page,studentBase+'/'+created.id));denied(await env.call(student.ui.page,m+'/context/'+org+'/student'));
 stage('session logout');for(const a of [owner,...Object.values(staff)]){await verifiedCookies(a.ui);good(await env.call(a.ui.page,p+'/logout',{}));denied(await env.call(a.ui.page,p+'/session'));}
}));
