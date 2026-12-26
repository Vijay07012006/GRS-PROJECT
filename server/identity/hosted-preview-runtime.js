'use strict';
const express=require('express'),helmet=require('helmet'),{rateLimit}=require('express-rate-limit'),fs=require('node:fs'),path=require('node:path');
const {createHmac,createPrivateKey,createPublicKey,randomBytes,sign}=require('node:crypto'),{Types:{ObjectId}}=require('mongoose');
const {openHostedPreviewContext,assertHostedPreviewContext,authorizeHostedPreviewIngress,verifyHostedPreviewGate,issueHostedPreviewGate,ACCESS_COOKIE,OPERATOR_COOKIE,GATE_TTL}=require('./hosted-preview-context');
const {createCanonicalPilotAuth}=require('./production-auth-core'),{createCanonicalPilotHttp,COOKIE,cookieValue}=require('./production-auth-http');
const {governancePayload,keyString,COMMAND_TTL}=require('./production-registry'),{proofPayload,PROOF_TTL}=require('./production-owner-proof');
const {createOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {createProvisioningCapture,provisioningPayload,TTL}=require('./production-account-provisioning');
const {createMembershipCapture,eligibilityPayload}=require('./production-memberships');
const {createAccountSecurityCapture}=require('./production-account-security');
const {ACTIVATION_WINDOW_MS}=require('./pending-student-review-policy');
const {exact,syntheticKey}=require('./policy');
const refuse=()=>{throw Error('Private preview unavailable');};
const COOKIE_OPTIONS={httpOnly:true,secure:true,sameSite:'strict',path:'/'};
const fixtureEmails=Object.freeze(['owner','triage','resolver','supervisor','auditor','student','student-new'].map(x=>x+'@grs-preview.invalid'));
const label=(name)=>'GRS Synthetic '+name;
const PURPOSES=new Set(['mailbox-owner-possession','staff-account','student-account','staff-invite-email-verification','student-email-verification','canonical-email-change-old','canonical-email-change-new']);
function fixtureMaterial(seed){
 const key=Buffer.from(seed,'hex');const derive=l=>createHmac('sha256',key).update('grs:hosted-preview-fixture:v8:'+l).digest();
 // RFC 8410 Ed25519 PKCS#8 seed encoding. All material is purpose-separated
 // from a preview-only seed, never shared with real-school signing keys.
 const pair=l=>{const raw=derive('signer:'+l);try{const privateKey=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),raw]),type:'pkcs8',format:'der'});return {privateKey,publicKey:createPublicKey(privateKey)};}finally{raw.fill(0);}};
 const institutionId=derive('school').subarray(0,12).toString('hex'),departmentId=derive('department').subarray(0,12).toString('hex');
 const keys=Object.fromEntries(['platform','mailbox','owner','provisioning','eligibility'].map(k=>[k,pair(k)]));return {institutionId,departmentId,keys,derive,dispose:()=>key.fill(0)};
}
function createPreviewCapture(clock=Date.now){
 const messages=new Map(),clean=()=>{for(const [k,v] of messages)if(v.expiresAt<=clock())messages.delete(k);};
 return {capture(m){clean();if(!m||!fixtureEmails.includes(m.email)||!PURPOSES.has(m.purpose)||typeof m.otp!=='string'||! /^\d{6}$/.test(m.otp)||!Number.isSafeInteger(m.expiresAt)||m.expiresAt<=clock()||m.expiresAt-clock()>600000||messages.size>=40)return false;messages.set(m.purpose+':'+m.email,{otp:m.otp,expiresAt:m.expiresAt});return true;},take(body){clean();if(!exact(body,['email','purpose'])||!fixtureEmails.includes(body.email)||!PURPOSES.has(body.purpose))refuse();const k=body.purpose+':'+body.email,v=messages.get(k);messages.delete(k);if(!v)refuse();return {code:v.otp,expiresAt:v.expiresAt,syntheticOnly:true};},dispose(){messages.clear();}};
}
async function ensureFixtureSchool(core,db,f,clock){
 const institutionId=f.institutionId,departmentId=f.departmentId,inst=new ObjectId(institutionId),dept=new ObjectId(departmentId),tables=['pilot_institutions','pilot_departments','pilot_school_signers'];
 const counts=await Promise.all(tables.map(n=>db.collection(n).countDocuments({},{limit:8})));
 const command=async(action,fields)=>{const issuedAt=clock(),p={action,institutionId,departmentId:null,purpose:null,publicKey:null,label:null,expectedRevision:null,commandId:randomBytes(32).toString('base64url'),issuedAt,expiresAt:issuedAt+COMMAND_TTL,...fields};return core.registry.apply({payload:p,signature:sign(null,governancePayload(p),f.keys.platform.privateKey).toString('base64url')});};
 if(counts.every(n=>n===0)){
  await command('register-school',{label:label('School')});await command('register-department',{departmentId,label:label('Department')});
  for(const purpose of ['owner','provisioning','eligibility'])await command('set-signer',{purpose,publicKey:keyString(f.keys[purpose].publicKey)});
 }else if(counts.join(',')!=='1,1,3')refuse();
 const school=await db.collection(tables[0]).findOne({_id:inst,active:true,label:label('School'),revision:0}),department=await db.collection(tables[1]).findOne({_id:dept,institutionId:inst,active:true,label:label('Department'),revision:0});if(!school||!department)refuse();
 for(const purpose of ['owner','provisioning','eligibility'])if(!await db.collection(tables[2]).findOne({institutionId:inst,purpose,active:true,revision:0,publicKey:keyString(f.keys[purpose].publicKey)}))refuse();
}
async function issuePreviewProof(db,f,body,clock){
 if(!body||!['owner','provisioning','eligibility'].includes(body.kind))refuse();const now=clock();let payload,key,encode;
 if(body.kind==='owner'){
  if(!exact(body,['kind','email','ceremonyId'])||body.email!==fixtureEmails[0]||typeof body.ceremonyId!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(body.ceremonyId))refuse();
  const row=await db.collection('pilot_owner_ceremonies').findOne({institutionId:new ObjectId(f.institutionId),email:body.email,ceremonyId:body.ceremonyId,state:'prepared',consumedAt:null,expiresAt:{$gt:new Date(now)}});if(!row)refuse();
  payload={purpose:'institution-owner-approval',institutionId:f.institutionId,email:body.email,ceremonyId:body.ceremonyId,issuedAt:now,expiresAt:now+PROOF_TTL};key=f.keys.owner.privateKey;encode=proofPayload;
 }else if(body.kind==='provisioning'){
  if(!exact(body,['kind','email','purpose'])||!fixtureEmails.slice(1).includes(body.email)||body.purpose!==(body.email.startsWith('student')?'student-account':'staff-account'))refuse();
  payload={purpose:body.purpose,institutionId:f.institutionId,email:body.email,approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+TTL};key=f.keys.provisioning.privateKey;encode=provisioningPayload;
 }else{
  if(!exact(body,['kind','pendingId','decision'])||! /^[a-f0-9]{24}$/.test(body.pendingId)||!['approve','deny'].includes(body.decision))refuse();
  const pending=await db.collection('pilot_pending').findOne({_id:new ObjectId(body.pendingId),institutionId:new ObjectId(f.institutionId),departmentId:new ObjectId(f.departmentId),state:'email_verified'});if(!pending||!fixtureEmails.slice(5).includes(pending.email))refuse();
  const account=await db.collection('pilot_accounts').findOne({_id:pending.identityId,canonicalEmail:pending.email,emailRevision:pending.emailRevision,sessionVersion:pending.sessionVersion,disabled:false});if(!account)refuse();
  payload={institutionId:f.institutionId,departmentId:f.departmentId,pendingId:body.pendingId,identityId:String(account._id),email:pending.email,emailRevision:account.emailRevision,sessionVersion:account.sessionVersion,expectedRevision:pending.revision,decision:body.decision,reason:body.decision==='approve'?'enrollment_verified':'ineligible',issuedAt:now,expiresAt:now+ACTIVATION_WINDOW_MS};key=f.keys.eligibility.privateKey;encode=eligibilityPayload;
 }
 return {payload,signature:sign(null,encode(payload),key).toString('base64url')};
}
// Exact manifest assets only, no arbitrary directory/static mount or legacy app.
function readPreviewAssets(root=path.resolve(__dirname,'../../client/dist-preview')){
 const base=fs.realpathSync(root),manifest=JSON.parse(fs.readFileSync(path.join(base,'.vite/manifest.json'),'utf8')),allowed=new Map();
 if(!manifest||typeof manifest!=='object'||Array.isArray(manifest)||Object.keys(manifest).length<1||Object.keys(manifest).length>200)refuse();
 const get=name=>{if(typeof name!=='string'||! /^assets\/[A-Za-z0-9_.-]+\.(?:js|css|woff2|png|svg)$/.test(name))refuse();const absolute=path.join(base,name),real=fs.realpathSync(absolute);if(real!==absolute||!real.startsWith(base+path.sep)||!fs.statSync(real).isFile()||fs.statSync(real).size>5000000)refuse();return real;};
 for(const v of Object.values(manifest)){if(!v||typeof v!=='object')refuse();for(const n of [v.file,...(v.css||[]),...(v.assets||[])])allowed.set(n,get(n));}
 const index=path.join(base,'index.html');if(fs.realpathSync(index)!==index||!fs.statSync(index).isFile()||fs.statSync(index).size>20000)refuse();return {index,allowed};
}
const page=(kind)=>`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GRS private synthetic preview</title><link rel="stylesheet" href="/preview-gate.css"><main><h1>${kind==='access'?'Private GRS preview':'Preview operator access'}</h1><p>Fictional school and test accounts only. Never paste real student records, credentials or emails.</p><form method="post" action="/${kind}"><label for="key">${kind==='access'?'Preview access key':'Separate operator key'}</label><input id="key" name="key" type="password" required autocomplete="off" maxlength="64"><button type="submit">Continue</button></form></main></html>`;
const CSS='body{font:16px system-ui,sans-serif;background:#f1f5f9;color:#0f172a;margin:0}main{max-width:640px;margin:8vh auto;padding:28px;background:white;border:1px solid #cbd5e1;border-radius:16px}label,input,button,textarea,select{display:block;box-sizing:border-box;width:100%;margin:12px 0;font:inherit}input,textarea,select,button{padding:12px;border:1px solid #94a3b8;border-radius:8px}button{background:#155e75;color:white;cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#155e75}@media(max-width:680px){main{margin:16px;padding:18px}}';
const OP_HTML='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Synthetic preview operator</title><link rel="stylesheet" href="/preview-gate.css"><main><h1>Synthetic operator</h1><p>Only fictional preview accounts. Codes are shown once, expire, and may not survive a restart. No external email.</p><p><a href="/preview">Return to preview</a></p><h2>Fixture context</h2><pre id="context"></pre><h2>Read captured test code</h2><form id="mail"><label>Email<select name="email" class="emails"></select></label><label>Purpose<select name="purpose"><option>mailbox-owner-possession</option><option>staff-account</option><option>student-account</option><option>staff-invite-email-verification</option><option>student-email-verification</option><option>canonical-email-change-old</option><option>canonical-email-change-new</option></select></label><button>Read once</button></form><h2>Issue synthetic approval receipt</h2><form id="proof"><label>Kind<select name="kind"><option>owner</option><option>provisioning</option><option>eligibility</option></select></label><label>Email<select name="email" class="emails"></select></label><label>Ceremony ID (owner only)<input name="ceremonyId"></label><label>Purpose (provisioning only)<select name="purpose"><option>staff-account</option><option>student-account</option></select></label><label>Pending ID (eligibility only)<input name="pendingId"></label><label>Decision (eligibility only)<select name="decision"><option>approve</option><option>deny</option></select></label><button>Issue receipt</button></form><pre role="status" id="result"></pre><script src="/preview-operator.js" defer></script></main></html>';
const OP_JS=`'use strict';const call=async(path,body)=>{const r=await fetch('/api/preview/operator/'+path,{method:body?'POST':'GET',headers:{'X-GRS-Preview-Operator':'1',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});if(!r.ok)throw Error('Unavailable');return r.json()};const out=document.getElementById('result');call('context').then(x=>{document.getElementById('context').textContent=JSON.stringify(x,null,2);for(const select of document.querySelectorAll('.emails'))for(const v of x.emails){const o=document.createElement('option');o.textContent=v;o.value=v;select.append(o)}}).catch(()=>out.textContent='Unavailable');for(const id of ['mail','proof'])document.getElementById(id).addEventListener('submit',async e=>{e.preventDefault();out.textContent='Working…';const b=Object.fromEntries(new FormData(e.currentTarget));const data=id==='mail'?b:b.kind==='owner'?{kind:b.kind,email:b.email,ceremonyId:b.ceremonyId}:b.kind==='provisioning'?{kind:b.kind,email:b.email,purpose:b.purpose}:{kind:b.kind,pendingId:b.pendingId,decision:b.decision};try{out.textContent=JSON.stringify(await call(id==='mail'?'mailbox':'proof',data),null,2)}catch{out.textContent='Unavailable. Check fixture state and expiry.'}});`;
async function openHostedPreviewRuntime(env,{connect,clock=Date.now,assetRoot}={}){
 const opened=await openHostedPreviewContext(env,{connect,clock}),{context,connection,config}=opened,f=fixtureMaterial(config.seed),capture=createPreviewCapture(clock);let core;
 try{
  const assets=readPreviewAssets(assetRoot),db=connection.db;
  const materials=['session','mfa','ceremony','rate','mailbox-proof','membership-proof','provisioning','account-proof'].map(f.derive);
  try{core=await createCanonicalPilotAuth({connection,previewContext:context,sessionKey:materials[0],mfaKey:materials[1],ceremonyKey:materials[2],rateKey:materials[3],platformGovernancePublicKey:f.keys.platform.publicKey,mailboxPublicKey:f.keys.mailbox.publicKey,mailboxPrivateKey:f.keys.mailbox.privateKey,mailboxProofKey:materials[4],mailboxDelivery:createOwnerMailboxCapture({capture:capture.capture}),membershipProofKey:materials[5],membershipDelivery:createMembershipCapture(capture.capture),provisioningMaterial:materials[6],provisioningDelivery:createProvisioningCapture(capture.capture),accountProofKey:materials[7],accountDelivery:createAccountSecurityCapture(capture.capture),passkeyOrigin:config.origin,clock});}finally{for(const m of materials)m.fill(0);}
  await ensureFixtureSchool(core,db,f,clock);
  const pilot=createCanonicalPilotHttp({core,origin:config.origin,previewContext:context,connection}),app=express();app.disable('x-powered-by');app.set('trust proxy',false);
  app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],scriptSrc:["'self'"],styleSrc:["'self'"],imgSrc:["'self'","data:"],fontSrc:["'self'"],connectSrc:["'self'"],frameAncestors:["'none'"],formAction:["'self'"],baseUri:["'none'"]}}}));
  const check=async(req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');res.set('X-Robots-Tag','noindex, nofollow, noarchive');try{if(!authorizeHostedPreviewIngress(context,connection,req)||(req.get('origin')!==undefined&&req.get('origin')!==config.origin))refuse();await assertHostedPreviewContext(context,connection);next();}catch{return res.status(403).json({error:'UNAVAILABLE'});}};app.use(check);
  const gate=(req,kind)=>verifyHostedPreviewGate(context,connection,kind,req.get('cookie'));
  const access=(req,res,next)=>gate(req,'access')?next():req.method==='GET'&&!req.path.startsWith('/api/')&&req.accepts('html')?res.redirect(303,'/access'):res.status(403).json({error:'UNAVAILABLE'});
  const limiter=rateLimit({windowMs:15*60000,limit:10,keyGenerator:()=> 'preview-global',standardHeaders:'draft-8',legacyHeaders:false,passOnStoreError:false,message:{error:'THROTTLED'}}),form=express.urlencoded({extended:false,limit:'1kb',parameterLimit:1});
  const unlock=kind=>async(req,res)=>{try{if(req.get('origin')!==config.origin||!req.is('application/x-www-form-urlencoded')||!exact(req.body,['key']))refuse();const token=issueHostedPreviewGate(context,connection,kind,req.body.key);res.cookie(kind==='access'?ACCESS_COOKIE:OPERATOR_COOKIE,token,{...COOKIE_OPTIONS,maxAge:GATE_TTL});res.redirect(303,kind==='access'?'/preview':'/operator');}catch{return res.status(403).json({error:'UNAVAILABLE'});}};
  // Native form POST with no-referrer serializes Origin as null. Preserve the
  // exact-origin CSRF gate: these documents omit cross-origin referrers but
  // preserve same-origin navigation. All other responses remain no-referrer.
  app.get('/access',(_req,res)=>res.set('Referrer-Policy','same-origin').type('html').send(page('access')));app.post('/access',limiter,form,unlock('access'));app.get('/preview-gate.css',(_req,res)=>res.type('css').send(CSS));
  app.get('/',(_req,res)=>res.redirect(303,'/preview'));app.use(access);
  app.get('/operator',(req,res)=>res.set('Referrer-Policy','same-origin').type('html').send(gate(req,'operator')?OP_HTML:page('operator')));app.post('/operator',limiter,form,unlock('operator'));
  app.post('/access/logout',async(req,res)=>{try{if(req.get('origin')!==config.origin)refuse();const bearer=cookieValue(req.get('cookie'),COOKIE.session);if(bearer){const csrf=cookieValue(req.get('cookie'),COOKIE.csrf),header=req.get('x-grs-csrf');if(req.get('x-grs-pilot')!=='1'||!csrf||typeof header!=='string'||header.length!==csrf.length||!require('node:crypto').timingSafeEqual(Buffer.from(header),Buffer.from(csrf)))refuse();await core.logout(bearer,header);}for(const name of [ACCESS_COOKIE,OPERATOR_COOKIE,...Object.values(COOKIE)])res.clearCookie(name,{...COOKIE_OPTIONS,httpOnly:!name.includes('csrf')});return res.redirect(303,'/access');}catch{return res.status(403).json({error:'UNAVAILABLE'});}});
  app.get('/preview',(_req,res)=>res.sendFile(assets.index));app.get('/preview-assets/*asset',(req,res)=>{const name=Array.isArray(req.params.asset)?req.params.asset.join('/'):req.params.asset,file=assets.allowed.get(name);if(!file)return res.status(404).json({error:'NOT_FOUND'});return res.sendFile(file);});
  const operator=(req,res,next)=>gate(req,'operator')?next():res.status(403).json({error:'UNAVAILABLE'});
  app.get('/preview-operator.js',operator,(_req,res)=>res.type('application/javascript').send(OP_JS));
  const apiLimit=rateLimit({windowMs:60000,limit:40,keyGenerator:()=> 'preview-operator',standardHeaders:'draft-8',legacyHeaders:false,passOnStoreError:false,message:{error:'THROTTLED'}});
  app.use('/api/preview/operator',operator,apiLimit,(req,res,next)=>{if(req.get('x-grs-preview-operator')!=='1'||req.get('sec-fetch-site')!==undefined&&req.get('sec-fetch-site')!=='same-origin'||req.method==='POST'&&(req.get('origin')!==config.origin||!req.is('application/json')))return res.status(403).json({error:'UNAVAILABLE'});next();},express.json({limit:'4kb',strict:true}));
  app.get('/api/preview/operator/context',(_req,res)=>res.json({syntheticOnly:true,institutionId:f.institutionId,departmentId:f.departmentId,emails:fixtureEmails}));
  app.post('/api/preview/operator/mailbox',(req,res)=>{try{res.json(capture.take(req.body));}catch{return res.status(403).json({error:'UNAVAILABLE'});}});
  app.post('/api/preview/operator/proof',async(req,res)=>{try{return res.json(await issuePreviewProof(db,f,req.body,clock));}catch{return res.status(403).json({error:'UNAVAILABLE'});}});
  app.use(pilot);app.use((error,_req,res,_next)=>res.status(error?.type==='entity.too.large'?413:400).json({error:'UNAVAILABLE'}));
  return {app,port:config.port,scope:'private-hosted-preview',close:async()=>{core.dispose();capture.dispose();f.dispose();await opened.close();}};
 }catch{core?.dispose();capture.dispose();f.dispose();await opened.close().catch(()=>{});refuse();}
}
module.exports={openHostedPreviewRuntime,fixtureMaterial,createPreviewCapture,readPreviewAssets,ensureFixtureSchool,issuePreviewProof,fixtureEmails,page,CSS,OP_HTML,OP_JS};
