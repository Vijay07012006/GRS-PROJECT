'use strict';
const express=require('express'),helmet=require('helmet'),{rateLimit}=require('express-rate-limit'),{createHmac,timingSafeEqual,randomBytes}=require('node:crypto');
const {openDisposable,closeDisposable}=require('./production-migration-disposable'),{migrate}=require('./production-identity-migration');
const {createCanonicalPilotAuth}=require('./production-auth-core'),{createCanonicalPilotHttp,COOKIE,cookieValue}=require('./production-auth-http');
const {createOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery'),{createProvisioningCapture}=require('./production-account-provisioning'),{createMembershipCapture}=require('./production-memberships'),{createAccountSecurityCapture}=require('./production-account-security');
const {fixtureMaterial,createPreviewCapture,ensureFixtureSchool,issuePreviewProof,fixtureEmails,readPreviewAssets,page,CSS,OP_HTML,OP_JS}=require('./hosted-preview-runtime');
const {exact}=require('./policy');
const {hasEdgePreviewEnv}=require('../config/production-reservation');
const ACCESS_COOKIE='__Host-grs_local_preview_access',OPERATOR_COOKIE='__Host-grs_local_preview_operator',TTL=8*60*60000;
const options={httpOnly:true,secure:true,sameSite:'strict',path:'/'};
const refuse=()=>{throw Error('Local synthetic preview refused');};
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const KEYS=['GRS_LOCAL_PREVIEW_CONFIRMATION','GRS_LOCAL_PREVIEW_PORT','GRS_LOCAL_PREVIEW_ACCESS_KEY','GRS_LOCAL_PREVIEW_OPERATOR_KEY'];
function readLocalPreviewConfig(env){
 if(!env||hasEdgePreviewEnv(env)||env.NODE_ENV==='production'||env.RENDER!==undefined||env.RENDER_EXTERNAL_URL!==undefined||env.GRS_LOCAL_PREVIEW_CONFIRMATION!=='LOCAL_SYNTHETIC_ONLY_V8'||Object.keys(env).some(k=>k.startsWith('GRS_LOCAL_PREVIEW_')&&!KEYS.includes(k)||k.startsWith('GRS_PREVIEW_')||k.startsWith('GRS_PILOT_')||k.startsWith('GRS_BREVO_')||k.startsWith('GRS_STAGING_')||k.startsWith('GRS_MFA_')||k.startsWith('GRS_STUDENT_MFA_')||k.startsWith('GRS_REQUIRE_')||['MONGO_URI','JWT_SECRET','FRONTEND_URL','GRS_CANONICAL_PILOT_MODE','GRS_CANONICAL_PREVIEW_MODE','GRS_HOSTED_STAGING_ENABLED','GRS_WORKFLOW_ENABLED','PUBLIC_REGISTRATION_ENABLED'].includes(k)))refuse();
 const access=env.GRS_LOCAL_PREVIEW_ACCESS_KEY,operator=env.GRS_LOCAL_PREVIEW_OPERATOR_KEY,port=Number(env.GRS_LOCAL_PREVIEW_PORT??'4080');
 if(!hex(access)||!hex(operator)||access===operator||typeof (env.GRS_LOCAL_PREVIEW_PORT??'4080')!=='string'||! /^[1-9][0-9]{3,4}$/.test(env.GRS_LOCAL_PREVIEW_PORT??'4080')||!Number.isSafeInteger(port)||port<1024||port>65535||port===27029)refuse();
 return Object.freeze({origin:'http://localhost:'+port,port,access,operator});
}
function directLocalRequest(req,config){return ['127.0.0.1','::ffff:127.0.0.1'].includes(req.socket?.remoteAddress)&&req.get('host')===new URL(config.origin).host&&!['forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto','x-forwarded-port','x-real-ip'].some(k=>req.get(k)!==undefined)&&(req.get('origin')===undefined||req.get('origin')===config.origin);}
function localGate(config,clock=Date.now){
 const keys={access:Buffer.from(config.access,'hex'),operator:Buffer.from(config.operator,'hex')},names={access:ACCESS_COOKIE,operator:OPERATOR_COOKIE};let closed=false;
 const mac=(kind,value)=>createHmac('sha256',keys[kind]).update('grs:local-preview:v8:'+config.origin+':'+kind+':'+value).digest('hex');
 const issue=(kind,provided)=>{const now=clock();if(closed||!Object.hasOwn(keys,kind)||!hex(provided)||!Number.isSafeInteger(now)||now<0||!timingSafeEqual(keys[kind],Buffer.from(provided,'hex')))refuse();const v=(now+TTL)+'.'+randomBytes(16).toString('hex');return v+'.'+mac(kind,v);};
 const verify=(kind,header)=>{try{if(closed||!Object.hasOwn(keys,kind)||typeof header!=='string'||header.length>4096)return false;const name=names[kind],matches=header.split(';').map(x=>x.trim()).filter(x=>x.split('=')[0].trim()===name);if(matches.length!==1||!matches[0].startsWith(name+'='))return false;const token=matches[0].slice(name.length+1);if(! /^\d{12,15}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(token))return false;const [expires,nonce,sig]=token.split('.'),now=clock();return Number.isSafeInteger(now)&&now<Number(expires)&&Number(expires)-now<=TTL&&timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(mac(kind,expires+'.'+nonce),'hex'));}catch{return false;}};
 return Object.freeze({issue,verify,close(){closed=true;Object.values(keys).forEach(k=>k.fill(0));}});
}
async function openLocalPreviewRuntime(env,{clock=Date.now,assetRoot}={}){
 const config=readLocalPreviewConfig(env),assets=readPreviewAssets(assetRoot),f=fixtureMaterial(randomBytes(32).toString('hex')),capture=createPreviewCapture(clock),gate=localGate(config,clock);let disposable,core;
 try{
  // No URI/connector override, no hosted preview capability and no external
  // environment. The existing disposable guard owns a fresh random DB.
  disposable=await openDisposable();const {connection,marker,db}=disposable;await migrate(connection,marker);
  const materials=['session','mfa','ceremony','rate','mailbox-proof','membership-proof','provisioning','account-proof'].map(f.derive);
  try{core=await createCanonicalPilotAuth({connection,marker,sessionKey:materials[0],mfaKey:materials[1],ceremonyKey:materials[2],rateKey:materials[3],platformGovernancePublicKey:f.keys.platform.publicKey,mailboxPublicKey:f.keys.mailbox.publicKey,mailboxPrivateKey:f.keys.mailbox.privateKey,mailboxProofKey:materials[4],mailboxDelivery:createOwnerMailboxCapture({capture:capture.capture}),membershipProofKey:materials[5],membershipDelivery:createMembershipCapture(capture.capture),provisioningMaterial:materials[6],provisioningDelivery:createProvisioningCapture(capture.capture),accountProofKey:materials[7],accountDelivery:createAccountSecurityCapture(capture.capture),passkeyOrigin:config.origin,clock});}finally{materials.forEach(m=>m.fill(0));}
  await ensureFixtureSchool(core,db,f,clock);
  const app=express(),pilot=createCanonicalPilotHttp({core,origin:config.origin});app.disable('x-powered-by');app.set('trust proxy',false);
  app.use(helmet({strictTransportSecurity:false,contentSecurityPolicy:{directives:{defaultSrc:["'none'"],scriptSrc:["'self'"],styleSrc:["'self'"],imgSrc:["'self'","data:"],fontSrc:["'self'"],connectSrc:["'self'"],frameAncestors:["'none'"],formAction:["'self'"],baseUri:["'none'"],upgradeInsecureRequests:null}}}));
  app.use((req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');res.set('X-Robots-Tag','noindex, nofollow, noarchive');if(!directLocalRequest(req,config))return res.status(403).json({error:'UNAVAILABLE'});next();});
  const opened=(req,kind)=>gate.verify(kind,req.get('cookie')),access=(req,res,next)=>opened(req,'access')?next():req.method==='GET'&&!req.path.startsWith('/api/')&&req.accepts('html')?res.redirect(303,'/access'):res.status(403).json({error:'UNAVAILABLE'});
  const limit=rateLimit({windowMs:15*60000,limit:10,keyGenerator:()=> 'local-preview',standardHeaders:'draft-8',legacyHeaders:false,passOnStoreError:false,message:{error:'THROTTLED'}}),form=express.urlencoded({extended:false,limit:'1kb',parameterLimit:1});
  const unlock=kind=>(req,res)=>{try{if(req.get('origin')!==config.origin||!req.is('application/x-www-form-urlencoded')||!exact(req.body,['key']))refuse();res.cookie(kind==='access'?ACCESS_COOKIE:OPERATOR_COOKIE,gate.issue(kind,req.body.key),{...options,maxAge:TTL});return res.redirect(303,kind==='access'?'/preview':'/operator');}catch{return res.status(403).json({error:'UNAVAILABLE'});}};
  // Native form POST with no-referrer serializes Origin as null. Preserve the
  // exact-origin CSRF gate: these documents omit cross-origin referrers but
  // preserve same-origin navigation. All other responses remain no-referrer.
  app.get('/access',(_req,res)=>res.set('Referrer-Policy','same-origin').type('html').send(page('access')));app.post('/access',limit,form,unlock('access'));app.get('/preview-gate.css',(_req,res)=>res.type('css').send(CSS));app.get('/',(_req,res)=>res.redirect(303,'/preview'));app.use(access);
  app.get('/operator',(req,res)=>res.set('Referrer-Policy','same-origin').type('html').send(opened(req,'operator')?OP_HTML:page('operator')));app.post('/operator',limit,form,unlock('operator'));
  app.post('/access/logout',async(req,res)=>{try{if(req.get('origin')!==config.origin)refuse();const bearer=cookieValue(req.get('cookie'),COOKIE.session);if(bearer){const csrf=cookieValue(req.get('cookie'),COOKIE.csrf),header=req.get('x-grs-csrf');if(req.get('x-grs-pilot')!=='1'||!csrf||typeof header!=='string'||header.length!==csrf.length||!timingSafeEqual(Buffer.from(header),Buffer.from(csrf)))refuse();await core.logout(bearer,header);}for(const name of [ACCESS_COOKIE,OPERATOR_COOKIE,...Object.values(COOKIE)])res.clearCookie(name,{...options,httpOnly:!name.includes('csrf')});return res.redirect(303,'/access');}catch{return res.status(403).json({error:'UNAVAILABLE'});}});
  app.get('/preview',(_req,res)=>res.sendFile(assets.index));app.get('/preview-assets/*asset',(req,res)=>{const name=Array.isArray(req.params.asset)?req.params.asset.join('/'):req.params.asset,file=assets.allowed.get(name);return file?res.sendFile(file):res.status(404).json({error:'NOT_FOUND'});});
  const operator=(req,res,next)=>opened(req,'operator')?next():res.status(403).json({error:'UNAVAILABLE'});
  app.get('/preview-operator.js',operator,(_req,res)=>res.type('application/javascript').send(OP_JS));app.use('/api/preview/operator',operator,rateLimit({windowMs:60000,limit:40,keyGenerator:()=> 'local-operator',standardHeaders:'draft-8',legacyHeaders:false,passOnStoreError:false,message:{error:'THROTTLED'}}),(req,res,next)=>{if(req.get('x-grs-preview-operator')!=='1'||req.get('sec-fetch-site')!==undefined&&req.get('sec-fetch-site')!=='same-origin'||req.method==='POST'&&(req.get('origin')!==config.origin||!req.is('application/json')))return res.status(403).json({error:'UNAVAILABLE'});next();},express.json({limit:'4kb',strict:true}));
  app.get('/api/preview/operator/context',(_req,res)=>res.json({syntheticOnly:true,institutionId:f.institutionId,departmentId:f.departmentId,emails:fixtureEmails}));app.post('/api/preview/operator/mailbox',(req,res)=>{try{return res.json(capture.take(req.body));}catch{return res.status(403).json({error:'UNAVAILABLE'});}});app.post('/api/preview/operator/proof',async(req,res)=>{try{return res.json(await issuePreviewProof(db,f,req.body,clock));}catch{return res.status(403).json({error:'UNAVAILABLE'});}});
  app.use(pilot);app.use((error,_req,res,_next)=>res.status(error?.type==='entity.too.large'?413:400).json({error:'UNAVAILABLE'}));let closed=false;
  return {app,port:config.port,origin:config.origin,scope:'local-synthetic-preview',close:async()=>{if(closed)return;closed=true;core.dispose();capture.dispose();f.dispose();gate.close();return closeDisposable(disposable,{drop:true,requireDrop:true});}};
 }catch{core?.dispose();capture.dispose();f.dispose();gate.close();if(disposable)await closeDisposable(disposable,{drop:true,requireDrop:true}).catch(()=>{});refuse();}
}
module.exports={readLocalPreviewConfig,directLocalRequest,localGate,openLocalPreviewRuntime,ACCESS_COOKIE,OPERATOR_COOKIE};
