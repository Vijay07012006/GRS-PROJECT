'use strict';
const express=require('express'),helmet=require('helmet'),{rateLimit}=require('express-rate-limit');
const {timingSafeEqual}=require('node:crypto');
const {exact}=require('./policy');
const {GRIEVANCE_REQUEST_BYTES,grievanceRequestLimit}=require('../workflow/grievance-transport-limits.mjs');
const COOKIE=Object.freeze({session:'__Host-grs_pilot_session',csrf:'__Host-grs_pilot_csrf',ceremony:'__Host-grs_pilot_ceremony',ceremonyCsrf:'__Host-grs_pilot_ceremony_csrf',account:'__Host-grs_pilot_account',accountCsrf:'__Host-grs_pilot_account_csrf'});
const cookieToken=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const denied=()=>Object.assign(new Error('REQUEST_REFUSED'),{code:'REQUEST_REFUSED'});
function cookieValue(header,name){
 if(header===undefined)return null;
 if(typeof header!=='string'||header.length>4096)throw denied();
 let found=null;
 for(const chunk of header.split(';')){
  const raw=chunk.trim(),at=raw.indexOf('='),key=at<0?raw:raw.slice(0,at).trim();
  if(key!==name)continue;
  const value=at<0?'':raw.slice(at+1);
  if(at<0||raw.slice(0,at)!==name)throw denied();
  if(found!==null||!cookieToken(value))throw denied();found=value;
 }
 return found;
}
function sessionToken(req){const token=cookieValue(req.get('cookie'),COOKIE.session);if(!token)throw denied();return token;}
function csrfToken(req){
 const cookie=cookieValue(req.get('cookie'),COOKIE.csrf),header=req.get('x-grs-csrf');
 if(!cookie||!cookieToken(header)||!timingSafeEqual(Buffer.from(cookie),Buffer.from(header)))throw denied();
 return header;
}
function ceremonyCsrf(req){const cookie=cookieValue(req.get('cookie'),COOKIE.ceremonyCsrf),header=req.get('x-grs-ceremony-csrf');if(!cookie||!cookieToken(header)||!timingSafeEqual(Buffer.from(cookie),Buffer.from(header)))throw denied();return header;}
function originContract(origin){
 let u;try{u=new URL(origin);}catch{throw denied();}
 if(u.origin!==origin||u.protocol!=='http:'||!['127.0.0.1','localhost'].includes(u.hostname)||!u.port||+u.port<1024||+u.port>65535||u.username||u.password)throw denied();
 return u;
}
function options(httpOnly){return {httpOnly,secure:true,sameSite:'strict',path:'/'};}
function clearSession(res){res.clearCookie(COOKIE.session,options(true));res.clearCookie(COOKIE.csrf,options(false));}
// Real HTTP adapter intentionally mounted only by disposable integration.
// Loopback HTTP transport is a test boundary; cookies remain Secure and no
// production cleartext listener is enabled. Future production mount must use
// exact TLS origin, independently reviewed proxy policy and auth config.
function createCanonicalPilotHttp(input={}){
 const {core,origin,previewContext,edgeContext,connection}=input;
 const preview=previewContext!==undefined,edge=edgeContext!==undefined;
 if(edge&&(preview||!exact(input,['core','origin','edgeContext','connection'])))throw denied();
 const edgeGuard=edge?require('./edge-preview-context'):null,edgeCookie=edge?require('./edge-cookie-contract'):null;
 const edgeReader=edge?require('../../edge/edge-request-bridge.mjs').readEdgeRequest:null;
 if(edge&&(!edgeGuard.isEdgePreviewContext(edgeContext,connection,origin)||typeof edgeReader!=='function'))throw denied();
 const verified=req=>{try{return edgeReader(req,edgeContext,connection);}catch{throw denied();}};
 const edgeCheck=fn=>{try{return fn();}catch{throw denied();}};
 const previewGuard=preview?require('./hosted-preview-context'):null;
 let target;if(edge){try{target=new URL(origin);if(target.origin!==origin||target.protocol!=='https:'||target.port||edgeGuard.edgePreviewConfig(edgeContext,connection).externalOrigin!==origin)throw denied();}catch{throw denied();}}else if(preview){if(!previewGuard.isHostedPreviewContext(previewContext,connection))throw denied();try{target=new URL(origin);if(target.origin!==origin||target.protocol!=='https:'||!require('../config/hosted-preview-config').PREVIEW_HOST.test(target.hostname)||target.port)throw denied();}catch{throw denied();}}else target=originContract(origin);
 if(!core||['prepareOwner','bootstrapOwner','login','currentSession','ownerContext','logout','revokeAll'].some(k=>typeof core[k]!=='function'))throw denied();
 if(core.passkeys&&core.passkeyOrigin!==origin)throw denied();
 // Edge core binding verifier belongs to the fixed core module; it cannot be
 // selected or provided by the caller. Reject legacy/fake core in edge mode.
 const coreBrand=require('./production-auth-core').isEdgeCanonicalPilotAuth;
 if(edge?typeof coreBrand!=='function'||!coreBrand(core,edgeContext,connection,origin):typeof coreBrand==='function'&&coreBrand(core))throw denied();
 const sessionRead=edge?req=>edgeCheck(()=>edgeCookie.readSession(verified(req).header('cookie'))):sessionToken;
 const csrfRead=edge?req=>edgeCheck(()=>{const v=verified(req);return edgeCookie.sessionProof(v.header('cookie'),v.header('x-grs-csrf')).csrf;}):csrfToken;
 const ceremonyRead=edge?req=>edgeCheck(()=>{const v=verified(req);return edgeCookie.ceremonyProof(v.header('cookie'),v.header('x-grs-ceremony-csrf'));}):null;
 const appendCookies=(res,lines)=>{for(const line of lines)res.append('Set-Cookie',line);};
 const sessionClear=edge?res=>appendCookies(res,edgeCookie.clearSessionCookies()):clearSession;
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
 app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"],formAction:["'none'"]}},strictTransportSecurity:preview||edge}));
 app.use(async(req,res,next)=>{
  res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');
  if(edge){
   // The raw launcher has already consumed the stream and verified the signed
   // request. Independently require the branded context and edge access gate.
   // This branch never reads raw forwarding, origin, cookie or body headers.
   try{
    const view=verified(req);if(view.method!==req.method||view.path!==req.path)throw denied();
    if(await edgeGuard.assertEdgePreviewContext(edgeContext,connection,origin)!==origin||verified(req)!==view)throw denied();
    const gate=edgeCookie.createEdgeGate({origin,accessKey:edgeGuard.edgePreviewContextMaterial(edgeContext,connection,'access'),operatorKey:edgeGuard.edgePreviewContextMaterial(edgeContext,connection,'operator')});
    try{if(!gate.verifyAccess(view.header('cookie')))throw denied();}finally{gate.close();}
    edgeCookie.parseEdgeCookies(view.header('cookie'));
    const ownerAsset=core.ownerMailbox&&view.method==='GET'&&['/owner','/owner.js','/owner.css','/owner-qr.js'].includes(view.path);
    if(ownerAsset){if(view.header('origin')!==undefined&&view.header('origin')!==origin||view.header('sec-fetch-site')!==undefined&&!['same-origin','none'].includes(view.header('sec-fetch-site')))throw denied();}
    else if(view.header('x-grs-pilot')!=='1'||view.header('sec-fetch-site')!==undefined&&view.header('sec-fetch-site')!=='same-origin'||view.header('origin')!==undefined&&view.header('origin')!==origin||view.method==='POST'&&view.header('origin')!==origin||view.method==='POST'&&(!view.header('content-type')?.startsWith('application/json')||!view.body||typeof view.body!=='object'||Array.isArray(view.body)))throw denied();
    // Existing canonical grievance/membership DTO helpers use req.get/query/body.
    // Bind these to the verified immutable view only; no stream re-emission,
    // no raw-header fallback, and no Express query/body parser in this mode.
    Object.defineProperties(req,{get:{value:name=>verified(req).header(name),configurable:true},header:{value:name=>verified(req).header(name),configurable:true},query:{value:view.query,configurable:true},body:{value:view.body,configurable:true}});
    return next();
   }catch{return res.status(403).json({error:'REQUEST_REFUSED'});}
  }
  if(preview){try{const checked=await previewGuard.assertHostedPreviewContext(previewContext,connection);if(checked.origin!==origin||!previewGuard.authorizeHostedPreviewIngress(previewContext,connection,req)||!previewGuard.verifyHostedPreviewGate(previewContext,connection,'access',req.get('cookie')))throw denied();}catch{return res.status(403).json({error:'REQUEST_REFUSED'});}}else if(!['127.0.0.1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress)||req.get('host')!==target.host||
   req.get('forwarded')||req.get('x-forwarded-host')||req.get('x-forwarded-proto')||req.get('x-forwarded-for')||req.get('x-forwarded-port')||req.get('x-real-ip'))return res.status(403).json({error:'REQUEST_REFUSED'});
  const originHeader=req.get('origin'),site=req.get('sec-fetch-site');
  const ownerAsset=core.ownerMailbox&&req.method==='GET'&&['/owner','/owner.js','/owner.css','/owner-qr.js'].includes(req.path);
  if(ownerAsset){if((originHeader!==undefined&&originHeader!==origin)||(site!==undefined&&!['same-origin','none'].includes(site)))return res.status(403).json({error:'REQUEST_REFUSED'});return next();}
  if(req.get('x-grs-pilot')!=='1')return res.status(403).json({error:'REQUEST_REFUSED'});
  if((site!==undefined&&site!=='same-origin')||(originHeader!==undefined&&originHeader!==origin)||
   (!['GET','HEAD'].includes(req.method)&&originHeader!==origin))return res.status(403).json({error:'REQUEST_REFUSED'});
  if(req.method==='POST'&&!req.is('application/json'))return res.status(415).json({error:'REQUEST_REFUSED'});
  try{for(const name of Object.values(COOKIE))cookieValue(req.get('cookie'),name);}catch{return res.status(403).json({error:'REQUEST_REFUSED'});}
  next();
 });
 if(!edge){const standardBody=express.json({limit:'8kb',strict:true}),passkeyBody=express.json({limit:'64kb',strict:true}),grievanceBody=express.json({limit:GRIEVANCE_REQUEST_BYTES,strict:true});
 app.use((req,res,next)=>(grievanceRequestLimit(req.method,req.path)!==null?grievanceBody:req.path.startsWith('/api/pilot/passkeys/')?passkeyBody:standardBody)(req,res,next));}
 const limit=(max,windowMs)=>rateLimit({windowMs,limit:max,keyGenerator:()=>edge?'signed-edge-source':preview?'private-preview-source':'loopback-source',standardHeaders:'draft-8',legacyHeaders:false,passOnStoreError:false,message:{error:'THROTTLED'}});
 app.use('/api/pilot',limit(150,60000));app.use('/api/pilot/passkeys',limit(50,15*60000));app.use(['/api/pilot/owner/prepare','/api/pilot/owner/complete','/api/pilot/owner/mailbox/start','/api/pilot/owner/mailbox/verify','/api/pilot/login','/api/pilot/revoke-all'],limit(50,15*60000));
 const reject=(res,e)=>res.status(e?.code==='THROTTLED'?429:e?.code==='REQUEST_REFUSED'?403:401).json({error:e?.code==='THROTTLED'?'THROTTLED':e?.code==='REQUEST_REFUSED'?'REQUEST_REFUSED':'AUTH_UNAVAILABLE'});
 const wrap=fn=>async(req,res)=>{try{await fn(req,res);}catch(e){reject(res,e);}};
 if(core.ownerMailbox){
  const {HTML,CSS,JS,EDGE_JS}=require('./production-owner-ui');if(edge&&(typeof EDGE_JS!=='string'||!EDGE_JS.length))throw denied();const qr=require('node:fs').readFileSync(require.resolve('qrcode-generator'),'utf8');
  app.get('/owner',(_req,res)=>{res.set('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'");res.type('html').send(HTML);});
  app.get('/owner.css',(_req,res)=>res.type('text/css').send(CSS));
  app.get('/owner.js',(_req,res)=>res.type('application/javascript').send(edge?EDGE_JS:JS));
  app.get('/owner-qr.js',(_req,res)=>res.type('application/javascript').send(qr));
  const ceremony=edge?req=>ceremonyRead(req).handle:req=>{const h=cookieValue(req.get('cookie'),COOKIE.ceremony);if(!h)throw denied();return h;};
  const ownerCsrf=edge?req=>ceremonyRead(req).csrf:ceremonyCsrf;
  app.post('/api/pilot/owner/prepare',wrap(async(req,res)=>{
   const r=await core.prepareOwner(req.body);
   if(edge)appendCookies(res,edgeCheck(()=>edgeCookie.edgeCeremonyCookies({handle:r.handle,csrf:r.csrf,expiresAt:r.expiresAt},Date.now())));
   else{res.cookie(COOKIE.ceremony,r.handle,{...options(true),maxAge:5*60000});res.cookie(COOKIE.ceremonyCsrf,r.csrf,{...options(false),maxAge:5*60000});}
   res.status(201).json({ceremonyId:r.ceremonyId,setupKey:r.setupKey,expiresAt:r.expiresAt});
  }));
  app.post('/api/pilot/owner/mailbox/start',wrap(async(req,res)=>res.json(await core.ownerMailbox.start(ceremony(req),ownerCsrf(req),req.body))));
  app.post('/api/pilot/owner/mailbox/verify',wrap(async(req,res)=>res.json(await core.ownerMailbox.verify(ceremony(req),ownerCsrf(req),req.body))));
  app.post('/api/pilot/owner/complete',wrap(async(req,res)=>{
   // No raw client-supplied mailbox receipt is accepted by this HTTP path.
   if(!exact(req.body,['approval','password','authenticatorCode']))throw denied();
   const handle=ceremony(req),csrf=ownerCsrf(req);
   if(edge)appendCookies(res,edgeCookie.clearCeremonyCookies());else{res.clearCookie(COOKIE.ceremony,options(true));res.clearCookie(COOKIE.ceremonyCsrf,options(false));}
   const r=await core.bootstrapOwner(handle,req.body,csrf);
   res.status(201).json({status:r.status,institutionId:r.institutionId});
  }));
 }
 function respondLogin(res,r){
  if(edge)appendCookies(res,edgeCheck(()=>edgeCookie.edgeSessionCookies({bearer:r.bearer,csrf:r.csrf,expiresAt:r.expiresAt},Date.now())));
  else{res.cookie(COOKIE.session,r.bearer,{...options(true),maxAge:8*60*60000});res.cookie(COOKIE.csrf,r.csrf,{...options(false),maxAge:8*60*60000});}
  res.json({status:'authenticated',expiresAt:r.expiresAt});
 }
 app.post('/api/pilot/login',wrap(async(req,res)=>respondLogin(res,await core.login(req.body))));
 if(core.passkeys){
  const p=core.passkeys;
  app.get('/api/pilot/passkeys/list',wrap(async(req,res)=>res.json(await p.list(sessionRead(req)))));
  app.post('/api/pilot/passkeys/register/options',wrap(async(req,res)=>res.json(await p.registerOptions(sessionRead(req),csrfRead(req),req.body))));
  app.post('/api/pilot/passkeys/register/verify',wrap(async(req,res)=>res.json(await p.registerVerify(sessionRead(req),csrfRead(req),req.body))));
  app.post('/api/pilot/passkeys/login/options',wrap(async(req,res)=>res.json(await p.loginOptions(req.body))));
  app.post('/api/pilot/passkeys/login/verify',wrap(async(req,res)=>respondLogin(res,await p.loginVerify(req.body))));
  app.post('/api/pilot/passkeys/revoke',wrap(async(req,res)=>{await p.revoke(sessionRead(req),csrfRead(req),req.body);sessionClear(res);res.json({status:'revoked'});}));
 }
 if(core.memberships){app.use('/api/pilot/memberships',limit(80,15*60000));require('./canonical-membership-http').attachCanonicalMembershipHttp(app,{memberships:core.memberships,wrap,sessionToken:sessionRead,csrfToken:csrfRead,denied});}
 if(core.accountProvisioning){app.use('/api/pilot/account',limit(30,15*60000));require('./canonical-account-http').attachCanonicalAccountHttp(app,{account:core.accountProvisioning,COOKIE,cookieValue,options,wrap,denied,...(edge?{edgeContext,connection,origin}:{})});}
 if(core.grievances){app.use('/api/pilot/grievances',limit(80,15*60000));require('./canonical-grievance-http').attachCanonicalGrievanceHttp(app,{grievances:core.grievances,wrap,sessionToken:sessionRead,csrfToken:csrfRead,denied});}
 if(core.accountSecurity){const security=core.accountSecurity;app.use('/api/pilot/security',limit(30,15*60000));
  app.post('/api/pilot/security/email/start',wrap(async(req,res)=>res.status(201).json(await security.start(sessionRead(req),csrfRead(req),req.body))));
  app.post('/api/pilot/security/email/verify',wrap(async(req,res)=>res.json(await security.verify(sessionRead(req),csrfRead(req),req.body))));
  app.post('/api/pilot/security/email/revoke',wrap(async(req,res)=>res.json(await security.revoke(sessionRead(req),csrfRead(req),req.body))));
  app.post('/api/pilot/security/email/status',wrap(async(req,res)=>{csrfRead(req);res.json(await security.status(sessionRead(req),req.body));}));
  app.post('/api/pilot/security/email/commit',wrap(async(req,res)=>{const result=await security.commit(sessionRead(req),csrfRead(req),req.body);sessionClear(res);res.json(result);}));
  app.post('/api/pilot/security/password/change',wrap(async(req,res)=>{const result=await security.changePassword(sessionRead(req),csrfRead(req),req.body);sessionClear(res);res.json(result);}));
  app.get('/api/pilot/security/recovery-policy',wrap(async(req,res)=>{await core.currentSession(sessionRead(req));res.json(security.recoveryPolicy());}));
 }
 app.get('/api/pilot/session',wrap(async(req,res)=>{res.json(await core.currentSession(sessionRead(req)));}));
 app.get('/api/pilot/context/:institutionId',wrap(async(req,res)=>{res.json(await core.ownerContext(sessionRead(req),req.params.institutionId));}));
 app.post('/api/pilot/logout',wrap(async(req,res)=>{
  if(!exact(req.body,[]))throw denied();
  await core.logout(sessionRead(req),csrfRead(req));sessionClear(res);res.json({status:'revoked'});
 }));
 app.post('/api/pilot/revoke-all',wrap(async(req,res)=>{
  await core.revokeAll(sessionRead(req),csrfRead(req),req.body);sessionClear(res);res.json({status:'revoked'});
 }));
 app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));
 app.use((error,_req,res,_next)=>{res.status(error?.type==='entity.too.large'?413:400).json({error:'REQUEST_REFUSED'});});
 return app;
}
module.exports={createCanonicalPilotHttp,COOKIE,cookieValue,originContract};
