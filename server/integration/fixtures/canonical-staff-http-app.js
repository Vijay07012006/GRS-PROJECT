'use strict';
const express=require('express'),helmet=require('helmet'),{rateLimit}=require('express-rate-limit'),{randomBytes,createHash,timingSafeEqual}=require('node:crypto');
const Account=require('../../model/CanonicalAccount'),Credential=require('../../model/CanonicalCredentialFixture');
const {createRepository}=require('../../workflow/repository');
const {PolicyError}=require('../../workflow/policy');
const {createDisposableIdentityGuard}=require('../../identity/disposable-identity-guard');
const {createCanonicalFixtureProofBoundary,accountProjection}=require('../../identity/canonical-fixture-proof-boundary');
const {createCanonicalStaffInviteRepository}=require('../../identity/canonical-staff-invite-repository');
const {createCanonicalStaffInviteService}=require('../../identity/canonical-staff-invite-service');
const {createCanonicalIdentityFixtureRepository}=require('../../identity/canonical-identity-fixture-repository');
const {isAuthenticatedIdentity}=require('../../identity/canonical-identity-policy');
const {id,exact,syntheticKey,fail}=require('../../identity/policy');
const ui=require('./canonical-staff-http-ui');
const COOKIE='grs_fixture_session',SESSION_MS=20*60*1000,tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v);
const hash=v=>createHash('sha256').update(v,'utf8').digest('hex');
const equal=(a,b)=>tokenOK(a)&&tokenOK(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const loopback=v=>v==='127.0.0.1'||v==='::ffff:127.0.0.1';
function safeOrigin(origin){return typeof origin==='string'&&/^http:\/\/127\.0\.0\.1:[0-9]{4,5}$/.test(origin)&&Number(origin.split(':').at(-1))>=1024&&Number(origin.split(':').at(-1))<=65535;}
function boundedLimit(n){return Number.isSafeInteger(n)&&n>=1&&n<=150;}
// The optional compiled React entry remains inside this disposable fixture.
// Only in-memory, explicitly named build bytes can be served; no filesystem path
// is taken from a URL or request, and the normal fixture CSP/Host guard applies.
function checkedReactAssets(input){
 if(input===undefined)return null;
 if(!exact(input,['html','assets'])||typeof input.html!=='string'||input.html.length<1||input.html.length>100000||!(input.assets instanceof Map)||input.assets.size<1||input.assets.size>24)throw Error('React fixture assets invalid');
 const assets=new Map();
 for(const [name,bytes] of input.assets){
  if(typeof name!=='string'||!/^[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(?:js|css)$/.test(name)||!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>5*1024*1024)throw Error('React fixture asset invalid');
  assets.set(name,Buffer.from(bytes));
 }
 return {html:input.html,assets};
}

const readCookie=header=>{
 if(typeof header!=='string')return null;
 const values=header.split(';').map(v=>v.trim()).filter(v=>v.startsWith(COOKIE+'=')).map(v=>v.slice(COOKIE.length+1));
 return values.length===1&&tokenOK(values[0])?values[0]:null;
};
const authFields=['currentPassword','authenticatorCode'];
const credentialOK=b=>typeof b.currentPassword==='string'&&b.currentPassword.length>0&&Buffer.byteLength(b.currentPassword,'utf8')<=72&&!b.currentPassword.includes('\u0000')&&typeof b.authenticatorCode==='string'&&/^\d{6}$/.test(b.authenticatorCode);
const allowed=new Map([['INVALID_INPUT',400],['AUTH_PROOF_FAILED',403],['FORBIDDEN',403],['INVITE_UNAVAILABLE',409],['EMAIL_CODE_INVALID',400]]);
const unique=async(model,key,partial=null)=>(await model.collection.indexes()).some(i=>i.unique===true&&!i.sparse&&JSON.stringify(i.key)===JSON.stringify(key)&&JSON.stringify(i.partialFilterExpression??null)===JSON.stringify(partial));
// Explicit test factory, excluded from release container by .dockerignore. Never
// imports/mounts server/index or changes its production/staging entrypoints.
async function createCanonicalStaffFixtureApp({marker,origin,emailKey,mfaMaterial,mockTransport,clock=Date.now,loginLimit=12,sourceLimit=100,sessionLimit=32,reactAssets}={}){
 if(!safeOrigin(origin)||typeof clock!=='function'||![loginLimit,sourceLimit,sessionLimit].every(boundedLimit))throw Error('Loopback fixture configuration unavailable');
 const disposableReady=createDisposableIdentityGuard(marker,'Canonical identity'),scoped=createRepository();
 async function ready(){await disposableReady();if(!await unique(Account,{canonicalEmail:1})||!await unique(Credential,{identityId:1}))throw Error('Fixture session indexes unavailable');}
 await ready();
 const proofBoundary=createCanonicalFixtureProofBoundary({marker,ready,scoped,mfaMaterial,clock});
 const invites=createCanonicalStaffInviteService(createCanonicalStaffInviteRepository({marker,emailKey,mfaMaterial,clock}),{mockTransport});
 const identities=createCanonicalIdentityFixtureRepository({marker,clock});
 const sessions=new Map(),host=new URL(origin).host,app=express();
 const reactEntry=checkedReactAssets(reactAssets);
 const cookie={httpOnly:true,sameSite:'strict',path:'/',secure:false}; // Exact HTTP loopback only; production needs Secure and reviewed session storage.
 const err=(res,status,code)=>res.status(status).json({error:code});
 const end=(res,key)=>{if(key)sessions.delete(key);res.clearCookie(COOKIE,cookie);};
 const stripContext=c=>({institutionId:c.institutionId,role:c.role,membershipId:c.membershipId,membershipRevision:c.membershipRevision});
 app.disable('x-powered-by');app.set('trust proxy',false);
 app.use(helmet({strictTransportSecurity:false,contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'"],connectSrc:["'self'"],imgSrc:["'none'"],fontSrc:["'none'"],frameAncestors:["'none'"],formAction:["'self'"],baseUri:["'none'"],upgradeInsecureRequests:null}}}));
 app.use((req,res,next)=>{
  res.set('Cache-Control','no-store');res.set('Pragma','no-cache');
  if(!loopback(req.socket.remoteAddress)||req.get('host')!==host)return err(res,403,'FORBIDDEN');next();
 });
 app.get('/',(_q,res)=>res.type('html').send(ui.html));app.get('/fixture.js',(_q,res)=>res.type('application/javascript').send(ui.js));app.get('/fixture.css',(_q,res)=>res.type('text/css').send(ui.css));
 if(reactEntry){
  app.get('/canon-react/',(_q,res)=>res.type('html').send(reactEntry.html));
  app.get('/canon-react/assets/:asset',(req,res)=>{
   const bytes=reactEntry.assets.get(req.params.asset);
   if(!bytes)return err(res,404,'NOT_FOUND');
   return res.type(req.params.asset.endsWith('.css')?'text/css':'application/javascript').send(bytes);
  });
 }

 const limiter=limit=>rateLimit({windowMs:60000,limit,standardHeaders:'draft-8',legacyHeaders:false,handler:(_q,res)=>err(res,429,'RATE_LIMITED')});
 app.use('/api/fixture',limiter(sourceLimit),(req,res,next)=>{
  const from=req.get('origin'),fetchSite=req.get('sec-fetch-site');
  if((from!==undefined&&from!==origin)||(fetchSite!==undefined&&!['same-origin','none'].includes(fetchSite)))return err(res,403,'FORBIDDEN');
  if(req.method!=='GET'&&(req.method!=='POST'||from!==origin||req.get('X-GRS-Fixture')!=='1'||!req.is('application/json')))return err(res,403,'FORBIDDEN');
  next();
 });
 app.use('/api/fixture',express.json({strict:true,limit:'4kb',type:'application/json'}));
 // Source budget and same-origin checks precede JSON decoding; login has a separate budget.
 app.post('/api/fixture/login',limiter(loginLimit),async(req,res)=>{
  const b=req.body;if(!exact(b,['email',...authFields])||!syntheticKey(b.email)||!credentialOK(b))return err(res,400,'INVALID_INPUT');
  try{
   await ready();const row=await Account.findOne({canonicalEmail:b.email,disabled:false}).select('_id sessionVersion').lean();
   if(!row)return err(res,401,'AUTHENTICATION_FAILED');
   const token=await proofBoundary.authenticate({identityId:String(row._id),sessionVersion:row.sessionVersion,currentPassword:b.currentPassword,authenticatorCode:b.authenticatorCode});
   const handle=proofBoundary.take(token),a=await scoped.transaction(async s=>{
    const current=await proofBoundary.consumeProof(handle,s,clock());if(current.canonicalEmail!==b.email)fail('AUTH_PROOF_FAILED');return current;
   });
   const now=clock();
   if(!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(now+SESSION_MS))return err(res,503,'REQUEST_UNAVAILABLE');
   for(const [key,v] of sessions)if(v.expiresAt<=now)sessions.delete(key);
   const old=readCookie(req.get('cookie'));if(old)sessions.delete(hash(old));
   if(sessions.size>=256)return err(res,503,'REQUEST_UNAVAILABLE');
   const raw=randomBytes(32).toString('base64url'),csrfToken=randomBytes(32).toString('base64url');
   sessions.set(hash(raw),{identityId:String(a._id),sessionVersion:a.sessionVersion,expiresAt:now+SESSION_MS,csrfToken});
   res.cookie(COOKIE,raw,{...cookie,maxAge:SESSION_MS});return res.json({state:'authenticated',csrfToken});
  }catch(e){if(e instanceof PolicyError)return err(res,401,'AUTHENTICATION_FAILED');return err(res,503,'REQUEST_UNAVAILABLE');}
 });
 async function session(req,res,next){
  const raw=readCookie(req.get('cookie')),key=raw?hash(raw):null,v=key?sessions.get(key):null;
  try{
   await ready();const now=clock();
   if(!v||!Number.isSafeInteger(now)||now>=v.expiresAt){end(res,key);return err(res,401,'UNAUTHORIZED');}
   const a={identityId:v.identityId,sessionVersion:v.sessionVersion,mfaVerified:true};
   const row=await Account.findOne({_id:a.identityId,disabled:false,sessionVersion:a.sessionVersion}).select(accountProjection).lean();
   if(!isAuthenticatedIdentity(a,row,now)){end(res,key);return err(res,401,'UNAUTHORIZED');}
   req.fixtureSession={...v,key,auth:a};next();
  }catch{return err(res,503,'REQUEST_UNAVAILABLE');}
 }
 const csrf=(req,res,next)=>equal(req.get('X-GRS-CSRF'),req.fixtureSession.csrfToken)?next():err(res,403,'CSRF_REQUIRED');
 const perSession=rateLimit({windowMs:60000,limit:sessionLimit,standardHeaders:'draft-8',legacyHeaders:false,keyGenerator:req=>req.fixtureSession.key,handler:(_q,res)=>err(res,429,'RATE_LIMITED')});
 const credential=req=>({identityId:req.fixtureSession.identityId,sessionVersion:req.fixtureSession.sessionVersion,currentPassword:req.body.currentPassword,authenticatorCode:req.body.authenticatorCode});
 const action=(fields,run)=>async(req,res)=>{
  if(!exact(req.body,[...fields,...authFields])||!credentialOK(req.body))return err(res,400,'INVALID_INPUT');
  try{
   const result=await run(req);
   // Explicit output allowlist: no proof, address, actor, provider body, or capability.
   return res.json({invitationId:result.invitationId,institutionId:result.institutionId,role:result.role,state:result.state,revision:result.revision,expiresAt:result.expiresAt,...(result.membershipId?{membershipId:result.membershipId}:{})});
  }catch(e){return e instanceof PolicyError&&allowed.has(e.code)?err(res,allowed.get(e.code),e.code):err(res,503,'REQUEST_UNAVAILABLE');}
 };
 app.get('/api/fixture/session',session,(req,res)=>res.json({state:'authenticated',csrfToken:req.fixtureSession.csrfToken}));
 app.get('/api/fixture/context/:institutionId',session,async(req,res)=>{
  if(!id(req.params.institutionId))return err(res,400,'INVALID_INPUT');
  try{return res.json(stripContext(await identities.context(req.fixtureSession.auth,req.params.institutionId)));}
  catch(e){return e instanceof PolicyError&&e.code==='FORBIDDEN'?err(res,403,'FORBIDDEN'):err(res,503,'REQUEST_UNAVAILABLE');}
 });
 app.post('/api/fixture/logout',session,csrf,perSession,(req,res)=>{if(!exact(req.body,[]))return err(res,400,'INVALID_INPUT');end(res,req.fixtureSession.key);return res.json({state:'signed_out'});});
 app.post('/api/fixture/invitations',session,csrf,perSession,action(['institutionId','targetEmail','role'],req=>invites.issue(credential(req),{institutionId:req.body.institutionId,targetEmail:req.body.targetEmail,role:req.body.role})));
 app.post('/api/fixture/invitations/:invitationId/verify',session,csrf,perSession,action(['institutionId','code'],req=>invites.verify(credential(req),{institutionId:req.body.institutionId,invitationId:req.params.invitationId,code:req.body.code})));
 for(const verb of ['accept','revoke'])app.post('/api/fixture/invitations/:invitationId/'+verb,session,csrf,perSession,action(['institutionId','expectedRevision'],req=>invites[verb](credential(req),{institutionId:req.body.institutionId,invitationId:req.params.invitationId,expectedRevision:req.body.expectedRevision})));
 app.use((_req,res)=>err(res,404,'NOT_FOUND'));
 // Don't log parser exceptions, stack traces, request bodies or credentials.
 app.use((e,_req,res,_next)=>{if(res.headersSent)return res.end();return err(res,e?.type==='entity.too.large'?413:e?.type==='entity.parse.failed'?400:503,e?.type==='entity.too.large'?'PAYLOAD_TOO_LARGE':e?.type==='entity.parse.failed'?'INVALID_INPUT':'REQUEST_UNAVAILABLE');});
 return app;
}
module.exports={createCanonicalStaffFixtureApp,readCookie,safeOrigin};
