'use strict';
// Exact signed provider + activation authorization required. No public
// enrollment, health-only compatibility or arbitrary recipient/role routes.
const express=require('express'),helmet=require('helmet'),fs=require('node:fs');
const {openIdentityProviderBoundary}=require('./private-pilot-runtime');
const {createCanonicalBrevoDelivery,assertCanonicalOwnerMailboxDelivery}=require('../notifications/canonical-brevo-live');
const {createPrivateOwnerActivation}=require('./private-owner-activation');
const {authorizePrivateOwnerIngress,readCookie,readCsrf,cookieOpts}=require('./private-owner-session-http');
const {activationHtml,activationJs,css}=require('./private-owner-browser');
const COOKIE=Object.freeze({handle:'__Host-grs_real_owner_ceremony',csrf:'__Host-grs_real_owner_ceremony_csrf'});
const ASSETS=new Set(['/owner','/owner.js','/owner.css','/owner-qr.js']);
const fail=()=>{throw Error('REQUEST_REFUSED');};
function proof(req){const handle=readCookie(req,COOKIE.handle);if(!handle)fail();return [handle,readCsrf(req,COOKIE.csrf,'x-grs-ceremony-csrf')];}
async function createPrivateOwnerActivationHttp(options){
 const scope=assertCanonicalOwnerMailboxDelivery(options?.delivery),initial=await scope.authorize();
 const qr=fs.readFileSync(require.resolve('qrcode-generator'),'utf8'),core=await createPrivateOwnerActivation(options);
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
 app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"],formAction:["'none'"],scriptSrc:["'self'"],styleSrc:["'self'"],connectSrc:["'self'"]}}}));
 app.use(async(req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');try{
  if(!authorizePrivateOwnerIngress(req,initial,{asset:ASSETS.has(req.path)}))fail();
  await core.ready();for(const name of Object.values(COOKIE))readCookie(req,name);
  if(req.method==='POST'&&!req.is('application/json'))return res.status(415).json({error:'REQUEST_REFUSED'});next();
 }catch{return res.status(403).json({error:'REQUEST_REFUSED'});}});
 app.use(express.json({limit:'8kb',strict:true}));
 const wrap=fn=>async(req,res)=>{try{await fn(req,res);}catch{return res.status(403).json({error:'SETUP_UNAVAILABLE'});}};
 app.get('/owner',(_req,res)=>res.type('html').send(activationHtml));
 app.get('/owner.js',(_req,res)=>res.type('application/javascript').send(activationJs));
 app.get('/owner.css',(_req,res)=>res.type('text/css').send(css));
 app.get('/owner-qr.js',(_req,res)=>res.type('application/javascript').send(qr));
 app.post('/api/pilot/owner/prepare',wrap(async(req,res)=>{
  const result=await core.prepare(req.body);res.cookie(COOKIE.handle,result.handle,{...cookieOpts(true),expires:result.expiresAt});res.cookie(COOKIE.csrf,result.csrf,{...cookieOpts(false),expires:result.expiresAt});
  res.json({ceremonyId:result.ceremonyId,setupKey:result.setupKey,expiresAt:result.expiresAt});
 }));
 app.post('/api/pilot/owner/mailbox/start',wrap(async(req,res)=>res.json(await core.start(...proof(req),req.body))));
 app.post('/api/pilot/owner/mailbox/verify',wrap(async(req,res)=>res.json(await core.verify(...proof(req),req.body))));
 app.post('/api/pilot/owner/complete',wrap(async(req,res)=>{
  const result=await core.complete(...proof(req),req.body);res.clearCookie(COOKIE.handle,cookieOpts(true));res.clearCookie(COOKIE.csrf,cookieOpts(false));res.json({status:result.status});
 }));
 app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));app.use((_err,_req,res,_next)=>res.status(400).json({error:'REQUEST_REFUSED'}));
 return Object.freeze({app,dispose:core.dispose});
}
async function openPrivateOwnerActivationRuntime(env,{providerOptions,activationOptions,apiKey,fetchImpl=globalThis.fetch}={}){
 const boundary=await openIdentityProviderBoundary(env,providerOptions);
 try{const delivery=createCanonicalBrevoDelivery({gate:boundary.gate,policy:providerOptions.policy,reservationKey:providerOptions.reservationKey,apiKey,fetchImpl});
  const http=await createPrivateOwnerActivationHttp({...activationOptions,delivery});
  return {app:http.app,port:boundary.port,close:async()=>{http.dispose();await boundary.close();}};
 }catch{await boundary.close();fail();}
}
module.exports={createPrivateOwnerActivationHttp,openPrivateOwnerActivationRuntime};
