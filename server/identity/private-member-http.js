'use strict';
const express=require('express'),helmet=require('helmet'),fs=require('node:fs');
const {openIdentityProviderBoundary}=require('./private-pilot-runtime'),{createCanonicalBrevoDelivery,assertCanonicalAccountDelivery}=require('../notifications/canonical-brevo-live');
const {createPrivateAccountProvisioning}=require('./production-account-provisioning');
const {authorizePrivateOwnerIngress,readCookie,readCsrf,cookieOpts}=require('./private-owner-session-http');
const {HTML,JS,css}=require('./private-member-browser');
const COOKIE=Object.freeze({handle:'__Host-grs_real_member_setup',csrf:'__Host-grs_real_member_csrf'}),ASSETS=new Set(['/member/setup','/member.js','/member.css','/member-qr.js']);
const fail=()=>{throw Error('REQUEST_REFUSED');};
function proof(req){const h=readCookie(req,COOKIE.handle);if(!h)fail();return [h,readCsrf(req,COOKIE.csrf,'x-grs-member-csrf')];}
function clear(res){res.clearCookie(COOKIE.handle,cookieOpts(true));res.clearCookie(COOKIE.csrf,cookieOpts(false));}
async function createPrivateMemberHttp(options){
 const scope=assertCanonicalAccountDelivery(options?.delivery),view=await scope.authorize(),qr=fs.readFileSync(require.resolve('qrcode-generator'),'utf8'),core=await createPrivateAccountProvisioning(options);
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
 app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"],formAction:["'none'"],scriptSrc:["'self'"],styleSrc:["'self'"],connectSrc:["'self'"]}}}));
 app.use(async(req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');try{if(!authorizePrivateOwnerIngress(req,view,{asset:ASSETS.has(req.path)}))fail();await core.ready();for(const n of Object.values(COOKIE))readCookie(req,n);if(req.method==='POST'&&!req.is('application/json'))return res.status(415).json({error:'REQUEST_REFUSED'});next();}catch{return res.status(403).json({error:'REQUEST_REFUSED'});}});
 app.use(express.json({limit:'8kb',strict:true}));
 const wrap=fn=>async(req,res)=>{try{await fn(req,res);}catch{return res.status(403).json({error:'SETUP_UNAVAILABLE'});}};
 app.get('/member/setup',(_req,res)=>res.type('html').send(HTML));app.get('/member.js',(_req,res)=>res.type('application/javascript').send(JS));app.get('/member.css',(_req,res)=>res.type('text/css').send(css));app.get('/member-qr.js',(_req,res)=>res.type('application/javascript').send(qr));
 app.post('/api/pilot/member/begin',wrap(async(req,res)=>{const r=await core.begin(req.body);res.cookie(COOKIE.handle,r.handle,{...cookieOpts(true),expires:r.expiresAt});res.cookie(COOKIE.csrf,r.csrf,{...cookieOpts(false),expires:r.expiresAt});res.json({state:r.state,expiresAt:r.expiresAt});}));
 app.post('/api/pilot/member/verify',wrap(async(req,res)=>{const r=await core.verify(...proof(req),req.body);if(r.state==='locked')clear(res);res.json(r);}));
 app.post('/api/pilot/member/complete',wrap(async(req,res)=>{const r=await core.complete(...proof(req),req.body);clear(res);res.json({status:r.status});}));
 app.post('/api/pilot/member/revoke',wrap(async(req,res)=>{const r=await core.revoke(...proof(req),req.body);clear(res);res.json({status:r.status});}));
 app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));app.use((_err,_req,res,_next)=>res.status(400).json({error:'REQUEST_REFUSED'}));return Object.freeze({app,dispose:core.dispose});
}
async function openPrivateMemberRuntime(env,{providerOptions,accountOptions,apiKey,fetchImpl=globalThis.fetch}={}){
 const boundary=await openIdentityProviderBoundary(env,providerOptions);try{const delivery=createCanonicalBrevoDelivery({gate:boundary.gate,policy:providerOptions.policy,reservationKey:providerOptions.reservationKey,apiKey,fetchImpl});const http=await createPrivateMemberHttp({...accountOptions,delivery});return {app:http.app,port:boundary.port,close:async()=>{http.dispose();await boundary.close();}};}catch{await boundary.close();fail();}
}
module.exports={createPrivateMemberHttp,openPrivateMemberRuntime};
