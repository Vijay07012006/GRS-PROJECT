'use strict';
const express=require('express'),helmet=require('helmet'),{isIP}=require('node:net'),{timingSafeEqual}=require('node:crypto');
const {exact}=require('./policy');
const {openPrivateOwnerSessionBoundary,assertPrivateOwnerSessionGate,openPrivateMemberSessionBoundary,assertPrivateMemberSessionGate}=require('./private-pilot-runtime');
const {createPrivateOwnerSession,createPrivateMemberSession}=require('./private-owner-session');
const OWNER_COOKIE=Object.freeze({session:'__Host-grs_real_owner_session',csrf:'__Host-grs_real_owner_csrf'}),MEMBER_COOKIE=Object.freeze({session:'__Host-grs_real_member_session',csrf:'__Host-grs_real_member_session_csrf'});
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const fail=()=>{throw Error('REQUEST_REFUSED');};
function authorizePrivateOwnerIngress(req,view,{asset=false}={}){
 try{const host=new URL(view.origin).host,ip=req.socket.remoteAddress?.replace(/^::ffff:/,''),origin=req.get('origin'),site=req.get('sec-fetch-site'),forwarded=req.get('x-forwarded-for');return view.proxyIps.includes(ip)&&req.get('host')===host&&req.get('x-forwarded-proto')==='https'&&(req.get('x-forwarded-host')===undefined||req.get('x-forwarded-host')===host)&&(req.get('x-forwarded-port')===undefined||req.get('x-forwarded-port')==='443')&&req.get('forwarded')===undefined&&req.get('x-real-ip')===undefined&&typeof forwarded==='string'&&Boolean(isIP(forwarded))&&(asset?req.method==='GET'&&req.get('x-grs-pilot')===undefined&&(site===undefined||site==='same-origin'||site==='none'):req.get('x-grs-pilot')==='1'&&(site===undefined||site==='same-origin')&&(['GET','HEAD'].includes(req.method)||origin===view.origin))&&(origin===undefined||origin===view.origin);}catch{return false;}
}
function readCookie(req,name){const header=req.get('cookie');if(header===undefined)return null;if(typeof header!=='string'||header.length>4096)fail();let out=null;for(const part of header.split(';')){const raw=part.trim(),i=raw.indexOf('='),k=i<0?raw:raw.slice(0,i).trim();if(k!==name)continue;if(i<0||raw.slice(0,i)!==name||out!==null||!token(raw.slice(i+1)))fail();out=raw.slice(i+1);}return out;}

function readCsrf(req,cookieName,headerName){const value=readCookie(req,cookieName),header=req.get(headerName);if(!value||!token(header)||!timingSafeEqual(Buffer.from(value),Buffer.from(header)))fail();return header;}
const cookieOpts=httpOnly=>({httpOnly,secure:true,sameSite:'strict',path:'/'});
const {sessionHtml,sessionJs,memberSessionHtml,memberSessionJs,css}=require('./private-owner-browser');
// Separate actual private HTTP adapter. Nothing in the health-only, staging,
// legacy or edge entrypoints imports it. No registration, data or role routes.
async function createIdentitySessionHttp({gate,materials,membershipDelivery,membershipMaterial,enableCasework=false}={},member=false){
 const authorize=(member?assertPrivateMemberSessionGate:assertPrivateOwnerSessionGate)(gate,materials),view=await authorize(),core=await (member?createPrivateMemberSession:createPrivateOwnerSession)({gate,materials});
 let memberships,memberAssets,grievances,caseworkAssets;
 try{if(membershipDelivery!==undefined||membershipMaterial!==undefined){memberships=await require('./production-memberships').createPrivateMemberships({sessionCore:core,delivery:membershipDelivery,material:membershipMaterial});const scope=require('../notifications/canonical-brevo-live').assertCanonicalMembershipDelivery(membershipDelivery);memberAssets=require('./private-membership-browser').membershipAssets({member,purpose:scope.purpose});}if(enableCasework===true){if(!member)fail();grievances=await require('./production-grievances').createPrivateGrievances({sessionCore:core});caseworkAssets=require('./private-casework-assets').readPrivateCaseworkAssets();}else if(enableCasework!==false)fail();}
 catch(e){memberships?.dispose();core.dispose();throw e;}
 const COOKIE=member?MEMBER_COOKIE:OWNER_COOKIE,root=member?'/api/pilot/member-session':'/api/pilot',page=member?'/member-sign-in':'/owner-sign-in',script=member?'/member-session.js':'/owner-session.js',style=member?'/member-session.css':'/owner.css',SESSION_ASSETS=new Set([page,script,style]);
 if(caseworkAssets){for(const route of ['/member-casework',...caseworkAssets.paths])SESSION_ASSETS.add(route);}
 function session(req){const value=readCookie(req,COOKIE.session);if(!value)fail();return value;}
 const csrf=req=>readCsrf(req,COOKIE.csrf,'x-grs-csrf');
 function clear(res){res.clearCookie(COOKIE.session,cookieOpts(true));res.clearCookie(COOKIE.csrf,cookieOpts(false));}
 const app=express();app.disable('x-powered-by');app.set('trust proxy',false);app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"],formAction:["'none'"],scriptSrc:["'self'"],styleSrc:["'self'"],connectSrc:["'self'"]}}}));
 app.use(async(req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');try{if(!authorizePrivateOwnerIngress(req,view,{asset:SESSION_ASSETS.has(req.path)}))fail();await authorize();for(const key of Object.values(COOKIE))readCookie(req,key);if(req.method==='POST'&&!req.is('application/json'))return res.status(415).json({error:'REQUEST_REFUSED'});next();}catch{return res.status(403).json({error:'REQUEST_REFUSED'});}});
 app.use(express.json({limit:'8kb',strict:true}));
 const wrap=fn=>async(req,res)=>{try{await fn(req,res);}catch{return res.status(403).json({error:'AUTH_UNAVAILABLE'});}};
 app.get(page,(_req,res)=>{let html=member?memberSessionHtml:sessionHtml;if(caseworkAssets)html=html.replace('<h2>Member account</h2>','<h2>Member account</h2><p><a href="/member-casework">Open school grievance workspace</a> (active membership required)</p>');res.type('html').send(memberAssets?html.replace('<p id="status"',memberAssets.panel+'<p id="status"'):html);});
 app.get(script,(_req,res)=>res.type('application/javascript').send((member?memberSessionJs:sessionJs)+(memberAssets?'\n'+memberAssets.js:'')));
 app.get(style,(_req,res)=>res.type('text/css').send(css+(memberAssets?memberAssets.css:'')));
 app.post(root+'/login',wrap(async(req,res)=>{const r=await core.login(req.body);res.cookie(COOKIE.session,r.bearer,{...cookieOpts(true),expires:r.expiresAt});res.cookie(COOKIE.csrf,r.csrf,{...cookieOpts(false),expires:r.expiresAt});res.json({status:'authenticated',expiresAt:r.expiresAt});}));
 app.get(root+'/session',wrap(async(req,res)=>res.json(await core.current(session(req)))));
 app.get(root+'/context/:institutionId',wrap(async(req,res)=>{const result=await core.current(session(req));if(req.params.institutionId!==result.institutionId)fail();res.json(result);}));
 app.post(root+'/logout',wrap(async(req,res)=>{if(!exact(req.body,[]))fail();const result=await core.logout(session(req),csrf(req));clear(res);res.json(result);}));
 app.post(root+'/revoke-all',wrap(async(req,res)=>{const result=await core.revokeAll(session(req),csrf(req),req.body);clear(res);res.json(result);}));
 if(grievances){
  app.get('/member-casework',(_req,res)=>res.type('html').send(caseworkAssets.index));
  for(const target of caseworkAssets.paths)app.get(target,(_req,res)=>{const asset=caseworkAssets.asset(target);res.type(asset.type).send(asset.bytes);});
  app.get('/api/pilot/memberships/context/:institutionId/:kind',wrap(async(req,res)=>{
   if(Object.keys(req.query).length)fail();csrf(req);const data=await core.current(session(req)),kind=data.purpose==='student-account'?'student':'staff';if(data.access!=='active'||req.params.institutionId!==data.institutionId||req.params.kind!==kind)fail();
   res.json({institutionId:data.institutionId,identityId:data.identityId,role:data.role,revision:data.revision,...(kind==='student'?{departmentId:data.departmentId,enrollmentId:data.relationId}:{membershipId:data.relationId})});
  }));
  require('./canonical-grievance-http').attachCanonicalGrievanceHttp(app,{grievances,wrap,sessionToken:session,csrfToken:csrf,denied:()=>Error('REQUEST_REFUSED')});
 }
 if(memberships)require('./canonical-membership-http').attachCanonicalMembershipHttp(app,{memberships,wrap,sessionToken:session,csrfToken:csrf,denied:()=>Error('REQUEST_REFUSED')});
 app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));app.use((_err,_req,res,_next)=>res.status(400).json({error:'REQUEST_REFUSED'}));
 return Object.freeze({app,dispose(){memberships?.dispose();core.dispose();}});
}
const createPrivateOwnerSessionHttp=options=>createIdentitySessionHttp(options),createPrivateMemberSessionHttp=options=>createIdentitySessionHttp(options,true);
async function openSessionRuntime(env,options,member=false){const boundary=await (member?openPrivateMemberSessionBoundary:openPrivateOwnerSessionBoundary)(env,options);try{const http=await createIdentitySessionHttp({gate:boundary.gate,materials:options.materials,membershipDelivery:options.membershipDelivery,membershipMaterial:options.membershipMaterial,enableCasework:options.enableCasework??false},member);return {app:http.app,port:boundary.port,close:async()=>{http.dispose();await boundary.close();}};}catch{await boundary.close();fail();}}
const openPrivateOwnerSessionRuntime=(env,options)=>openSessionRuntime(env,options),openPrivateMemberSessionRuntime=(env,options)=>openSessionRuntime(env,options,true);
module.exports={authorizePrivateOwnerIngress,readCookie,readCsrf,cookieOpts,createPrivateOwnerSessionHttp,openPrivateOwnerSessionRuntime,createPrivateMemberSessionHttp,openPrivateMemberSessionRuntime};
