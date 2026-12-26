'use strict';
const {exact,id}=require('./policy');
const {timingSafeEqual}=require('node:crypto');
const PUR=['staff-account','student-account'];
const tokenOK=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
function attachCanonicalAccountHttp(app,{account,COOKIE,cookieValue,options,wrap,denied,edgeContext,connection,origin}){
 const edge=edgeContext!==undefined,guard=edge?require('./edge-preview-context'):null,cookies=edge?require('./edge-cookie-contract'):null,read=edge?require('../../edge/edge-request-bridge.mjs').readEdgeRequest:null;
 if(edge&&(!guard.isEdgePreviewContext(edgeContext,connection,origin)||typeof read!=='function'))throw denied();
 const verified=req=>{try{return read(req,edgeContext,connection);}catch{throw denied();}};
 const append=(res,lines)=>{for(const line of lines)res.append('Set-Cookie',line);};
 if(['begin','verify','complete','revoke'].some(k=>typeof account[k]!=='function'))throw denied();
 const body=(req,keys)=>{const view=edge?verified(req):req;if(Object.keys(view.query).length||!exact(view.body,keys))throw denied();return view.body;};
 function capability(req){
  if(edge){try{const v=verified(req),p=cookies.accountProof(v.header('cookie'),v.header('x-grs-account-csrf'));return [p.handle,p.csrf];}catch{throw denied();}}
  const handle=cookieValue(req.get('cookie'),COOKIE.account),csrf=cookieValue(req.get('cookie'),COOKIE.accountCsrf),header=req.get('x-grs-account-csrf');
  if(!handle||!csrf||!tokenOK(header)||!timingSafeEqual(Buffer.from(csrf),Buffer.from(header)))throw denied();
  return [handle,header];
 }
 const clear=res=>{if(edge)append(res,cookies.clearAccountCookies());else{res.clearCookie(COOKIE.account,options(true));res.clearCookie(COOKIE.accountCsrf,options(false));}};
 const base='/api/pilot/account';
 app.post(base+'/prepare',wrap(async(req,res)=>{
  const r=await account.begin(body(req,['approval']));
  if(!r||r.state!=='awaiting_code'||!tokenOK(r.handle)||!tokenOK(r.csrf))throw denied();
  const expiry=r.expiresAt instanceof Date?r.expiresAt:new Date(r.expiresAt);
  if(!Number.isFinite(expiry.valueOf()))throw denied();
  if(edge){try{append(res,cookies.edgeAccountCookies({handle:r.handle,csrf:r.csrf,expiresAt:expiry},Date.now()));}catch{throw denied();}}else{res.cookie(COOKIE.account,r.handle,{...options(true),maxAge:5*60000});res.cookie(COOKIE.accountCsrf,r.csrf,{...options(false),maxAge:5*60000});}
  res.status(201).json({state:r.state,expiresAt:expiry});
 }));
 app.post(base+'/verify',wrap(async(req,res)=>{
  const [handle,csrf]=capability(req),r=await account.verify(handle,csrf,body(req,['code']));
  if(!r||!['awaiting_code','verified','locked'].includes(r.state)||!Number.isSafeInteger(r.attemptsRemaining)||r.attemptsRemaining<0||r.attemptsRemaining>5)throw denied();
  if(r.state==='verified'&&(typeof r.setupKey!=='string'||! /^[A-Z2-7]{32}$/.test(r.setupKey)))throw denied();
  if(!['awaiting_code','verified'].includes(r.state))clear(res);
  res.json({state:r.state,attemptsRemaining:r.attemptsRemaining,...(r.state==='verified'?{setupKey:r.setupKey}:{})});
 }));
 app.post(base+'/complete',wrap(async(req,res)=>{
  const b=body(req,['password','authenticatorCode']),[handle,csrf]=capability(req);clear(res);
  const r=await account.complete(handle,csrf,b);
  if(r?.status!=='created'||!id(r.identityId)||!id(r.institutionId)||!PUR.includes(r.purpose))throw denied();
  // No login session, role, membership or enrollment is created by setup.
  res.status(201).json({status:'created',identityId:r.identityId,institutionId:r.institutionId,purpose:r.purpose});
 }));
 app.post(base+'/revoke',wrap(async(req,res)=>{
  const b=body(req,[]),[handle,csrf]=capability(req);clear(res);
  const r=await account.revoke(handle,csrf,b);if(r?.status!=='revoked')throw denied();
  res.json({status:'revoked'});
 }));
}
module.exports={attachCanonicalAccountHttp};
