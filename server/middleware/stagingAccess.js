// Separate owner-only staging gate. It is not a staff/student session or a
// permission grant; the normal MFA, tenant and role checks still run after it.
const express=require('express');
const {createHmac,randomBytes,timingSafeEqual}=require('node:crypto');
const {rateLimit}=require('express-rate-limit');
const {MongoRateLimitStore}=require('./mongoRateLimitStore');
const {clearSessionCookie}=require('./sessionCookie');
const COOKIE='__Host-grs_staging_access',WINDOW=6*60*60*1000;
const options={httpOnly:true,secure:true,sameSite:'strict',path:'/'};
const byteEq=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
function accessKey(env=process.env){const key=env.GRS_STAGING_ACCESS_KEY;return typeof key==='string'&&/^[a-f0-9]{64}$/.test(key)?key:null;}
function signature(key,value){return createHmac('sha256',Buffer.from(key,'hex')).update('grs:staging-access:v1:'+value).digest('hex');}
function token(key,now=Date.now()){const value=`${now+WINDOW}.${randomBytes(24).toString('hex')}`;return value+'.'+signature(key,value);}
function validToken(key,value,now=Date.now()){
 if(typeof value!=='string'||!/^\d{13}\.[a-f0-9]{48}\.[a-f0-9]{64}$/.test(value))return false;
 const [expires,nonce,mac]=value.split('.');const time=Number(expires);
 return time>now&&time<=now+WINDOW&&byteEq(mac,signature(key,expires+'.'+nonce));
}
function requestAccess(req,key){
 const raw=req.get('cookie');if(typeof raw!=='string'||raw.length>8192)return false;
 const matches=raw.split(';').map(x=>x.trim()).filter(x=>x.startsWith(COOKIE+'='));
 return matches.length===1&&validToken(key,matches[0].slice(COOKIE.length+1));
}
function stagingAccess(env=process.env){
 const key=accessKey(env);if(!key)throw Error('Hosted staging access unavailable');const origin=env.FRONTEND_URL;
 const gateLimit=rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:true,legacyHeaders:false,keyGenerator:()=> 'staging-gate',store:new MongoRateLimitStore({scope:'gate',secret:env.JWT_SECRET}),passOnStoreError:false});
 const router=express.Router();router.use((_req,res,next)=>{res.set('Cache-Control','no-store');next();});
 const page='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>GRS staging access</title></head><body><main><h1>GRS authenticated staging</h1><p>Private, synthetic-only verification environment. No real institutional records.</p><form action="/staging-access" method="post"><label>Private staging access key <input name="key" type="password" autocomplete="off" required maxlength="64"></label><button type="submit">Continue to GRS</button></form></main></body></html>';
 router.get('/staging-access',(req,res)=>requestAccess(req,key)?res.redirect(303,'/'):res.type('html').send(page));
 router.post('/staging-access',(req,res,next)=>req.get('origin')===origin&&req.is('application/x-www-form-urlencoded')?next():res.status(403).json({error:'FORBIDDEN'}),gateLimit,express.urlencoded({extended:false,limit:'1kb',parameterLimit:1}),(req,res)=>{
  if(!req.body||Object.keys(req.body).length!==1||!byteEq(req.body.key,key))return res.status(401).json({error:'UNAUTHORIZED'});
  res.cookie(COOKIE,token(key),{...options,maxAge:WINDOW});return res.redirect(303,'/');
 });
 router.post('/staging-lock',(req,res)=>{if(req.get('origin')!==origin)return res.status(403).json({error:'FORBIDDEN'});res.clearCookie(COOKIE,options);clearSessionCookie(res);return res.redirect(303,'/staging-access');});
 router.use((req,res,next)=>{
  if(req.method==='GET'&&req.path==='/health')return next();
  if(requestAccess(req,key))return next();
  if(req.path==='/api'||req.path.startsWith('/api/'))return res.status(403).json({error:'STAGING_ACCESS_REQUIRED'});
  if(req.method==='GET'&&req.accepts('html'))return res.redirect(303,'/staging-access');
  return res.status(403).json({error:'STAGING_ACCESS_REQUIRED'});
 });return router;
}
module.exports={COOKIE,accessKey,token,validToken,requestAccess,stagingAccess};
