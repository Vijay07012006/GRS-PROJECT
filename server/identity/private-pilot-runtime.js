'use strict';
const express=require('express'),helmet=require('helmet'),{timingSafeEqual}=require('node:crypto'),{isIP}=require('node:net');
const {readPrivatePilotConfig}=require('../config/private-pilot-config');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {assertAuthenticatedPilotPrincipal}=require('../config/production-principal-verification');
const {MARKER,MARKER_ID,SCOPE,assertMarker}=require('./private-pilot-catalog');
const refuse=()=>{throw Error('Private pilot startup refused');};
const REMOTE=ip=>typeof ip==='string'&&ip.startsWith('::ffff:')?ip.slice(7):ip;
function authorizeHealth(req,config){
 const host=new URL(config.origin).host,ip=REMOTE(req.socket?.remoteAddress),forwarded=req.get('x-forwarded-for'),origin=req.get('origin'),auth=req.get('authorization');
 if(!config.proxyIps.includes(ip)||req.get('host')!==host||req.get('x-forwarded-proto')!=='https'||
   (req.get('x-forwarded-host')!==undefined&&req.get('x-forwarded-host')!==host)||(req.get('x-forwarded-port')!==undefined&&req.get('x-forwarded-port')!=='443')||
   req.get('forwarded')!==undefined||req.get('x-real-ip')!==undefined||typeof forwarded!=='string'||!isIP(forwarded)||origin!==undefined&&origin!==config.origin||
   typeof auth!=='string'||! /^Bearer [a-f0-9]{64}$/.test(auth))return false;
 return timingSafeEqual(Buffer.from(auth.slice(7),'hex'),Buffer.from(config.healthKey,'hex'));
}
async function openPrivateRuntime(env,{connect,clock=Date.now}={}){
 const config=readPrivatePilotConfig(env,'runtime'),verified=await connectVerifiedPilot(config,'runtime',connect?{connect}:{});
 const {connection,replicaSet}=verified;
 async function ready(recheck=true){
  if(recheck)await assertAuthenticatedPilotPrincipal(connection,{host:config.host,kind:'runtime'});
  const now=clock();if(!Number.isSafeInteger(now)||now<0)refuse();
  const marker=await connection.db.collection(MARKER).findOne({_id:MARKER_ID});
  if(await connection.db.collection(MARKER).countDocuments({},{limit:2})!==1)refuse();
  assertMarker(marker,config,replicaSet,'ready',now);
 }
 try{
  // Principal already verified by connector. App and routes do not exist
  // until exact signed real marker and private activation digest pass.
  await ready(false);
  const app=express();app.disable('x-powered-by');app.set('trust proxy',false);
  app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'none'"],frameAncestors:["'none'"],baseUri:["'none'"]}}}));
  app.use((_req,res,next)=>{res.set('Cache-Control','no-store');res.set('Referrer-Policy','no-referrer');next();});
  app.get('/health/private',async(req,res)=>{
   if(!authorizeHealth(req,config))return res.status(403).json({error:'UNAVAILABLE'});
   try{await ready();return res.json({status:'ready',scope:SCOPE});}catch{return res.status(503).json({error:'UNAVAILABLE'});}
  });
  // Deliberately no public health, owner, auth, staff, student, legacy or
  // arbitrary route injection. Health-only certificate cannot approve them.
  app.use((_req,res)=>res.status(404).json({error:'NOT_FOUND'}));
  return {app,port:config.port,scope:SCOPE,close:verified.close};
 }catch{await verified.close().catch(()=>{});refuse();}
}
module.exports={openPrivateRuntime,authorizeHealth};
