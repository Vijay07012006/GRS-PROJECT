'use strict';
// Unmounted edge fixture composition. No external provider or real data.
const {createHmac,createPrivateKey,createPublicKey,randomBytes,sign}=require('node:crypto');
const {Types:{ObjectId}}=require('mongoose');
const {assertEdgePreviewContext,isEdgePreviewContext,edgePreviewContextMaterial}=require('./edge-preview-context');
const {isEdgeCanonicalPilotAuth}=require('./production-auth-core');
const {governancePayload,keyString,COMMAND_TTL}=require('./production-registry');
const refuse=()=>{throw Error('EDGE_FIXTURE_REFUSED');};
const FIXTURES=new WeakMap();
const DOMAIN='grs:private-edge-preview-fixture:v1:';
const materialNames=Object.freeze(['session','mfa','ceremony','rate','mailbox-proof','membership-proof','provisioning','account-proof']);
const fixtureEmails=Object.freeze(['owner','triage','resolver','supervisor','auditor','student','student-new'].map(x=>x+'@grs-edge-preview.invalid'));
const purposes=['owner','provisioning','eligibility'];
const labels=Object.freeze({school:'GRS Edge Synthetic School',department:'GRS Edge Synthetic Department'});
async function createEdgeFixtureMaterial(context,connection){
 let seed;
 try{
  const origin=await assertEdgePreviewContext(context,connection);
  const raw=edgePreviewContextMaterial(context,connection,'seed');if(typeof raw!=='string'||! /^[a-f0-9]{64}$/.test(raw))refuse();
  seed=Buffer.from(raw,'hex');let disposed=false;
  const deriveRaw=name=>createHmac('sha256',seed).update(DOMAIN+name).digest();
  const pair=name=>{const bytes=deriveRaw('signer:'+name);try{const privateKey=createPrivateKey({key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),bytes]),type:'pkcs8',format:'der'});return Object.freeze({privateKey,publicKey:createPublicKey(privateKey)});}finally{bytes.fill(0);}};
  const id=name=>{const bytes=deriveRaw(name);try{return bytes.subarray(0,12).toString('hex');}finally{bytes.fill(0);}};
  const keys=Object.freeze(Object.fromEntries(['platform','mailbox',...purposes].map(name=>[name,pair(name)])));
  const fixture=Object.freeze({institutionId:id('school'),departmentId:id('department'),emails:fixtureEmails,keys,derive(name){if(disposed||!isEdgePreviewContext(context,connection,origin)||!materialNames.includes(name))refuse();return deriveRaw('material:'+name);},dispose(){disposed=true;FIXTURES.delete(fixture);seed.fill(0);}});
  FIXTURES.set(fixture,{context,connection,origin});
  return fixture;
 }catch{seed?.fill(0);refuse();}
}
function isEdgeFixtureMaterial(fixture,context,connection,origin){const bound=FIXTURES.get(fixture);return Boolean(bound&&bound.context===context&&bound.connection===connection&&bound.origin===origin&&isEdgePreviewContext(context,connection,origin));}
async function ensureEdgeFixtureSchool(core,context,connection,fixture){
 try{
  const bound=FIXTURES.get(fixture);if(!bound||bound.context!==context||bound.connection!==connection||!isEdgeCanonicalPilotAuth(core,context,connection,bound.origin))refuse();
  if(await assertEdgePreviewContext(context,connection,bound.origin)!==bound.origin)refuse();
  const db=connection.db,{institutionId,departmentId}=fixture,inst=new ObjectId(institutionId),dept=new ObjectId(departmentId);
  const tables=['pilot_institutions','pilot_departments','pilot_school_signers'];
  const counts=await Promise.all(tables.map(n=>db.collection(n).countDocuments({},{limit:8})));
  const command=async(action,fields)=>{const issuedAt=Date.now();const payload={action,institutionId,departmentId:null,purpose:null,publicKey:null,label:null,expectedRevision:null,commandId:randomBytes(32).toString('base64url'),issuedAt,expiresAt:issuedAt+COMMAND_TTL,...fields};return core.registry.apply({payload,signature:sign(null,governancePayload(payload),fixture.keys.platform.privateKey).toString('base64url')});};
  if(counts.every(n=>n===0)){
   await command('register-school',{label:labels.school});await command('register-department',{departmentId,label:labels.department});
   for(const purpose of purposes)await command('set-signer',{purpose,publicKey:keyString(fixture.keys[purpose].publicKey)});
  }else if(counts.join(',')!=='1,1,3')refuse();
  const school=await db.collection(tables[0]).findOne({_id:inst,active:true,label:labels.school,revision:0}),department=await db.collection(tables[1]).findOne({_id:dept,institutionId:inst,active:true,label:labels.department,revision:0});if(!school||!department)refuse();
  for(const purpose of purposes)if(!await db.collection(tables[2]).findOne({institutionId:inst,purpose,active:true,revision:0,publicKey:keyString(fixture.keys[purpose].publicKey)}))refuse();
  if(await assertEdgePreviewContext(context,connection,bound.origin)!==bound.origin)refuse();
  return Object.freeze({syntheticOnly:true,institutionId,departmentId,emails:fixtureEmails});
 }catch{refuse();}
}
module.exports={createEdgeFixtureMaterial,isEdgeFixtureMaterial,ensureEdgeFixtureSchool,fixtureEmails};
