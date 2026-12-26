'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,createHash,createPublicKey,createPrivateKey,sign,verify}=require('node:crypto'),{spawnSync}=require('node:child_process'),path=require('node:path');
const api=require('../../scripts/edge-private-setup-material'),denied=/EDGE_PRIVATE_MATERIAL_REFUSED/;
const hex=()=>randomBytes(32).toString('hex');
const deliver=(h,name)=>{let value;assert.equal(api.deliverPrivateMaterialField(h,name,field=>{assert.equal(field.name,name);value=field.value;return true;}),undefined);return value;};
test('opaque in-memory material, exact one-time audience and no raw audience transfer',()=>{
 assert.throws(()=>api.createEdgePrivateSetupMaterial('override'),denied);
 const h=api.createEdgePrivateSetupMaterial();try{
  assert.deepEqual(Object.keys(h),['scope','syntheticSetupOnly']);assert(!api.edgePrivateMaterialStatus(h).audienceBound);
  assert.throws(()=>api.edgePrivateMaterialStatus({...h}),denied);
  assert.throws(()=>api.deliverPrivateMaterialField(h,'GRS_EDGE_PUBLIC_SPKI',()=>true),denied);
  for(const x of ['', 'G'.repeat(64),hex().toUpperCase(),hex()+' ',hex().slice(1)])assert.throws(()=>api.bindPrivateAccessAudience(h,x),denied);
  const audience=hex();assert.equal(api.bindPrivateAccessAudience(h,audience),undefined);assert.throws(()=>api.bindPrivateAccessAudience(h,hex()),denied);
  const status=api.edgePrivateMaterialStatus(h);assert(status.audienceBound);assert.equal(status.fields.length,9);assert(!JSON.stringify(status).includes(audience));
  assert.throws(()=>api.deliverPrivateMaterialField(h,'GRS_WORKER_ACCESS_AUDIENCE',()=>true),denied);
  assert(deliver(h,'GRS_EDGE_AUDIENCE_DIGEST')===createHash('sha256').update(audience,'utf8').digest('hex'));
  assert.throws(()=>deliver(h,'GRS_EDGE_AUDIENCE_DIGEST'),denied);
 }finally{api.disposeEdgePrivateSetupMaterial(h);}
 assert.throws(()=>api.edgePrivateMaterialStatus(h),denied);assert.doesNotThrow(()=>api.disposeEdgePrivateSetupMaterial(h));
});
test('actual canonical Ed25519 DER pair and distinct independent CSPRNG fields, correct destinations',()=>{
 const h=api.createEdgePrivateSetupMaterial(),audience=hex();try{
  api.bindPrivateAccessAudience(h,audience);const fields=api.edgePrivateMaterialStatus(h).fields,values=new Map();
  assert.deepEqual(fields.find(x=>x.name==='GRS_WORKER_SIGNING_PKCS8').destinations,['worker']);
  assert.deepEqual(fields.find(x=>x.name==='GRS_EDGE_MARKER').destinations,['render','migration']);
  for(const {name} of fields)values.set(name,deliver(h,name));
  const pub=Buffer.from(values.get('GRS_EDGE_PUBLIC_SPKI'),'base64url'),priv=Buffer.from(values.get('GRS_WORKER_SIGNING_PKCS8'),'base64url');
  try{assert.equal(pub.length,44);assert.equal(priv.length,48);assert.equal(values.get('GRS_EDGE_PUBLIC_SPKI').length,59);assert.equal(values.get('GRS_WORKER_SIGNING_PKCS8').length,64);
   assert(createHash('sha256').update(pub).digest('hex')===values.get('GRS_EDGE_KEY_ID'));
   const challenge=randomBytes(32);try{assert(verify(null,challenge,createPublicKey({key:pub,type:'spki',format:'der'}),sign(null,challenge,createPrivateKey({key:priv,type:'pkcs8',format:'der'}))));}finally{challenge.fill(0);}
   const hexes=[...values].filter(([k])=>!['GRS_EDGE_PUBLIC_SPKI','GRS_WORKER_SIGNING_PKCS8'].includes(k)).map(([,v])=>v);
   assert.equal(hexes.length,7);assert(hexes.every(v=>/^[a-f0-9]{64}$/.test(v)));assert.equal(new Set([...hexes,audience]).size,8);
   assert(api.edgePrivateMaterialStatus(h).fields.every(x=>x.delivered));
  }finally{pub.fill(0);priv.fill(0);values.clear();}
 }finally{api.disposeEdgePrivateSetupMaterial(h);}
});
test('failed or reentrant sink never reissues material; independent sessions differ',()=>{
 const a=api.createEdgePrivateSetupMaterial(),b=api.createEdgePrivateSetupMaterial();try{
  api.bindPrivateAccessAudience(a,hex());api.bindPrivateAccessAudience(b,hex());
  assert.throws(()=>api.deliverPrivateMaterialField(a,'GRS_EDGE_MARKER',()=>{assert.throws(()=>api.deliverPrivateMaterialField(a,'GRS_EDGE_FIXTURE_SEED',()=>true),denied);return false;}),denied);
  assert.throws(()=>deliver(a,'GRS_EDGE_MARKER'),denied);
  assert.throws(()=>api.deliverPrivateMaterialField(a,'GRS_EDGE_OPERATOR_KEY',()=>{throw Error('sink failure');}),denied);
  assert.throws(()=>deliver(a,'GRS_EDGE_OPERATOR_KEY'),denied);
  assert(deliver(a,'GRS_EDGE_SUBJECT_ALIAS')!==deliver(b,'GRS_EDGE_SUBJECT_ALIAS'));
 }finally{api.disposeEdgePrivateSetupMaterial(a);api.disposeEdgePrivateSetupMaterial(b);}
});
test('standalone direct execution is inert; no console output or generation entry point',()=>{
 const result=spawnSync(process.execPath,[path.resolve(__dirname,'../../scripts/edge-private-setup-material.js')],{encoding:'utf8',timeout:2000});
 assert.equal(result.status,0);assert.equal(result.stdout,'');assert.equal(result.stderr,'');
});
