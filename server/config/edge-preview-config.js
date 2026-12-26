'use strict';
// Dedicated synthetic edge configuration only. No connector, listener, URI
// override or production approval. Secrets omitted from enumerable metadata.
const {createPublicKey,createHash}=require('node:crypto');
const {EDGE_DATABASE:DATABASE,EDGE_APP:APP_USER,EDGE_MIGRATOR:MIGRATION_USER}=require('./production-reservation');
const ROLES=Object.freeze({runtime:'grs_edge_preview_runtime',migration:'grs_edge_preview_schema_migrator'});
const MODE='GRS_CANONICAL_EDGE_MODE',COMMON=['GRS_EDGE_EXTERNAL_ORIGIN','GRS_EDGE_BACKEND_ORIGIN','GRS_EDGE_ATLAS_HOST','GRS_EDGE_REPLICA_SET','GRS_EDGE_PUBLIC_SPKI','GRS_EDGE_KEY_ID','GRS_EDGE_AUDIENCE_DIGEST','GRS_EDGE_SUBJECT_ALIAS','GRS_EDGE_MARKER','GRS_EDGE_FIXTURE_SEED','GRS_EDGE_CONFIRMATION'];
const RUNTIME=['GRS_EDGE_APP_URI','GRS_EDGE_ACCESS_KEY','GRS_EDGE_OPERATOR_KEY'],MIGRATION=['GRS_EDGE_MIGRATION_URI'];
const BLOCKED=new Set(['MONGO_URI','MONGODB_URI','DATABASE_URL','JWT_SECRET','FRONTEND_URL','PUBLIC_REGISTRATION_ENABLED','BREVO_API_KEY','SMTP_HOST','SMTP_USER','SMTP_PASS','EMAIL_USER','EMAIL_PASS','REDIS_URL']);
const DNS_LABEL='[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',EXTERNAL=new RegExp('^'+DNS_LABEL+'\\.'+DNS_LABEL+'\\.workers\\.dev$'),BACKEND=/^grs-canonical-edge-preview(?:-[a-z0-9]+)*\.onrender\.com$/;
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const refuse=()=>{throw Error('EDGE_PREVIEW_CONFIG_REFUSED');};
const brand=new WeakSet(),material=new WeakMap();
function origin(value,re){try{const u=new URL(value);if(typeof value!=='string'||value.length>253||u.origin!==value||u.protocol!=='https:'||u.port||u.username||u.password||!re.test(u.hostname)||u.hostname.split('.')[0].length>63)refuse();return value;}catch{refuse();}}
function readEdgePreviewConfig(env,kind){
 if(!env||!['runtime','migration'].includes(kind))refuse();
 const fields=[...COMMON,...(kind==='runtime'?RUNTIME:MIGRATION)];
 if(env.NODE_ENV!=='production'||env[MODE]!== (kind==='runtime'?'private-edge-preview':'edge-preview-migrate')||fields.some(k=>typeof env[k]!=='string')||
 Object.keys(env).some(k=>/^GRS_/i.test(k)&&![MODE,...fields].includes(k)||BLOCKED.has(k.toUpperCase())))refuse();
 const externalOrigin=origin(env.GRS_EDGE_EXTERNAL_ORIGIN,EXTERNAL),backendOrigin=origin(env.GRS_EDGE_BACKEND_ORIGIN,BACKEND),host=env.GRS_EDGE_ATLAS_HOST,replicaSet=env.GRS_EDGE_REPLICA_SET;
 if(!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.mongodb\.net$/.test(host)||host.length>253||!/^atlas-[a-z0-9-]{1,80}-shard-[0-9]{1,3}$/.test(replicaSet))refuse();
 const keyIdHex=env.GRS_EDGE_KEY_ID,accessAudienceDigestHex=env.GRS_EDGE_AUDIENCE_DIGEST,opaqueSubjectAliasHex=env.GRS_EDGE_SUBJECT_ALIAS,marker=env.GRS_EDGE_MARKER,seed=env.GRS_EDGE_FIXTURE_SEED;
 const values=[keyIdHex,accessAudienceDigestHex,opaqueSubjectAliasHex,marker,seed,...(kind==='runtime'?[env.GRS_EDGE_ACCESS_KEY,env.GRS_EDGE_OPERATOR_KEY]:[])];
 if(values.some(v=>!hex(v))||new Set(values).size!==values.length)refuse();
 const encoded=env.GRS_EDGE_PUBLIC_SPKI;let der;
 try{if(!/^[A-Za-z0-9_-]{59}$/.test(encoded))refuse();der=Buffer.from(encoded,'base64url');const k=createPublicKey({key:der,type:'spki',format:'der'});if(der.toString('base64url')!==encoded||k.asymmetricKeyType!=='ed25519'||!k.export({type:'spki',format:'der'}).equals(der)||createHash('sha256').update(der).digest('hex')!==keyIdHex)refuse();}catch{refuse();}
 const uri=env[kind==='runtime'?'GRS_EDGE_APP_URI':'GRS_EDGE_MIGRATION_URI'];let u;
 try{u=new URL(uri);if(uri.length>4096||u.protocol!=='mongodb+srv:'||u.hostname!==host||u.port||u.hash||!u.password||u.username!==(kind==='runtime'?APP_USER:MIGRATION_USER)||u.pathname!=='/'+DATABASE||uri!==u.href)refuse();}catch{refuse();}
 const allowed={retryWrites:'true',w:'majority',tls:'true',authSource:'admin',readPreference:'primary'},seen=new Set();
 for(const [k,v] of u.searchParams){if(seen.has(k)||!Object.hasOwn(allowed,k)||allowed[k]!==v)refuse();seen.add(k);}
 if(seen.size!==Object.keys(allowed).length)refuse();
 let port=null;
 if(kind==='runtime'){
  port=Number(env.PORT);if(env.GRS_EDGE_CONFIRMATION!=='PRIVATE_SYNTHETIC_EDGE_V1'||env.RENDER!=='true'||env.RENDER_EXTERNAL_URL!==backendOrigin||typeof env.PORT!=='string'||! /^[1-9][0-9]{3,4}$/.test(env.PORT)||port<1024||port>65535)refuse();
 }else if(env.GRS_EDGE_CONFIRMATION!=='CREATE_EMPTY_SYNTHETIC_EDGE_V1'||env.RENDER!==undefined||env.RENDER_EXTERNAL_URL!==undefined||env.PORT!==undefined)refuse();
 const config=Object.freeze({kind,externalOrigin,backendOrigin,host,replicaSet,keyIdHex,accessAudienceDigestHex,opaqueSubjectAliasHex,publicSpki:encoded,port,syntheticOnly:true});
 brand.add(config);material.set(config,Object.freeze({uri,marker,seed,...(kind==='runtime'?{access:env.GRS_EDGE_ACCESS_KEY,operator:env.GRS_EDGE_OPERATOR_KEY}:{})}));
 return config;
}
const isEdgePreviewConfig=(c,kind)=>brand.has(c)&&(kind===undefined||c.kind===kind);
function edgePreviewMaterial(c,name){if(!brand.has(c)||!Object.hasOwn(material.get(c),name))refuse();return material.get(c)[name];}
module.exports={DATABASE,APP_USER,MIGRATION_USER,ROLES,MODE,readEdgePreviewConfig,isEdgePreviewConfig,edgePreviewMaterial};
