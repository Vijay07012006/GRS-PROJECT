'use strict';
const {createPublicKey,createHash}=require('node:crypto');
const {isIP}=require('node:net');
const {DATABASE,PRINCIPAL,MIGRATOR,hasEdgePreviewEnv}=require('./production-reservation');
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const refuse=()=>{throw Error('Private pilot configuration refused');};
const BRAND=new WeakSet();
const COMMON=['GRS_PILOT_ORIGIN','GRS_PILOT_ATLAS_HOST','GRS_PILOT_MARKER','GRS_PILOT_APPROVAL_ID','GRS_PILOT_RELEASE_PUBLIC_KEY'];
const RUNTIME=['GRS_PILOT_APP_URI','GRS_PILOT_ACTIVATION_KEY','GRS_PILOT_HEALTH_KEY','GRS_PILOT_TRUSTED_PROXY_IPS','GRS_PILOT_RUNTIME_CONFIRMATION'];
const MIGRATION=['GRS_PILOT_MIGRATION_URI','GRS_PILOT_MIGRATION_CONFIRMATION','GRS_PILOT_RELEASE_CERTIFICATE'];
function publicKey(value){
 if(typeof value!=='string'||! /^[A-Za-z0-9_-]{40,120}$/.test(value))refuse();
 try{const der=Buffer.from(value,'base64url');if(der.toString('base64url')!==value)refuse();const key=createPublicKey({key:der,format:'der',type:'spki'});if(key.type!=='public'||key.asymmetricKeyType!=='ed25519')refuse();return key;}catch{refuse();}
}
function proxyIps(value){
 if(typeof value!=='string'||value.length>512)refuse();
 const ips=value.split(',');
 // Exact trusted unicast IPv4 ingress addresses only; no wildcard/CIDR,
 // loopback, unspecified, multicast or mapped-address aliases.
 if(ips.length<1||ips.length>16||new Set(ips).size!==ips.length||ips.some(ip=>isIP(ip)!==4||ip.startsWith('127.')||ip.startsWith('0.')||ip==='255.255.255.255'||+ip.split('.')[0]>=224))refuse();
 return Object.freeze(ips);
}
function readPrivatePilotConfig(env,kind,operation=''){
 if(!env||hasEdgePreviewEnv(env)||!['runtime','migration'].includes(kind))refuse();
 const names=[...COMMON,...(kind==='runtime'?RUNTIME:MIGRATION)];
 const required=names.filter(n=>n!=='GRS_PILOT_RELEASE_CERTIFICATE'||operation==='certify');
 if(env.NODE_ENV!=='production'||env.GRS_CANONICAL_PILOT_MODE!==(kind==='runtime'?'private-runtime':'private-migrate')||required.some(n=>typeof env[n]!=='string')||
 Object.keys(env).some(n=>n.startsWith('GRS_PILOT_')&&!names.includes(n)||n.startsWith('GRS_PREVIEW_')||n.startsWith('GRS_LOCAL_PREVIEW_')||n==='GRS_CANONICAL_PREVIEW_MODE'||n.startsWith('GRS_BREVO_')||n.startsWith('GRS_STAGING_')||n.startsWith('GRS_MFA_')||n.startsWith('GRS_STUDENT_MFA_')||n.startsWith('GRS_REQUIRE_')||['MONGO_URI','FRONTEND_URL','JWT_SECRET','GRS_HOSTED_STAGING_ENABLED','GRS_STAGING_ACCESS_KEY','GRS_WORKFLOW_ENABLED','PUBLIC_REGISTRATION_ENABLED'].includes(n)))refuse();
 if(!hex(env.GRS_PILOT_MARKER)||! /^[A-Z0-9][A-Z0-9-]{7,63}$/.test(env.GRS_PILOT_APPROVAL_ID)||! /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.mongodb\.net$/.test(env.GRS_PILOT_ATLAS_HOST))refuse();
 let origin,uri;const raw=env[kind==='runtime'?'GRS_PILOT_APP_URI':'GRS_PILOT_MIGRATION_URI'];
 try{origin=new URL(env.GRS_PILOT_ORIGIN);uri=new URL(raw);}catch{refuse();}
 if(origin.protocol!=='https:'||origin.origin!==env.GRS_PILOT_ORIGIN||origin.username||origin.password||origin.port||!/^grs-pilot(?:-[a-z0-9]+)*\.onrender\.com$/.test(origin.hostname)||
 typeof raw!=='string'||raw.length>4096||uri.protocol!=='mongodb+srv:'||uri.hostname!==env.GRS_PILOT_ATLAS_HOST||uri.port||uri.hash||
 uri.username!==(kind==='runtime'?PRINCIPAL:MIGRATOR)||!uri.password||uri.pathname!=='/'+DATABASE)refuse();
 const allowed=new Map([['retryWrites','true'],['w','majority'],['tls','true'],['authSource','admin'],['readPreference','primary']]),seen=new Set();
 for(const [k,v] of uri.searchParams){if(seen.has(k)||allowed.get(k)!==v)refuse();seen.add(k);}
 if(!['retryWrites','w','tls','authSource'].every(k=>seen.has(k)))refuse();
 const base={kind,origin:origin.origin,host:env.GRS_PILOT_ATLAS_HOST,uri:raw,marker:env.GRS_PILOT_MARKER,approvalId:env.GRS_PILOT_APPROVAL_ID,releasePublicKey:publicKey(env.GRS_PILOT_RELEASE_PUBLIC_KEY)};
 if(kind==='runtime'){
  if(env.GRS_PILOT_RUNTIME_CONFIRMATION!=='PRIVATE_HEALTH_ONLY_V8'||env.RENDER!=='true'||env.RENDER_EXTERNAL_URL!==base.origin||
    !hex(env.GRS_PILOT_ACTIVATION_KEY)||!hex(env.GRS_PILOT_HEALTH_KEY)||new Set([base.marker,env.GRS_PILOT_ACTIVATION_KEY,env.GRS_PILOT_HEALTH_KEY]).size!==3)refuse();
  const port=Number(env.PORT);if(typeof env.PORT!=='string'||! /^[1-9][0-9]{3,4}$/.test(env.PORT)||!Number.isInteger(port)||port<1024||port>65535)refuse();
  const config=Object.freeze({...base,activationKey:env.GRS_PILOT_ACTIVATION_KEY,healthKey:env.GRS_PILOT_HEALTH_KEY,proxyIps:proxyIps(env.GRS_PILOT_TRUSTED_PROXY_IPS),port});BRAND.add(config);return config;
 }
 if(!['init','certify','inspect'].includes(operation)||env.GRS_PILOT_MIGRATION_CONFIRMATION!=={init:'CREATE_EMPTY_PRIVATE_PILOT_V8',inspect:'INSPECT_PRIVATE_PILOT_V8',certify:'CERTIFY_PRIVATE_HEALTH_ONLY_V8'}[operation]||
 (operation!=='certify'&&env.GRS_PILOT_RELEASE_CERTIFICATE!==undefined))refuse();
 const config=Object.freeze({...base,operation,certificate:env.GRS_PILOT_RELEASE_CERTIFICATE});BRAND.add(config);return config;
}
const activationDigest=value=>{if(!hex(value))refuse();return createHash('sha256').update('grs:private-pilot-activation:v8:'+value).digest('hex');};
const isPrivatePilotConfig=(value,kind)=>BRAND.has(value)&&value.kind===kind;
module.exports={readPrivatePilotConfig,activationDigest,isPrivatePilotConfig};
