'use strict';
const {isIP}=require('node:net');
const {hasEdgePreviewEnv}=require('./production-reservation');
const DATABASE='grs_canonical_preview',APP_USER='grs_preview_app',MIGRATION_USER='grs_preview_migrator';
const PREVIEW_HOST=/^grs-canonical-preview(?:-[a-z0-9]+)*\.onrender\.com$/;
const BRAND=new WeakSet();
const COMMON=['GRS_PREVIEW_ORIGIN','GRS_PREVIEW_ATLAS_HOST','GRS_PREVIEW_MARKER','GRS_PREVIEW_FIXTURE_SEED'];
const RUNTIME=['GRS_PREVIEW_APP_URI','GRS_PREVIEW_ACCESS_KEY','GRS_PREVIEW_OPERATOR_KEY','GRS_PREVIEW_TRUSTED_PROXY_IPS','GRS_PREVIEW_CONFIRMATION'];
const MIGRATION=['GRS_PREVIEW_MIGRATION_URI','GRS_PREVIEW_CONFIRMATION'];
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const refuse=()=>{throw Error('Hosted preview configuration refused');};
function readHostedPreviewConfig(env,kind){
 const fields=[...COMMON,...(kind==='runtime'?RUNTIME:MIGRATION)];
 if(!env||hasEdgePreviewEnv(env)||!['migration','runtime'].includes(kind)||env.NODE_ENV!=='production'||env.GRS_CANONICAL_PREVIEW_MODE!==(kind==='runtime'?'private-preview':'preview-migrate')||fields.some(k=>typeof env[k]!=='string')||Object.keys(env).some(k=>k.startsWith('GRS_PREVIEW_')&&!fields.includes(k)||k.startsWith('GRS_LOCAL_PREVIEW_')||k.startsWith('GRS_PILOT_')||k.startsWith('GRS_BREVO_')||k.startsWith('GRS_STAGING_')||k.startsWith('GRS_MFA_')||k.startsWith('GRS_STUDENT_MFA_')||k.startsWith('GRS_REQUIRE_')||['MONGO_URI','JWT_SECRET','FRONTEND_URL','GRS_CANONICAL_PILOT_MODE','PUBLIC_REGISTRATION_ENABLED','GRS_HOSTED_STAGING_ENABLED','GRS_WORKFLOW_ENABLED'].includes(k)))refuse();
 const origin=env.GRS_PREVIEW_ORIGIN,host=env.GRS_PREVIEW_ATLAS_HOST,marker=env.GRS_PREVIEW_MARKER,seed=env.GRS_PREVIEW_FIXTURE_SEED,raw=env[kind==='runtime'?'GRS_PREVIEW_APP_URI':'GRS_PREVIEW_MIGRATION_URI'];
 let o,u;try{o=new URL(origin);u=new URL(raw);}catch{refuse();}
 if(o.origin!==origin||o.protocol!=='https:'||!PREVIEW_HOST.test(o.hostname)||o.port||o.username||o.password||! /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.mongodb\.net$/.test(host)||!hex(marker)||!hex(seed)||marker===seed||raw.length>4096||u.protocol!=='mongodb+srv:'||u.hostname!==host||u.port||u.hash||u.username!==(kind==='runtime'?APP_USER:MIGRATION_USER)||!u.password||u.pathname!=='/'+DATABASE)refuse();
 const allowed=new Map([['retryWrites','true'],['w','majority'],['tls','true'],['authSource','admin'],['readPreference','primary']]),seen=new Set();
 for(const [k,v] of u.searchParams){if(seen.has(k)||allowed.get(k)!==v)refuse();seen.add(k);}if(!['retryWrites','w','tls','authSource'].every(k=>seen.has(k)))refuse();
 const config={kind,origin,host,marker,seed,uri:raw};
 if(kind==='runtime'){
  const access=env.GRS_PREVIEW_ACCESS_KEY,operator=env.GRS_PREVIEW_OPERATOR_KEY,rawIps=env.GRS_PREVIEW_TRUSTED_PROXY_IPS,port=Number(env.PORT),ips=rawIps.split(',');
  if(env.GRS_PREVIEW_CONFIRMATION!=='PRIVATE_SYNTHETIC_PREVIEW_V8'||env.RENDER!=='true'||env.RENDER_EXTERNAL_URL!==origin||!hex(access)||!hex(operator)||new Set([marker,seed,access,operator]).size!==4||rawIps.length>512||ips.length<1||ips.length>16||new Set(ips).size!==ips.length||ips.some(ip=>isIP(ip)!==4||ip.startsWith('127.')||ip.startsWith('0.')||+ip.split('.')[0]>=224)||typeof env.PORT!=='string'||! /^[1-9][0-9]{3,4}$/.test(env.PORT)||port<1024||port>65535)refuse();
  Object.assign(config,{access,operator,proxyIps:Object.freeze(ips),port});
 }else if(env.GRS_PREVIEW_CONFIRMATION!=='CREATE_EMPTY_SYNTHETIC_PREVIEW_V8')refuse();
 Object.freeze(config);BRAND.add(config);return config;
}
const isHostedPreviewConfig=(c,kind)=>BRAND.has(c)&&c.kind===kind;
module.exports={DATABASE,APP_USER,MIGRATION_USER,PREVIEW_HOST,readHostedPreviewConfig,isHostedPreviewConfig};
