'use strict';
// The canonical pilot has no runnable production adapter yet. Reserve a
// separate target and refuse it from every existing runtime/legacy entrypoint.
const DATABASE='grs_production_pilot',PRINCIPAL='grs_pilot_app',MIGRATOR='grs_pilot_migrator';
const EDGE_DATABASE='grs_canonical_edge_preview',EDGE_APP='grs_edge_preview_app',EDGE_MIGRATOR='grs_edge_preview_migrator';
const PREVIEW_DATABASE='grs_canonical_preview',PREVIEW_APP='grs_preview_app',PREVIEW_MIGRATOR='grs_preview_migrator';
function reservedUri(value){
 if(typeof value!=='string')return false;
 // Standard replica URIs can contain multiple hostnames (WHATWG URL rejects
 // some forms); parse only exact authority/path boundaries, never log input.
 const match=/^mongodb(?:\+srv)?:\/\/([^/?#]*)(\/[^?#]*)?(?:\?([^#]*))?(?:#.*)?$/i.exec(value);
 if(!match)return false;
 try{
  const app=decodeURIComponent((match[1].split('@').length>1?match[1].split('@')[0]:'').split(':')[0]).toLowerCase();
  const db=decodeURIComponent((match[2]||'').slice(1)).toLowerCase();
  const params=new URLSearchParams(match[3]||'');
  return [PRINCIPAL,MIGRATOR,PREVIEW_APP,PREVIEW_MIGRATOR,EDGE_APP,EDGE_MIGRATOR].includes(app)||[DATABASE,PREVIEW_DATABASE,EDGE_DATABASE].includes(db)||[...params].some(([k,v])=>k.toLowerCase()==='dbname'&&[DATABASE,PREVIEW_DATABASE,EDGE_DATABASE].includes(v.toLowerCase()));
 }catch{return false;}
}
function reservedOrigin(value){
 try{return /^(?:grs-pilot|grs-canonical-preview|grs-canonical-edge-preview)(?:-[a-z0-9]+)*\.(?:onrender\.com|vercel\.app)$/.test(new URL(value).hostname);}catch{return false;}
}
// Reject any edge mode presence, even blank/disabled or case alias, from
// pre-existing modes. No environment values are emitted or interpreted.
const hasEdgePreviewEnv=env=>Boolean(env&&Object.keys(env).some(k=>/^GRS_EDGE_/i.test(k)||/^GRS_CANONICAL_EDGE_MODE$/i.test(k)));
function assertLegacyRuntimeNotPilot(env=process.env){
 if((env.GRS_CANONICAL_PILOT_MODE!==undefined&&env.GRS_CANONICAL_PILOT_MODE!=='off')||
   env.GRS_CANONICAL_PREVIEW_MODE!==undefined||hasEdgePreviewEnv(env)||Object.keys(env).some(k=>k.startsWith('GRS_PILOT_')||k.startsWith('GRS_PREVIEW_')||k.startsWith('GRS_LOCAL_PREVIEW_'))||reservedUri(env.MONGO_URI)||reservedOrigin(env.FRONTEND_URL)||reservedOrigin(env.RENDER_EXTERNAL_URL))
  throw Error('Canonical production pilot is not enabled');
}
module.exports={DATABASE,PRINCIPAL,MIGRATOR,EDGE_DATABASE,EDGE_APP,EDGE_MIGRATOR,reservedUri,reservedOrigin,hasEdgePreviewEnv,assertLegacyRuntimeNotPilot};
