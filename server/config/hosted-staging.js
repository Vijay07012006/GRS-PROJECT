// Hosted staging preflight is independent from the local pilot. The runtime
// requires a completed marker before startup and never imports real data.
const {createHash,timingSafeEqual}=require('node:crypto');
const {hasEdgePreviewEnv}=require('./production-reservation');
const {mfaKey,studentMfaKey}=require('../identity/mfa-crypto');
const DATABASE='grs_staging',USER='grs_staging_app';
const MARKER_ID='grs-hosted-staging-v1';
const refuse=()=>{throw Error('Hosted staging preflight refused');};
const atlasHost=v=>typeof v==='string'&&v.length<=253&&/^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.mongodb\.net$/.test(v);
const validMarker=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const markerDigest=v=>{if(!validMarker(v))refuse();return createHash('sha256').update('grs:hosted-staging:v1:'+v).digest('hex');};
function targetsStagingDatabase(uri){try{return decodeURIComponent(new URL(uri).pathname)==='/'+DATABASE;}catch{return false;}}
function databaseConfig(env){
 if(!env||hasEdgePreviewEnv(env))refuse();
 const host=env.GRS_STAGING_ATLAS_HOST;
 if(!atlasHost(host)||!validMarker(env.GRS_STAGING_MARKER)||typeof env.MONGO_URI!=='string'||env.MONGO_URI.length>4096)refuse();
 let uri;try{uri=new URL(env.MONGO_URI);}catch{refuse();}
 if(uri.protocol!=='mongodb+srv:'||uri.hostname!==host||uri.port||uri.hash||uri.username!==USER||!uri.password||uri.pathname!=='/'+DATABASE)refuse();
 const allowed=new Map([['retryWrites','true'],['w','majority'],['tls','true'],['authSource','admin'],['readPreference','primary']]);
 const seen=new Set();for(const [k,v] of uri.searchParams){if(seen.has(k)||(!allowed.has(k)&&k!=='appName')||(allowed.has(k)&&allowed.get(k)!==v)||(k==='appName'&&!/^[a-zA-Z0-9_-]{1,64}$/.test(v)))refuse();seen.add(k);}
 return Object.freeze({name:DATABASE,host,markerDigest:markerDigest(env.GRS_STAGING_MARKER)});
}
function hostedStagingConfig(env){
 if(!env||hasEdgePreviewEnv(env)||env.NODE_ENV!=='production'||env.GRS_HOSTED_STAGING_ENABLED!=='true'||env.GRS_WORKFLOW_ENABLED!=='true'||env.PUBLIC_REGISTRATION_ENABLED!=='false'||env.GRS_DISTRIBUTED_RATE_LIMIT!=='true'||env.GRS_REQUIRE_STAFF_MFA!=='true'||env.GRS_REQUIRE_STUDENT_MFA!=='true'||env.RENDER!=='true'||env.TRUST_PROXY!=='1')refuse();
 let origin;try{origin=new URL(env.FRONTEND_URL);}catch{refuse();}
 if(origin.protocol!=='https:'||origin.origin!==env.FRONTEND_URL||origin.origin!==env.RENDER_EXTERNAL_URL||!/^grs-staging(?:-[a-z0-9-]+)?\.onrender\.com$/.test(origin.hostname)||origin.username||origin.password||origin.port)refuse();
 const staff=mfaKey(env),student=studentMfaKey(env),access=env.GRS_STAGING_ACCESS_KEY;
 if(typeof access!=='string'||!validMarker(access)||[env.JWT_SECRET,env.GRS_STAGING_MARKER].includes(access)||staff?.equals(Buffer.from(access,'hex'))||student?.equals(Buffer.from(access,'hex')))refuse();
 if(!staff||!student||typeof env.JWT_SECRET!=='string'||!/^[a-f0-9]{64}$/.test(env.JWT_SECRET)||staff.equals(Buffer.from(env.JWT_SECRET,'hex'))||student.equals(Buffer.from(env.JWT_SECRET,'hex'))||env.JWT_SECRET===env.GRS_STAGING_MARKER||staff.equals(Buffer.from(env.GRS_STAGING_MARKER||'','hex'))||student.equals(Buffer.from(env.GRS_STAGING_MARKER||'','hex')))refuse();
 return Object.freeze({...databaseConfig(env),origin:origin.origin});
}
async function assertHostedConnection(connection,config){
 if(connection?.name!==DATABASE||config?.name!==DATABASE||!atlasHost(config.host)||!validMarker(config.markerDigest))refuse();
 if(connection.getClient()?.options?.srvHost!==config.host)refuse();
 const hello=await connection.db.admin().command({hello:1});
 if(hello?.isWritablePrimary!==true||typeof hello.setName!=='string'||!hello.setName)refuse();
 return hello.setName;
}
async function assertHostedTarget(connection,config){
 const replicaSet=await assertHostedConnection(connection,config);
 const marker=await connection.db.collection('grs_hosted_staging_owner').findOne({_id:MARKER_ID},{projection:{markerDigest:1,atlasHost:1,replicaSet:1,schemaVersion:1,syntheticOnly:1,state:1}});
 if(!marker||!validMarker(marker.markerDigest)||!timingSafeEqual(Buffer.from(marker.markerDigest,'hex'),Buffer.from(config.markerDigest,'hex'))||marker.atlasHost!==config.host||marker.replicaSet!==replicaSet||marker.schemaVersion!==1||marker.syntheticOnly!==true||marker.state!=='ready')refuse();
}
module.exports={DATABASE,USER,MARKER_ID,targetsStagingDatabase,databaseConfig,hostedStagingConfig,assertHostedConnection,assertHostedTarget};
