'use strict';
const {createHash,createHmac}=require('node:crypto'),mongoose=require('mongoose');
const {CATALOG,runtimeActions}=require('../config/production-preflight');
const {validatorFor,equivalent}=require('./production-identity-schema');
const {DATABASE,APP_USER,MIGRATION_USER,readHostedPreviewConfig,isHostedPreviewConfig}=require('../config/hosted-preview-config');
const MARKER='pilot_migration_marker',MARKER_ID='canonical-hosted-preview-v8',VERSION=8;
const CONTEXT=new WeakMap(),refuse=()=>{throw Error('Hosted preview refused');};
const exact=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===k.length&&k.every(v=>Object.hasOwn(o,v));
const same=(a,b)=>Array.isArray(a)&&a.length===b.length&&new Set(a).size===a.length&&b.every(v=>a.includes(v));
function previewPrivileges(kind){
 if(!['runtime','migration'].includes(kind))refuse();
 const privileges=Object.keys(CATALOG).map(collection=>({resource:{db:DATABASE,collection},actions:kind==='runtime'?runtimeActions(collection):['find','createIndex','createCollection',...(collection===MARKER?['insert','update']:[])]}));
 if(kind==='migration')privileges.push({resource:{db:DATABASE,collection:''},actions:['listCollections','listIndexes']});
 return {user:kind==='runtime'?APP_USER:MIGRATION_USER,role:kind==='runtime'?'grs_preview_runtime':'grs_preview_schema_migrator',authenticationDb:'admin',roleDb:'admin',privileges};
}
function assertObservedPreviewPrivileges(authInfo,kind){
 const p=previewPrivileges(kind),{authenticatedUsers:u,authenticatedUserRoles:r,authenticatedUserPrivileges:v}=authInfo||{};
 if(!Array.isArray(u)||u.length!==1||!exact(u[0],['user','db'])||u[0].user!==p.user||u[0].db!=='admin'||!Array.isArray(r)||r.length!==1||!exact(r[0],['role','db'])||r[0].role!==p.role||r[0].db!=='admin'||!Array.isArray(v)||v.length!==p.privileges.length||v.some(x=>!exact(x,['resource','actions'])||!exact(x.resource,['db','collection'])||x.resource.db!==DATABASE))refuse();
 for(const x of p.privileges){const m=v.filter(y=>y.resource.collection===x.resource.collection);if(m.length!==1||!same(m[0].actions,x.actions))refuse();}
}
async function assertPrincipal(connection,config){
 if(!isHostedPreviewConfig(config,config?.kind)||connection?.readyState!==1||connection.name!==DATABASE||connection.db?.databaseName!==DATABASE)refuse();
 const p=previewPrivileges(config.kind),o=connection.getClient()?.options;if(o?.srvHost!==config.host||o.tls!==true||o.credentials?.username!==p.user||o.credentials?.source!=='admin')refuse();
 const h=await connection.db.admin().command({hello:1}),s=await connection.db.command({connectionStatus:1,showPrivileges:true});if(h?.isWritablePrimary!==true||typeof h.setName!=='string'||!h.setName||s?.ok!==1)refuse();assertObservedPreviewPrivileges(s.authInfo,config.kind);return h.setName;
}
async function defaultConnect(uri,opts){const c=mongoose.createConnection(uri,opts);try{await c.asPromise();return c;}catch{await c.close().catch(()=>{});refuse();}}
async function connectPreview(config,connect){
 let c;try{c=await (connect||defaultConnect)(config.uri,{dbName:DATABASE,tls:true,serverSelectionTimeoutMS:10000,maxPoolSize:5,autoCreate:false,autoIndex:false,readPreference:'primary'});const replica=await assertPrincipal(c,config);return {connection:c,replica};}catch{if(c)await c.close().catch(()=>{});refuse();}
}
const hash={bsonType:'string',pattern:'^[a-f0-9]{64}$'},date={bsonType:'date'},str={bsonType:'string',minLength:1,maxLength:255};
function previewValidator(name){if(name!==MARKER)return validatorFor(name);return {$jsonSchema:{bsonType:'object',additionalProperties:false,required:['_id','schemaVersion','syntheticOnly','scope','state','origin','host','replica','catalogDigest','bindingDigest','createdAt','readyAt'],properties:{_id:{enum:[MARKER_ID]},schemaVersion:{bsonType:'int',enum:[VERSION]},syntheticOnly:{enum:[true]},scope:{enum:['private-hosted-preview']},state:{enum:['initializing','ready']},origin:str,host:str,replica:str,catalogDigest:hash,bindingDigest:hash,createdAt:date,readyAt:{anyOf:[date,{bsonType:'null'}]}}},$or:[{state:'initializing',readyAt:null},{state:'ready',readyAt:{$type:'date'}}]};}
function stable(v){return Array.isArray(v)?v.map(stable):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;}
function previewCatalogDigest(){return createHash('sha256').update(JSON.stringify(stable({validators:Object.keys(CATALOG).map(n=>[n,previewValidator(n)]),indexes:Object.entries(CATALOG).map(([n,ix])=>[n,ix.map(x=>({...x,key:Object.entries(x.key)}))]),privileges:['runtime','migration'].map(previewPrivileges)}))).digest('hex');}
function binding(config,replica){return createHmac('sha256',Buffer.from(config.marker,'hex')).update(JSON.stringify(['grs:private-hosted-preview:v8',config.origin,config.host,replica,previewCatalogDigest(),createHash('sha256').update(config.seed).digest('hex')])).digest('hex');}
function assertMarker(row,config,replica,now,state='ready'){
 if(!exact(row,['_id','schemaVersion','syntheticOnly','scope','state','origin','host','replica','catalogDigest','bindingDigest','createdAt','readyAt'])||row._id!==MARKER_ID||row.schemaVersion!==VERSION||row.syntheticOnly!==true||row.scope!=='private-hosted-preview'||row.state!==state||row.origin!==config.origin||row.host!==config.host||row.replica!==replica||row.catalogDigest!==previewCatalogDigest()||row.bindingDigest!==binding(config,replica)||!(row.createdAt instanceof Date)||!Number.isFinite(row.createdAt.valueOf())||row.createdAt.valueOf()>now||state==='initializing'&&row.readyAt!==null||state==='ready'&&(!(row.readyAt instanceof Date)||!Number.isFinite(row.readyAt.valueOf())||row.readyAt<row.createdAt||row.readyAt.valueOf()>now))refuse();
}
async function observeMarker(c,config,replica,now){const table=c.db.collection(MARKER);if(await table.countDocuments({},{limit:2})!==1)refuse();assertMarker(await table.findOne({_id:MARKER_ID}),config,replica,now);}
async function assertEmptyCatalog(db){
 const rows=await db.listCollections({},{nameOnly:false}).toArray();if(rows.length!==Object.keys(CATALOG).length)refuse();
 for(const [name,indexes] of Object.entries(CATALOG)){
  const row=rows.filter(r=>r.name===name);if(row.length!==1||row[0].type!=='collection'||row[0].options.validationLevel!=='strict'||row[0].options.validationAction!=='error'||!equivalent(row[0].options.validator,previewValidator(name)))refuse();
  const actual=await db.collection(name).indexes();if(actual.length!==indexes.length+1||actual.filter(x=>x.name==='_id_'&&JSON.stringify(x.key)==='{"_id":1}'&&Object.keys(x).every(k=>['v','key','name'].includes(k))).length!==1)refuse();
  for(const i of indexes){const expected={...i,unique:Boolean(i.unique)};if(actual.filter(x=>{const {name,v,...rest}=x;return name!=='_id_'&&JSON.stringify(rest.key)===JSON.stringify(i.key)&&equivalent({...rest,unique:Boolean(rest.unique)},expected);}).length!==1)refuse();}
  if(name!==MARKER&&await db.collection(name).countDocuments({},{limit:1})!==0)refuse();
 }
}
async function migrateHostedPreview(env,{connect,clock=Date.now}={}){
 const config=readHostedPreviewConfig(env,'migration'),{connection:c,replica}=await connectPreview(config,connect),db=c.db;
 try{if((await db.listCollections({},{nameOnly:true}).toArray()).length!==0)refuse();const now=clock();if(!Number.isSafeInteger(now)||now<0)refuse();
  const row={_id:MARKER_ID,schemaVersion:VERSION,syntheticOnly:true,scope:'private-hosted-preview',state:'initializing',origin:config.origin,host:config.host,replica,catalogDigest:previewCatalogDigest(),bindingDigest:binding(config,replica),createdAt:new Date(now),readyAt:null};
  await db.createCollection(MARKER,{validator:previewValidator(MARKER),validationLevel:'strict',validationAction:'error'});await db.collection(MARKER).insertOne(row);
  for(const [name,indexes] of Object.entries(CATALOG)){if(name===MARKER)continue;await db.createCollection(name,{validator:previewValidator(name),validationLevel:'strict',validationAction:'error'});for(const i of indexes){const {key,unique,...options}=i;await db.collection(name).createIndex(key,{...(unique?{unique:true}:{}),...options});}}
  await assertEmptyCatalog(db);const end=clock();if(!Number.isSafeInteger(end)||end<now)refuse();const changed=await db.collection(MARKER).updateOne({_id:MARKER_ID,state:'initializing',bindingDigest:row.bindingDigest},{$set:{state:'ready',readyAt:new Date(end)}});if(changed.modifiedCount!==1)refuse();await observeMarker(c,config,replica,end);return {status:'ready',scope:'private-hosted-preview',syntheticOnly:true,schemaVersion:VERSION};
 }catch{refuse();}finally{await c.close().catch(()=>{});}
}
async function openHostedPreviewContext(env,{connect,clock=Date.now}={}){
 const config=readHostedPreviewConfig(env,'runtime'),{connection,replica}=await connectPreview(config,connect);let closed=false;
 try{const now=clock();if(!Number.isSafeInteger(now)||now<0)refuse();await observeMarker(connection,config,replica,now);const context=Object.freeze({scope:'private-hosted-preview'});CONTEXT.set(context,{connection,config,replica,clock});return {context,connection,config,close:async()=>{if(closed)return;closed=true;CONTEXT.delete(context);await connection.close();}};}catch{await connection.close().catch(()=>{});refuse();}
}
function isHostedPreviewContext(context,connection,origin){return CONTEXT.has(context)&&CONTEXT.get(context).connection===connection&&(origin===undefined||CONTEXT.get(context).config.origin===origin);}
async function assertHostedPreviewContext(context,connection){const m=CONTEXT.get(context);if(!m||m.connection!==connection)refuse();try{const now=m.clock();if(!Number.isSafeInteger(now)||now<0||await assertPrincipal(connection,m.config)!==m.replica)refuse();await observeMarker(connection,m.config,m.replica,now);return Object.freeze({origin:m.config.origin});}catch{refuse();}}
module.exports={MARKER,MARKER_ID,VERSION,previewPrivileges,assertObservedPreviewPrivileges,previewValidator,previewCatalogDigest,migrateHostedPreview,openHostedPreviewContext,isHostedPreviewContext,assertHostedPreviewContext};

const {timingSafeEqual,randomBytes}=require('node:crypto'),{isIP}=require('node:net');
const ACCESS_COOKIE='__Host-grs_preview_access',OPERATOR_COOKIE='__Host-grs_preview_operator',GATE_TTL=8*60*60000;
function meta(context,connection){const m=CONTEXT.get(context);if(!m||m.connection!==connection)refuse();return m;}
function authorizeHostedPreviewIngress(context,connection,req){
 try{const {config}=meta(context,connection),host=new URL(config.origin).host,ip=String(req.socket?.remoteAddress||'').replace(/^::ffff:/,''),forwarded=req.get('x-forwarded-for');return config.proxyIps.includes(ip)&&req.get('host')===host&&req.get('x-forwarded-proto')==='https'&&(req.get('x-forwarded-host')===undefined||req.get('x-forwarded-host')===host)&&(req.get('x-forwarded-port')===undefined||req.get('x-forwarded-port')==='443')&&req.get('forwarded')===undefined&&req.get('x-real-ip')===undefined&&typeof forwarded==='string'&&Boolean(isIP(forwarded));}catch{return false;}
}
function cookieKey(context,connection,kind){const m=meta(context,connection);if(!['access','operator'].includes(kind))refuse();return {key:Buffer.from(m.config[kind],'hex'),now:m.clock()};}
function tokenMac(key,kind,value){return createHmac('sha256',key).update('grs:hosted-preview-gate:v8:'+kind+':'+value).digest('hex');}
function issueHostedPreviewGate(context,connection,kind,secret){const {key,now}=cookieKey(context,connection,kind);try{if(typeof secret!=='string'||! /^[a-f0-9]{64}$/.test(secret)||!timingSafeEqual(key,Buffer.from(secret,'hex'))||!Number.isSafeInteger(now)||now<0)refuse();const value=(now+GATE_TTL)+'.'+randomBytes(16).toString('hex');return value+'.'+tokenMac(key,kind,value);}finally{key.fill(0);}}
function verifyHostedPreviewGate(context,connection,kind,header){
 let key;try{const m=cookieKey(context,connection,kind);key=m.key;const name=kind==='access'?ACCESS_COOKIE:OPERATOR_COOKIE;if(typeof header!=='string'||header.length>4096)return false;const matches=header.split(';').map(x=>x.trim()).filter(x=>x.split('=')[0].trim()===name);if(matches.length!==1||!matches[0].startsWith(name+'='))return false;
 const token=matches[0].slice(name.length+1);if(! /^\d{12,15}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(token))return false;const [exp,nonce,mac]=token.split('.'),expires=Number(exp);return Number.isSafeInteger(m.now)&&m.now<expires&&expires-m.now<=GATE_TTL&&timingSafeEqual(Buffer.from(mac,'hex'),Buffer.from(tokenMac(key,kind,exp+'.'+nonce),'hex'));}catch{return false;}finally{key?.fill(0);}
}
module.exports={...module.exports,ACCESS_COOKIE,OPERATOR_COOKIE,GATE_TTL,authorizeHostedPreviewIngress,issueHostedPreviewGate,verifyHostedPreviewGate};
