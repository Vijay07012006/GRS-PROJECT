'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {DATABASE,PRINCIPAL,MIGRATOR,assertLegacyRuntimeNotPilot}=require('../config/production-reservation');
const {plannedProductionPrivileges}=require('../config/production-principal-verification');
const {readPrivatePilotConfig,activationDigest}=require('../config/private-pilot-config');
const {runPrivateMigration}=require('../identity/private-pilot-migration');
const {openPrivateRuntime,authorizeHealth}=require('../identity/private-pilot-runtime');
const {connectVerifiedPilot}=require('../config/private-pilot-connector');
const {MARKER,MARKER_ID,SCOPE,VERSION,payloadBytes,catalogDigest}=require('../identity/private-pilot-catalog');
const {CATALOG}=require('../config/production-preflight');
const hex=()=>randomBytes(32).toString('hex');
function fixture(){
 const keys=generateKeyPairSync('ed25519'),host='cluster-fixture.example.mongodb.net',origin='https://grs-pilot-fixture.onrender.com',now=Date.now(),activation=hex(),health=hex();
 const common={NODE_ENV:'production',GRS_PILOT_ORIGIN:origin,GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_MARKER:hex(),GRS_PILOT_APPROVAL_ID:'FIXTURE-APPROVAL',GRS_PILOT_RELEASE_PUBLIC_KEY:keys.publicKey.export({type:'spki',format:'der'}).toString('base64url')};
 const uri=user=>'mongodb+srv://'+user+':'+hex()+'@'+host+'/'+DATABASE+'?retryWrites=true&w=majority&tls=true&authSource=admin';
 const migrate={...common,GRS_CANONICAL_PILOT_MODE:'private-migrate',GRS_PILOT_MIGRATION_URI:uri(MIGRATOR),GRS_PILOT_MIGRATION_CONFIRMATION:'CREATE_EMPTY_PRIVATE_PILOT_V8'};
 const runtime={...common,GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_APP_URI:uri(PRINCIPAL),GRS_PILOT_ACTIVATION_KEY:activation,GRS_PILOT_HEALTH_KEY:health,GRS_PILOT_TRUSTED_PROXY_IPS:'10.1.2.3',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8',RENDER:'true',RENDER_EXTERNAL_URL:origin,PORT:'8080'};
 return {keys,host,origin,now,activation,health,migrate,runtime};
}
function mockStore(){
 const collections=new Map(),events=[];
 const clone=v=>structuredClone(v),same=(a,b)=>a instanceof Date&&b instanceof Date?a.valueOf()===b.valueOf():a===b;
 const match=(row,query)=>Object.entries(query).every(([k,v])=>same(row[k],v));
 const ops={databaseName:DATABASE,listCollections:()=>({toArray:async()=>{events.push('catalog');return [...collections].map(([name,r])=>({name,type:'collection',options:r.options}));}}),
  createCollection:async(name,options)=>{events.push('create:'+name);if(collections.has(name))throw Error('exists');collections.set(name,{options:clone(options),rows:[],indexes:[{v:2,name:'_id_',key:{_id:1}}]});},
  collection(name){
   const get=()=>{const r=collections.get(name);if(!r)throw Error('missing');return r;};
   return {insertOne:async row=>{events.push('insert:'+name);get().rows.push(clone(row));},findOne:async q=>{events.push('find:'+name);return clone(get().rows.find(r=>match(r,q))||null);},countDocuments:async(q={})=>get().rows.filter(r=>match(r,q)).length,
    updateOne:async(q,update)=>{events.push('update:'+name);const row=get().rows.find(r=>match(r,q));if(!row)return {modifiedCount:0};Object.assign(row,clone(update.$set));return {modifiedCount:1};},
    createIndex:async(key,options)=>get().indexes.push({v:2,name:Object.entries(key).map(([k,v])=>k+'_'+v).join('_'),key:clone(key),...clone(options)}),
    indexes:async()=>clone(get().indexes)};
  }
 };
 function connector(kind,host,wrong=false){return async(_uri,options)=>{
  events.push('connect:'+kind);assert.equal(options.dbName,DATABASE);assert.equal(options.tls,true);assert.equal(options.autoIndex,false);assert.equal(options.autoCreate,false);
  const plan=plannedProductionPrivileges(kind),db={...ops,admin:()=>({command:async()=>{events.push('hello');return {isWritablePrimary:true,setName:'fixture-rs'};}}),command:async()=>{events.push('auth:'+kind);return {ok:1,authInfo:{authenticatedUsers:[{user:plan.user,db:'admin'}],authenticatedUserRoles:[{role:wrong?'unexpected':plan.role,db:'admin'}],authenticatedUserPrivileges:plan.privileges}};}};
  return {readyState:1,name:DATABASE,db,getClient:()=>({options:{srvHost:host,tls:true,credentials:{username:plan.user,source:'admin'}}}),close:async()=>events.push('close:'+kind)};
 };}
 return {collections,events,connector};
}
test('private pilot config is explicit; legacy remains refused; malformed targets cannot connect',async()=>{
 const f=fixture(),valid=readPrivatePilotConfig(f.runtime,'runtime');assert.equal(valid.port,8080);
 assert.throws(()=>assertLegacyRuntimeNotPilot(f.runtime),/not enabled/);
 for(const delta of [{GRS_CANONICAL_PILOT_MODE:'preflight'},{GRS_PILOT_ACTIVATION_KEY:f.health},{GRS_PILOT_RUNTIME_CONFIRMATION:'enabled'},{RENDER_EXTERNAL_URL:'https://other.onrender.com'},{GRS_PILOT_TRUSTED_PROXY_IPS:'0.0.0.0/0'},{GRS_PILOT_TRUSTED_PROXY_IPS:'127.0.0.1'},{GRS_BREVO_API_KEY:hex()},{GRS_PILOT_EMAIL_MODE:'sandbox'},{GRS_PILOT_APP_URI:f.runtime.GRS_PILOT_APP_URI.replace(PRINCIPAL,MIGRATOR)}])assert.throws(()=>readPrivatePilotConfig({...f.runtime,...delta},'runtime'),/refused/);
 let touched=false;await assert.rejects(connectVerifiedPilot({...valid},'runtime',{connect:async()=>{touched=true;}}),/refused/);assert.equal(touched,false);
 for(const name of ['private-pilot-runtime.js','private-pilot-migrate.js']){
  const args=[path.resolve(__dirname,'../'+name),...(name.includes('migrate')?['init']:[])];const p=spawnSync(process.execPath,args,{env:{},encoding:'utf8',timeout:20000});
  assert.equal(p.status,1);assert.match(p.stdout+p.stderr,/REFUSED/);
 }
});
test('actual private migration/runtime entrypoints order auth before marker/catalog, certify empty catalog only, no legacy routes',async()=>{
 const f=fixture(),store=mockStore(),clock=()=>f.now,connect=store.connector('migration',f.host);
 const init=await runPrivateMigration(f.migrate,'init',{connect,clock});assert.equal(init.status,'provisioned');assert.equal(init.scope,SCOPE);assert.equal(init.releaseApproved,false);
 assert.equal(store.collections.size,Object.keys(CATALOG).length);assert(store.events.indexOf('auth:migration')<store.events.indexOf('catalog'));assert(store.events.indexOf('auth:migration')<store.events.indexOf('create:'+MARKER));
 const marker=store.collections.get(MARKER).rows[0];assert.equal(marker.syntheticOnly,false);assert.equal(marker._id,MARKER_ID);assert(!Object.hasOwn(marker,'certificate'));
 await assert.rejects(runPrivateMigration(f.migrate,'init',{connect,clock}),/refused/);
 const inspect=await runPrivateMigration({...f.migrate,GRS_PILOT_MIGRATION_CONFIRMATION:'INSPECT_PRIVATE_PILOT_V8'},'inspect',{connect,clock});assert.equal(inspect.catalogDigest,catalogDigest());
 const payload={purpose:'grs-private-pilot-release-v8',scope:SCOPE,approvalId:init.approvalId,schemaVersion:VERSION,catalogDigest:init.catalogDigest,bindingDigest:init.bindingDigest,origin:f.origin,activationDigest:activationDigest(f.activation),issuedAt:f.now,expiresAt:f.now+86400000};
 const receipt={payload,signature:sign(null,payloadBytes(payload),f.keys.privateKey).toString('base64url')},encoded=Buffer.from(JSON.stringify(receipt)).toString('base64url');
 const certEnv={...f.migrate,GRS_PILOT_MIGRATION_CONFIRMATION:'CERTIFY_PRIVATE_HEALTH_ONLY_V8',GRS_PILOT_RELEASE_CERTIFICATE:encoded};
 const changed={...receipt,payload:{...payload,scope:'all-routes'}};await assert.rejects(runPrivateMigration({...certEnv,GRS_PILOT_RELEASE_CERTIFICATE:Buffer.from(JSON.stringify(changed)).toString('base64url')},'certify',{connect,clock}),/refused/);
 assert.equal(marker.state,'provisioned');
 const priorIndex=store.collections.get('pilot_accounts').indexes.pop();await assert.rejects(runPrivateMigration(certEnv,'certify',{connect,clock}),/refused/);store.collections.get('pilot_accounts').indexes.push(priorIndex);
 const ready=await runPrivateMigration(certEnv,'certify',{connect,clock});assert.equal(ready.status,'ready');assert.equal(ready.releaseApproved,false);
 await assert.rejects(runPrivateMigration(certEnv,'certify',{connect,clock}),/refused/);
 const before=store.events.length;
 await assert.rejects(openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host,true),clock}),/refused/);
 assert(!store.events.slice(before).some(e=>e.startsWith('find:')));
 await assert.rejects(openPrivateRuntime({...f.runtime,GRS_PILOT_ACTIVATION_KEY:hex()},{connect:store.connector('runtime',f.host),clock}),/refused/);
 await assert.rejects(openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host),clock:()=>payload.expiresAt}),/refused/);
 const start=store.events.length,live=await openPrivateRuntime(f.runtime,{connect:store.connector('runtime',f.host),clock});
 assert.equal(live.scope,SCOPE);assert(store.events.slice(start).indexOf('auth:runtime')<store.events.slice(start).indexOf('find:'+MARKER));assert(!store.events.slice(start).includes('catalog'));
 let server;
 try{server=await new Promise(resolve=>{const s=live.app.listen(0,'127.0.0.1',()=>resolve(s));});const base='http://127.0.0.1:'+server.address().port;
  assert.equal((await fetch(base+'/health/private',{headers:{Authorization:'Bearer '+f.health}})).status,403);
  for(const path of ['/health','/api/admin/login','/api/pilot/owner/prepare','/api/pilot/student'])assert.equal((await fetch(base+path)).status,404);
 }finally{if(server)await new Promise(r=>server.close(r));await live.close();}
 const config=readPrivatePilotConfig(f.runtime,'runtime'),headers={host:new URL(f.origin).host,'x-forwarded-proto':'https','x-forwarded-for':'192.0.2.1',authorization:'Bearer '+f.health};
 const request=(patch={},remote='10.1.2.3')=>({socket:{remoteAddress:remote},get:n=>({...headers,...patch})[n]});
 assert(authorizeHealth(request(),config));
 for(const p of [{host:'foreign.example.invalid'},{'x-forwarded-proto':'http'},{'x-forwarded-for':'192.0.2.1, 10.1.2.3'},{authorization:'Bearer '+hex()},{origin:'https://foreign.example.invalid'},{forwarded:'for=192.0.2.1'}])assert(!authorizeHealth(request(p),config));
 assert(!authorizeHealth(request({},'127.0.0.1'),config));
});
test('existing synthetic marker cannot be upgraded by real migration',async()=>{
 const f=fixture(),store=mockStore();store.collections.set(MARKER,{rows:[{_id:'canonical-pilot-v8',syntheticOnly:true}],indexes:[],options:{}});
 await assert.rejects(runPrivateMigration(f.migrate,'init',{connect:store.connector('migration',f.host),clock:()=>f.now}),/refused/);
 assert.equal(store.collections.size,1);assert.equal(store.collections.get(MARKER).rows[0].syntheticOnly,true);assert(!store.events.some(e=>e.startsWith('create:')));
});

test('separate reviewed provider boundary rechecks marker, authenticated role, scoped school signer, quotas and exact policy; transport never proves possession',async()=>{
 const {createHash}=require('node:crypto'),{Types:{ObjectId}}=require('mongoose');
 const {openIdentityProviderBoundary,providerReleaseBytes,reservationDigest,providerRegistryDigest,PROVIDER_SCOPE}=require('../identity/private-pilot-runtime');
 const {IDENTITY_SCOPE,PURPOSES,proposalDigest,evidenceBytes}=require('../identity/private-pilot-identity-readiness');
 const {providerPolicyDigest,readCanonicalProviderConfig,createCanonicalBrevoDelivery}=require('../notifications/canonical-brevo-live');
 const {ENDPOINT}=require('../config/production-email-config');
 const f=fixture(),store=mockStore(),clock=()=>f.now,connect=store.connector('migration',f.host);
 const init=await runPrivateMigration(f.migrate,'init',{connect,clock});
 const release={purpose:'grs-private-pilot-release-v8',scope:SCOPE,approvalId:init.approvalId,schemaVersion:VERSION,catalogDigest:init.catalogDigest,bindingDigest:init.bindingDigest,origin:f.origin,activationDigest:activationDigest(f.activation),issuedAt:f.now,expiresAt:f.now+86400000};
 await runPrivateMigration({...f.migrate,GRS_PILOT_MIGRATION_CONFIRMATION:'CERTIFY_PRIVATE_HEALTH_ONLY_V8',GRS_PILOT_RELEASE_CERTIFICATE:Buffer.from(JSON.stringify({payload:release,signature:sign(null,payloadBytes(release),f.keys.privateKey).toString('base64url')})).toString('base64url')},'certify',{connect,clock});
 const pair=Object.fromEntries(Object.keys(PURPOSES).map(k=>[k,generateKeyPairSync('ed25519')])),keys=Object.fromEntries(Object.entries(pair).map(([k,v])=>[k,v.publicKey])),fp=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
 const institution={_id:new ObjectId(),active:true,revision:3,disabledAt:null,createdAt:new Date(f.now),updatedAt:new Date(f.now)},signer={_id:new ObjectId(),institutionId:institution._id,purpose:'owner',active:true,revision:2,disabledAt:null,createdAt:new Date(f.now),updatedAt:new Date(f.now),fingerprint:fp(keys.registry),publicKey:keys.registry.export({type:'spki',format:'der'}).toString('base64url')};
 const domain='fixture-'+randomBytes(16).toString('hex')+'.org',recipient='receiver@'+domain;
 const reservationKey=randomBytes(32),rateRows=new Map(),ceremonies=[],proofs=[];let wrongRole=false,wrongRegistry=false,wrongSigner=false,wrongReplica=false,providerCalls=0,code=201,now=f.now;
 const rate={async insertOne(row){const id=row.keyHash+':'+row.windowStart.valueOf();if(rateRows.has(id))throw Object.assign(Error('duplicate'),{code:11000});rateRows.set(id,row);},async findOneAndUpdate(q,u,o){const id=q.keyHash+':'+q.windowStart.valueOf();let row=rateRows.get(id);if(!row&&o?.upsert){row={keyHash:q.keyHash,windowStart:q.windowStart,hits:0,...u.$setOnInsert};rateRows.set(id,row);}if(!row||q.hits&&row.hits>=q.hits.$lt)return null;row.hits++;return row;}};
 const equal=(a,b)=>a instanceof ObjectId||b instanceof ObjectId?String(a)===String(b):a instanceof Date&&b instanceof Date?a.valueOf()===b.valueOf():a===b;
 const matches=(row,q)=>Object.entries(q).every(([k,v])=>v&&Object.getPrototypeOf(v)===Object.prototype?Object.entries(v).every(([op,val])=>op==='$gt'?row[k]>val:op==='$lt'?row[k]<val:op==='$exists'?Object.hasOwn(row,k)===val:op==='$eq'?equal(row[k],val):false):equal(row[k],v));
 const mailboxStore=rows=>({async findOne(q){return rows.find(r=>matches(r,q))??null;},async insertOne(row){if(rows.some(r=>equal(r.ceremonyRecordId,row.ceremonyRecordId)))throw Object.assign(Error('duplicate'),{code:11000});rows.push({...row});},async updateOne(q,u){const row=rows.find(r=>matches(r,q));if(!row)return {modifiedCount:0};Object.assign(row,u.$set);for(const k of Object.keys(u.$unset??{}))delete row[k];return {modifiedCount:1};}});
 const runtimeConnect=async(...args)=>{const c=await store.connector('runtime',f.host)(...args),db=c.db,original=db.collection,originalCommand=db.command,originalAdmin=db.admin;db.admin=()=>({command:async command=>{const result=await originalAdmin().command(command);return wrongReplica?{...result,setName:"unexpected-rs"}:result;}});db.command=async command=>{const result=await originalCommand(command);if(wrongRole)result.authInfo.authenticatedUserRoles[0].role='unexpected';return result;};db.collection=name=>name==='pilot_institutions'?{findOne:async q=>{assert(q._id.equals(institution._id));return wrongRegistry?{...institution,revision:4}:institution;}}:name==='pilot_school_signers'?{findOne:async q=>{assert(q.institutionId.equals(institution._id));return wrongSigner?{...signer,active:false}:signer;},countDocuments:async()=>1}:name==='pilot_rate_limits'?rate:name==='pilot_owner_ceremonies'?mailboxStore(ceremonies):name==='pilot_owner_mailbox_proofs'?mailboxStore(proofs):original(name);c.startSession=async()=>({withTransaction:async fn=>fn(),endSession:async()=>{}});return c;};
 const env={...f.runtime,GRS_CANONICAL_PILOT_MODE:'private-provider-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_PROVIDER_CANDIDATE_V8'};
 assert.throws(()=>readPrivatePilotConfig(env,'runtime'),/refused/);
 function review(policy){
  const proposal={scope:IDENTITY_SCOPE,schemaVersion:VERSION,catalogDigest:init.catalogDigest,bindingDigest:init.bindingDigest,origin:f.origin,approvalId:init.approvalId,registryDigest:providerRegistryDigest(institution,signer),providerDigest:providerPolicyDigest(policy),privacyDigest:hex(),issuedAt:f.now,expiresAt:f.now+600000};
  const receipts=Object.fromEntries(Object.entries(PURPOSES).map(([k,v])=>{const payload={purpose:v.purpose,claim:v.claim,proposalDigest:proposalDigest(proposal),recordDigest:proposal[v.digest],issuedAt:f.now,expiresAt:f.now+600000};return [k,{payload,signature:sign(null,evidenceBytes(payload),pair[k].privateKey).toString('base64url')}];}));
  const payload={scope:PROVIDER_SCOPE,proposalDigest:proposalDigest(proposal),registryKeyDigest:fp(keys.registry),providerKeyDigest:fp(keys.provider),securityKeyDigest:fp(keys.security),reservationKeyDigest:reservationDigest(reservationKey),issuedAt:f.now,expiresAt:f.now+600000};
  return {proposal,receipts,keys,approval:{payload,signature:sign(null,providerReleaseBytes(payload),f.keys.privateKey).toString('base64url')},policy,reservationKey,connect:runtimeConnect,clock:()=>now};
 }
 const policy={mode:'live',sender:'sender@'+domain,domain,recipient,institutionId:String(institution._id),purpose:'mailbox-owner-possession',consentDigest:hex(),dailyLimit:3,endpoint:ENDPOINT},input=review(policy);
 const providerValues={GRS_PILOT_PROVIDER_MODE:'live',GRS_PILOT_PROVIDER_BREVO_API_KEY:hex(),GRS_PILOT_PROVIDER_SENDER:policy.sender,GRS_PILOT_PROVIDER_DOMAIN:domain,GRS_PILOT_PROVIDER_RECIPIENT:recipient,GRS_PILOT_PROVIDER_INSTITUTION_ID:policy.institutionId,GRS_PILOT_PROVIDER_CONSENT_DIGEST:policy.consentDigest,GRS_PILOT_PROVIDER_DAILY_LIMIT:'3',GRS_PILOT_PROVIDER_RESERVATION_KEY:reservationKey.toString('hex')};
 const parsed=readCanonicalProviderConfig(providerValues);assert.equal(providerPolicyDigest(parsed.policy),providerPolicyDigest(policy));assert(parsed.reservationKey.equals(reservationKey));
 for(const delta of [{GRS_BREVO_API_KEY:hex()},{GRS_PILOT_PROVIDER_MODE:'sandbox-rehearsal'},{GRS_PILOT_PROVIDER_DAILY_LIMIT:'4'},{GRS_PILOT_PROVIDER_DOMAIN:'other.example.invalid'},{GRS_PILOT_PROVIDER_RECIPIENT:'foreign@example.invalid'}])assert.throws(()=>readCanonicalProviderConfig({...providerValues,...delta}),/unavailable/);
 const opts={...parsed,fetchImpl:async(url,req)=>{providerCalls++;assert.equal(url,ENDPOINT);assert.equal(req.redirect,'error');const body=JSON.parse(req.body);assert.equal(body.to[0].email,recipient);assert.equal(body.sender.email,policy.sender);assert(!body.headers);if(code===0)throw Error('unknown');return {status:code,get body(){throw Error('must not read');}};}};
 assert.throws(()=>createCanonicalBrevoDelivery({...opts,gate:Object.freeze({scope:PROVIDER_SCOPE})}),/refused/);
 await assert.rejects(openIdentityProviderBoundary(f.runtime,input),/refused/);
 await assert.rejects(openIdentityProviderBoundary(env,{...input,policy:{...policy,recipient:'other@'+domain}}),/refused/);
 await assert.rejects(openIdentityProviderBoundary(env,{...input,approval:{...input.approval,signature:randomBytes(64).toString('base64url')}}),/refused/);
 wrongRegistry=true;await assert.rejects(openIdentityProviderBoundary(env,input),/refused/);wrongRegistry=false;
 const opened=await openIdentityProviderBoundary(env,input),adapter=createCanonicalBrevoDelivery({...opts,gate:opened.gate});
 const msg={email:recipient,institutionId:policy.institutionId,purpose:policy.purpose,otp:String(randomBytes(2).readUInt16BE()).padStart(6,'0'),requestId:randomBytes(24).toString('hex'),expiresAt:f.now+120000};
 try{
  assert.deepEqual(await adapter.send({...msg,institutionId:String(new ObjectId())}),{status:'rejected'});
  assert.deepEqual(await adapter.send({...msg,email:'other@'+domain}),{status:'rejected'});
  const simultaneous=await Promise.all([adapter.send(msg),adapter.send(msg)]);assert.equal(simultaneous.filter(r=>r.status==='provider_accepted').length,1);assert.equal(simultaneous.filter(r=>r.status==='duplicate_or_quota').length,1);
  wrongRole=true;assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'authorization_unavailable'});wrongRole=false;
  wrongReplica=true;assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'authorization_unavailable'});wrongReplica=false;assert.equal(providerCalls,1);
  wrongSigner=true;assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'authorization_unavailable'});wrongSigner=false;
  code=503;const ambiguous={...msg,requestId:randomBytes(24).toString('hex')};assert.deepEqual(await adapter.send(ambiguous),{status:'unknown'});assert.deepEqual(await adapter.send(ambiguous),{status:'duplicate_or_quota'});
  code=429;assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'throttled'});
  assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'duplicate_or_quota'});assert.equal(providerCalls,3);
  assert(!JSON.stringify([...rateRows.values()]).includes(recipient));assert(!JSON.stringify([...rateRows.values()]).includes(msg.requestId));
  now=f.now+600000;assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex'),expiresAt:now+60000}),{status:'authorization_unavailable'});now=f.now;
 }finally{await opened.close();}
 assert.deepEqual(await adapter.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'authorization_unavailable'});
 // Exercise the real owner challenge with fictional transport and the same signed provider gate.
 const {createPrivateOwnerMailboxChallenge,createOwnerMailboxIssuer}=require('../identity/production-owner-mailbox'),{createHmac}=require('node:crypto');
 const realPolicy={...policy,recipient:'owner@'+domain},real=await openIdentityProviderBoundary(env,review(realPolicy));
 const material=randomBytes(32),ceremonyKey=randomBytes(32),hKey=createHmac('sha256',ceremonyKey).update('grs:pilot-owner-ceremony:handle-key:v2').digest();
 const h=(purpose,value)=>createHmac('sha256',hKey).update('grs:pilot-auth:v1:'+purpose+':'+value).digest('hex');
 const prepare=(email=realPolicy.recipient,org=institution._id)=>{const handle=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url');ceremonies.push({_id:new ObjectId(),institutionId:org,email,ceremonyId:randomBytes(32).toString('base64url'),handleDigest:h('owner-handle',handle),csrfDigest:h('owner-csrf',csrf),state:'prepared',consumedAt:null,createdAt:new Date(now),expiresAt:new Date(now+300000)});return {handle,csrf};};
 let delivered,realCalls=0,providerStatus=201;
 const realDelivery=createCanonicalBrevoDelivery({...opts,gate:real.gate,policy:realPolicy,fetchImpl:async(_url,req)=>{realCalls++;const body=JSON.parse(req.body);assert.equal(body.to[0].email,realPolicy.recipient);delivered=body.textContent.match(/\b[0-9]{6}\b/)[0];return {status:providerStatus};}});
 let challenge;
 try{
  await assert.rejects(createPrivateOwnerMailboxChallenge({delivery:{send:realDelivery.send},material,ceremonyKey}),/unavailable/);
  await assert.rejects(createPrivateOwnerMailboxChallenge({delivery:realDelivery,material:reservationKey,ceremonyKey}),/refused/);
  const issuerKeys=generateKeyPairSync('ed25519');assert.throws(()=>createOwnerMailboxIssuer({privateKey:issuerKeys.privateKey,publicKey:issuerKeys.publicKey,material,delivery:realDelivery}),/unavailable/);
  challenge=await createPrivateOwnerMailboxChallenge({delivery:realDelivery,material,ceremonyKey});assert.deepEqual(Object.keys(challenge).sort(),['dispose','start','verify']);
  for(const invalid of [prepare('foreign@'+domain),prepare(realPolicy.recipient,new ObjectId())])await assert.rejects(challenge.start(invalid.handle,invalid.csrf,{}),/OWNER_BOOTSTRAP_UNAVAILABLE/);
  const owner=prepare();await assert.rejects(challenge.start(owner.handle,randomBytes(32).toString('base64url'),{}),/OWNER_BOOTSTRAP_UNAVAILABLE/);assert.equal(realCalls,0);
  const started=await challenge.start(owner.handle,owner.csrf,{});assert.equal(started.state,'awaiting_code');assert.equal(realCalls,1);assert.equal(proofs[0].verifiedAt,null);assert.notEqual(proofs[0].digest,delivered);assert(!Object.hasOwn(proofs[0],'otp'));
  await assert.rejects(challenge.start(owner.handle,owner.csrf,{}),/OWNER_BOOTSTRAP_UNAVAILABLE/);assert.equal(realCalls,1);
  const wrong=delivered==='000000'?'000001':'000000';assert.equal((await challenge.verify(owner.handle,owner.csrf,{code:wrong})).attemptsRemaining,4);
  wrongSigner=true;await assert.rejects(challenge.verify(owner.handle,owner.csrf,{code:delivered}),/OWNER_BOOTSTRAP_UNAVAILABLE/);wrongSigner=false;
  assert.deepEqual(await challenge.verify(owner.handle,owner.csrf,{code:delivered}),{state:'verified',attemptsRemaining:0});assert(!Object.hasOwn(proofs[0],'digest'));assert.equal(proofs[0].state,'verified');
  await assert.rejects(challenge.verify(owner.handle,owner.csrf,{code:delivered}),/OWNER_BOOTSTRAP_UNAVAILABLE/);
  const failed=prepare();providerStatus=503;assert.equal((await challenge.start(failed.handle,failed.csrf,{})).state,'delivery_failed');assert(!Object.hasOwn(proofs[1],'digest'));await assert.rejects(challenge.verify(failed.handle,failed.csrf,{code:delivered}),/OWNER_BOOTSTRAP_UNAVAILABLE/);
  await real.close();await assert.rejects(challenge.verify(owner.handle,owner.csrf,{code:delivered}),/OWNER_BOOTSTRAP_UNAVAILABLE/);
 }finally{challenge?.dispose();await real.close();}
 const sandboxPolicy={...policy,mode:'sandbox'},sandbox=await openIdentityProviderBoundary(env,review(sandboxPolicy));
 try{const delivery=createCanonicalBrevoDelivery({...opts,gate:sandbox.gate,policy:sandboxPolicy,fetchImpl:async(url,req)=>{assert.equal(url,ENDPOINT);assert.equal(JSON.parse(req.body).headers['X-Sib-Sandbox'],'drop');return {status:201};}});assert.deepEqual(await delivery.send({...msg,requestId:randomBytes(24).toString('hex')}),{status:'sandbox_validated'});await assert.rejects(createPrivateOwnerMailboxChallenge({delivery,material,ceremonyKey}),/unavailable/);assert.throws(()=>createCanonicalBrevoDelivery({...opts,gate:sandbox.gate}),/refused/);}finally{await sandbox.close();}
});
