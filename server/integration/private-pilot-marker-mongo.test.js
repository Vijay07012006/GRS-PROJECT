'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {MARKER,MARKER_ID,SCOPE,VERSION,plannedValidator,catalogDigest,bindingDigest,payloadBytes,assertMarker}=require('../identity/private-pilot-catalog');
const {activationDigest}=require('../config/private-pilot-config');
test('actual BSON private marker validator distinct from synthetic marker, certificate state enforced',async()=>{
 const f=await openDisposable();
 try{
  const now=Date.now(),keys=generateKeyPairSync('ed25519');
  const config={kind:'runtime',host:'fixture.example.mongodb.net',origin:'https://grs-pilot-fixture.onrender.com',approvalId:'FIXTURE-APPROVAL',marker:randomBytes(32).toString('hex'),activationKey:randomBytes(32).toString('hex'),releasePublicKey:keys.publicKey};
  const marker={_id:MARKER_ID,schemaVersion:VERSION,syntheticOnly:false,state:'initializing',scope:SCOPE,approvalId:config.approvalId,atlasHost:config.host,replicaSet:'fixture-rs',origin:config.origin,bindingDigest:bindingDigest(config,'fixture-rs'),catalogDigest:catalogDigest(),createdAt:new Date(now),provisionedAt:null,readyAt:null};
  // Only the marker validator is rehearsed in an owned disposable namespace.
  // No actual private production connection or real account is created.
  await f.db.createCollection(MARKER,{validator:plannedValidator(MARKER),validationLevel:'strict',validationAction:'error'});
  const collection=f.db.collection(MARKER);
  await assert.rejects(collection.insertOne({...marker,syntheticOnly:true}),e=>e.code===121);
  await assert.rejects(collection.insertOne({...marker,_id:'canonical-pilot-v8'}),e=>e.code===121);
  await collection.insertOne(marker);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now)}}),e=>e.code===121);
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'provisioned',provisionedAt:new Date(now)}});
  const payload={purpose:'grs-private-pilot-release-v8',scope:SCOPE,approvalId:config.approvalId,schemaVersion:VERSION,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,origin:config.origin,activationDigest:activationDigest(config.activationKey),issuedAt:now,expiresAt:now+86400000};
  const certificate={payload,signature:sign(null,payloadBytes(payload),keys.privateKey).toString('base64url')};
  await collection.updateOne({_id:MARKER_ID},{$set:{state:'ready',readyAt:new Date(now),certificate}});
  const observed=await collection.findOne({_id:MARKER_ID});assert.doesNotThrow(()=>assertMarker(observed,config,'fixture-rs','ready',now));
  assert.throws(()=>assertMarker(observed,{...config,activationKey:randomBytes(32).toString('hex')},'fixture-rs','ready',now),/refused/);
  await assert.rejects(collection.updateOne({_id:MARKER_ID},{$unset:{certificate:''}}),e=>e.code===121);
 }finally{await closeDisposable(f,{drop:true});}
});

test('actual disposable Mongo reservation survives concurrent attempts and adapter recreation; bounded daily quota',async()=>{
 const {reserveDeliveryAttempt}=require('../notifications/canonical-brevo-live'),{CATALOG}=require('../config/production-preflight');
 const f=await openDisposable();
 try{
  const name='pilot_rate_limits';await f.db.createCollection(name,{validator:plannedValidator(name),validationLevel:'strict',validationAction:'error'});
  const collection=f.db.collection(name);for(const index of CATALOG[name]){const {key,unique,...options}=index;await collection.createIndex(key,{...(unique?{unique:true}:{}),...options});}
  const now=Date.now(),key=randomBytes(32),policyDigest=randomBytes(32).toString('hex'),requestId=randomBytes(24).toString('hex'),params={key,policyDigest,requestId,now,limit:3};
  const replay=await Promise.all(Array.from({length:8},()=>reserveDeliveryAttempt(collection,params)));assert.equal(replay.filter(Boolean).length,1);
  // New collection handle models process recreation using same persisted rows.
  assert.equal(await reserveDeliveryAttempt(f.db.collection(name),params),false);
  const concurrent=await Promise.all(Array.from({length:8},()=>reserveDeliveryAttempt(f.db.collection(name),{...params,requestId:randomBytes(24).toString('hex')})));assert.equal(concurrent.filter(Boolean).length,2);
  const rows=await collection.find({}).toArray();assert.equal(rows.filter(r=>r.windowStart.valueOf()===0).length,9);assert.equal(rows.filter(r=>r.windowStart.valueOf()!==0).length,1);assert.equal(rows.find(r=>r.windowStart.valueOf()!==0).hits,3);
  assert(!JSON.stringify(rows).includes(requestId));assert(!JSON.stringify(rows).includes(key.toString('hex')));
 }finally{await closeDisposable(f,{drop:true});}
});

test('private owner activation uses real disposable Mongo transactions and strict canonical validators',async()=>{
 const {createHash}=require('node:crypto'),{Types:{ObjectId}}=require('mongoose'),{DATABASE,PRINCIPAL}=require('../config/production-reservation'),{plannedProductionPrivileges}=require('../config/production-principal-verification');
 const {readPrivatePilotConfig}=require('../config/private-pilot-config'),{CATALOG}=require('../config/production-preflight'),{openIdentityProviderBoundary,providerRegistryDigest,providerReleaseBytes,reservationDigest,PROVIDER_SCOPE,ownerActivationBytes,ownerActivationKeyDigest,OWNER_ACTIVATION_SCOPE}=require('../identity/private-pilot-runtime');
 const {IDENTITY_SCOPE,PURPOSES,proposalDigest,evidenceBytes}=require('../identity/private-pilot-identity-readiness'),{providerPolicyDigest,createCanonicalBrevoDelivery}=require('../notifications/canonical-brevo-live'),{ENDPOINT}=require('../config/production-email-config'),{createPrivateOwnerActivation,privateOwnerApprovalBytes}=require('../identity/private-owner-activation'),{totp}=require('../identity/mfa-crypto');
 const f=await openDisposable();let boundary,activation,activationServer;
 try{
  const hex=()=>randomBytes(32).toString('hex'),now=Date.now(),releaseKey=generateKeyPairSync('ed25519'),host='fixture.example.mongodb.net',origin='https://grs-pilot-fixture.onrender.com',replicaSet='grsrs',fp=k=>createHash('sha256').update(k.export({type:'spki',format:'der'})).digest('hex');
  const env={NODE_ENV:'production',GRS_CANONICAL_PILOT_MODE:'private-runtime',GRS_PILOT_ORIGIN:origin,GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_MARKER:hex(),GRS_PILOT_APPROVAL_ID:'FIXTURE-APPROVAL',GRS_PILOT_RELEASE_PUBLIC_KEY:releaseKey.publicKey.export({type:'spki',format:'der'}).toString('base64url'),GRS_PILOT_APP_URI:'mongodb+srv://'+PRINCIPAL+':'+hex()+'@'+host+'/'+DATABASE+'?retryWrites=true&w=majority&tls=true&authSource=admin',GRS_PILOT_ACTIVATION_KEY:hex(),GRS_PILOT_HEALTH_KEY:hex(),GRS_PILOT_TRUSTED_PROXY_IPS:'10.1.2.3',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_HEALTH_ONLY_V8',RENDER:'true',RENDER_EXTERNAL_URL:origin,PORT:'8080'};
  const config=readPrivatePilotConfig(env,'runtime');
  for(const [name,indexes] of Object.entries(CATALOG)){await f.db.createCollection(name,{validator:plannedValidator(name),validationLevel:'strict',validationAction:'error'});for(const {key,unique,...rest} of indexes)await f.db.collection(name).createIndex(key,{...(unique?{unique:true}:{}),...rest});}
  const marker={_id:MARKER_ID,schemaVersion:VERSION,syntheticOnly:false,state:'ready',scope:SCOPE,approvalId:config.approvalId,atlasHost:host,replicaSet,origin,bindingDigest:bindingDigest(config,replicaSet),catalogDigest:catalogDigest(),createdAt:new Date(now),provisionedAt:new Date(now),readyAt:new Date(now)};
  const certificate={purpose:'grs-private-pilot-release-v8',scope:SCOPE,approvalId:config.approvalId,schemaVersion:VERSION,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,origin,activationDigest:activationDigest(config.activationKey),issuedAt:now,expiresAt:now+86400000};
  await f.db.collection(MARKER).insertOne({...marker,certificate:{payload:certificate,signature:sign(null,payloadBytes(certificate),releaseKey.privateKey).toString('base64url')}});
  const pair=Object.fromEntries(Object.keys(PURPOSES).map(k=>[k,generateKeyPairSync('ed25519')])),keys=Object.fromEntries(Object.entries(pair).map(([k,v])=>[k,v.publicKey])),common={active:true,revision:0,fence:0,disabledAt:null,createdAt:new Date(now),updatedAt:new Date(now)};
  const institution={_id:new ObjectId(),label:'Fictional School',...common},signer={_id:new ObjectId(),institutionId:institution._id,purpose:'owner',...common,publicKey:keys.registry.export({type:'spki',format:'der'}).toString('base64url'),fingerprint:fp(keys.registry)};
  await f.db.collection('pilot_institutions').insertOne(institution);await f.db.collection('pilot_school_signers').insertOne(signer);
  // All database writes use the owned loopback replica, not Atlas. Only the
  // connection metadata/role observation is mocked for the real-mode gate.
  const plan=plannedProductionPrivileges('runtime'),connection={name:DATABASE,readyState:1,getClient:()=>({options:{srvHost:host,tls:true,credentials:{username:plan.user,source:'admin'}}}),db:{databaseName:DATABASE,collection:n=>f.db.collection(n),admin:()=>({command:async()=>({isWritablePrimary:true,setName:replicaSet})}),command:async()=>({ok:1,authInfo:{authenticatedUsers:[{user:plan.user,db:'admin'}],authenticatedUserRoles:[{role:plan.role,db:'admin'}],authenticatedUserPrivileges:plan.privileges}})},startSession:()=>f.connection.startSession(),close:async()=>{}};
  // Signed registry management is a non-HTTP operator capability bound to
  // this exact certified database, not a public school-registration route.
  const {openPrivateRegistryAdmin,privateGovernanceBytes}=require('../identity/private-registry-admin'),{COMMAND_TTL,governancePayload}=require('../identity/production-registry');
  const admin=await openPrivateRegistryAdmin({...env,GRS_CANONICAL_PILOT_MODE:'private-registry-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_REGISTRY_COMMANDS_V8'},{connect:async()=>connection,clock:()=>now});
  try{
   const otherSchool=String(new ObjectId()),otherDepartment=String(new ObjectId()),command=(action,departmentId,label,expectedRevision=null)=>({action,institutionId:otherSchool,departmentId,purpose:null,publicKey:null,label,expectedRevision,commandId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+COMMAND_TTL});
   const register=command('register-school',null,'Fictional independent school'),receipt=(payload,digest=admin.bindingDigest)=>({payload,signature:sign(null,privateGovernanceBytes(payload,digest),releaseKey.privateKey).toString('base64url')});
   await assert.rejects(admin.apply(receipt(register,hex())),/unavailable/);await assert.rejects(admin.apply({payload:register,signature:sign(null,governancePayload(register),releaseKey.privateKey).toString('base64url')}),/unavailable/);
   assert.equal((await admin.apply(receipt(register))).status,'applied');await assert.rejects(admin.apply(receipt(register)),/unavailable/);
   assert.equal((await admin.apply(receipt(command('register-department',otherDepartment,'Fictional separate department')))).status,'applied');
   assert.equal((await admin.apply(receipt(command('disable-school',null,null,0)))).revision,1);
   assert.equal((await f.db.collection('pilot_institutions').findOne({_id:new ObjectId(otherSchool)})).active,false);assert.equal((await f.db.collection('pilot_institutions').findOne({_id:institution._id})).active,true);
  }finally{await admin.close();}
  const domain='fixture-'+randomBytes(16).toString('hex')+'.org',policy={mode:'live',sender:'sender@'+domain,domain,recipient:'receiver@'+domain,institutionId:String(institution._id),purpose:'mailbox-owner-possession',consentDigest:hex(),dailyLimit:3,endpoint:ENDPOINT},reservationKey=randomBytes(32);
  const proposal={scope:IDENTITY_SCOPE,schemaVersion:VERSION,catalogDigest:marker.catalogDigest,bindingDigest:marker.bindingDigest,origin,approvalId:marker.approvalId,registryDigest:providerRegistryDigest(institution,signer),providerDigest:providerPolicyDigest(policy),privacyDigest:hex(),issuedAt:now,expiresAt:now+1800000};
  const receipts=Object.fromEntries(Object.entries(PURPOSES).map(([k,v])=>{const payload={purpose:v.purpose,claim:v.claim,proposalDigest:proposalDigest(proposal),recordDigest:proposal[v.digest],issuedAt:now,expiresAt:now+1800000};return [k,{payload,signature:sign(null,evidenceBytes(payload),pair[k].privateKey).toString('base64url')}];}));
  const providerRelease={scope:PROVIDER_SCOPE,proposalDigest:proposalDigest(proposal),registryKeyDigest:fp(keys.registry),providerKeyDigest:fp(keys.provider),securityKeyDigest:fp(keys.security),reservationKeyDigest:reservationDigest(reservationKey),issuedAt:now,expiresAt:now+1800000};
  boundary=await openIdentityProviderBoundary({...env,GRS_CANONICAL_PILOT_MODE:'private-provider-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_PROVIDER_CANDIDATE_V8'},{proposal,receipts,keys,approval:{payload:providerRelease,signature:sign(null,providerReleaseBytes(providerRelease),releaseKey.privateKey).toString('base64url')},policy,reservationKey,connect:async()=>connection,clock:()=>now});
  const materials={mailboxKey:randomBytes(32),ceremonyKey:randomBytes(32),mfaKey:randomBytes(32)},activationPayload={scope:OWNER_ACTIVATION_SCOPE,proposalDigest:proposalDigest(proposal),providerDigest:providerPolicyDigest(policy),mailboxKeyDigest:ownerActivationKeyDigest(materials.mailboxKey),ceremonyKeyDigest:ownerActivationKeyDigest(materials.ceremonyKey),mfaKeyDigest:ownerActivationKeyDigest(materials.mfaKey),issuedAt:now,expiresAt:now+300000};
  let received;const delivery=createCanonicalBrevoDelivery({gate:boundary.gate,policy,reservationKey,apiKey:hex(),fetchImpl:async(_url,req)=>{received=JSON.parse(req.body).textContent.match(/\b[0-9]{6}\b/)[0];return {status:201};}});
  const {createPrivateOwnerActivationHttp}=require('../identity/private-owner-activation-http'),http=require('node:http');
  activation=await createPrivateOwnerActivationHttp({delivery,...materials,activationApproval:{payload:activationPayload,signature:sign(null,ownerActivationBytes(activationPayload),releaseKey.privateKey).toString('base64url')}});
  const serve=app=>http.createServer((req,res)=>{Object.defineProperty(req.socket,'remoteAddress',{value:'10.1.2.3',configurable:true});app(req,res);});
  const listen=server=>new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const request=(server,path,payload,extra={})=>new Promise((resolve,reject)=>{const data=payload===undefined?null:JSON.stringify(payload),headers={host:new URL(origin).host,'x-forwarded-proto':'https','x-forwarded-for':'192.0.2.1','x-grs-pilot':'1','sec-fetch-site':'same-origin',origin,...(data===null?{}:{'content-type':'application/json','content-length':Buffer.byteLength(data)}),...extra};for(const k of Object.keys(headers))if(headers[k]===undefined)delete headers[k];const req=http.request({hostname:'127.0.0.1',port:server.address().port,path,method:data===null?'GET':'POST',headers},res=>{let text='';res.setEncoding('utf8');res.on('data',x=>text+=x);res.on('end',()=>resolve({status:res.statusCode,body:res.headers['content-type']?.includes('json')?JSON.parse(text):text,cookies:res.headers['set-cookie']??[],headers:res.headers}));});req.on('error',reject);req.end(data??undefined);});
  activationServer=serve(activation.app);await listen(activationServer);
  const asset={ 'x-grs-pilot':undefined,origin:undefined,'sec-fetch-site':'none'};
  const page=await request(activationServer,'/owner',undefined,asset);assert.equal(page.status,200);assert.match(page.body,/approved institution reference and mailbox/);assert(!page.body.includes('operator mailbox'));assert.match(page.headers['content-security-policy'],/script-src 'self'/);assert.equal(page.headers['cache-control'],'no-store');
  assert.equal((await request(activationServer,'/owner',undefined,{...asset,'sec-fetch-site':'cross-site'})).status,403);
  assert.equal((await request(activationServer,'/owner.js',undefined,{...asset,'sec-fetch-site':'same-origin'})).status,200);
  assert.equal((await request(activationServer,'/api/pilot/owner/prepare',{institutionId:policy.institutionId,email:'wrong@'+domain})).status,403);
  const preparedResponse=await request(activationServer,'/api/pilot/owner/prepare',{institutionId:policy.institutionId,email:policy.recipient});assert.equal(preparedResponse.status,200);const prepared=preparedResponse.body;assert(!Object.hasOwn(prepared,'handle')&&!Object.hasOwn(prepared,'csrf'));assert.equal(preparedResponse.cookies.length,2);assert(preparedResponse.cookies[0].includes('HttpOnly')&&preparedResponse.cookies.every(v=>v.includes('Secure')&&v.includes('SameSite=Strict')));
  const ceremonyCookie=preparedResponse.cookies.map(v=>v.split(';')[0]).join('; '),ceremonyCsrf=preparedResponse.cookies[1].split(';')[0].split('=')[1],proofHeaders={cookie:ceremonyCookie,'x-grs-ceremony-csrf':ceremonyCsrf};
  assert.equal((await request(activationServer,'/api/pilot/owner/mailbox/start',{},{cookie:ceremonyCookie})).status,403);
  assert.equal((await request(activationServer,'/api/pilot/owner/mailbox/start',{},proofHeaders)).body.state,'awaiting_code');
  assert.equal((await request(activationServer,'/api/pilot/owner/mailbox/verify',{code:received},proofHeaders)).body.state,'verified');
  const approval={purpose:'private-institution-owner-approval-v8',institutionId:policy.institutionId,email:policy.recipient,ceremonyId:prepared.ceremonyId,issuedAt:now,expiresAt:now+300000};
  let acc=0,bits=0,decoded=[];for(const ch of prepared.setupKey){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch);bits+=5;if(bits>=8){bits-=8;decoded.push((acc>>>bits)&255);}}const seed=Buffer.from(decoded),authenticatorCode=totp(seed,Math.floor(now/30000)),nextCodes=[1,2,3].map(i=>totp(seed,Math.floor(now/30000)+i));seed.fill(0);
  const body={approval:{payload:approval,signature:sign(null,privateOwnerApprovalBytes(approval),pair.registry.privateKey).toString('base64url')},password:randomBytes(24).toString('base64url'),authenticatorCode};
  assert.equal(await f.db.collection('pilot_accounts').countDocuments(),0);
  // Duplicate attempts race on the same ceremony; transaction fences and unique
  // indexes permit exactly one identity, grant and proof consumption.
  const results=await Promise.all([request(activationServer,'/api/pilot/owner/complete',body,proofHeaders),request(activationServer,'/api/pilot/owner/complete',body,proofHeaders)]);assert.equal(results.filter(r=>r.status===200).length,1);assert.deepEqual(results.find(r=>r.status===200).body,{status:'created'});
  for(const n of ['accounts','credentials','owner_grants','owner_authorities'])assert.equal(await f.db.collection('pilot_'+n).countDocuments(),1);
  assert.equal(await f.db.collection('pilot_audit').countDocuments({institutionId:institution._id,event:'owner_bootstrap',outcome:'success'}),1);
  assert.equal(await f.db.collection('pilot_audit').countDocuments({event:'registry_governance',outcome:'success'}),3);
  assert.equal((await f.db.collection('pilot_owner_mailbox_proofs').findOne({ceremonyId:prepared.ceremonyId})).state,'consumed');assert.equal((await f.db.collection('pilot_owner_ceremonies').findOne({ceremonyId:prepared.ceremonyId})).state,'completed');
  assert.equal((await request(activationServer,'/api/pilot/owner/complete',body,proofHeaders)).status,403);await new Promise(resolve=>activationServer.close(resolve));activationServer=null;
  // Real private owner session routes use the same persisted account and MFA,
  // but require an independently signed session release and exact ingress.
  const {ownerSessionBytes,ownerSessionKeyDigest,OWNER_SESSION_SCOPE}=require('../identity/private-pilot-runtime'),{openPrivateOwnerSessionRuntime}=require('../identity/private-owner-session-http');
  const identityId=String((await f.db.collection('pilot_accounts').findOne({canonicalEmail:policy.recipient}))._id),sessionMaterials={session:randomBytes(32),mfa:materials.mfaKey,rate:randomBytes(32)};let sessionNow=now+30000;
  const sessionPayload={scope:OWNER_SESSION_SCOPE,proposalDigest:proposalDigest(proposal),institutionId:policy.institutionId,identityId,sessionKeyDigest:ownerSessionKeyDigest(sessionMaterials.session),mfaKeyDigest:ownerSessionKeyDigest(sessionMaterials.mfa),rateKeyDigest:ownerSessionKeyDigest(sessionMaterials.rate),issuedAt:sessionNow,expiresAt:now+1800000};
  const runtime=await openPrivateOwnerSessionRuntime({...env,GRS_CANONICAL_PILOT_MODE:'private-owner-session-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_OWNER_SESSION_CANDIDATE_V8'},{proposal,receipts,keys,approval:{payload:sessionPayload,signature:sign(null,ownerSessionBytes(sessionPayload),releaseKey.privateKey).toString('base64url')},materials:sessionMaterials,connect:async()=>connection,clock:()=>sessionNow});
  // Test-only simulated trusted ingress; no actual reverse proxy or external
  // endpoint is contacted. The Express body/cookie/router runs over HTTP.
  const server=http.createServer((req,res)=>{Object.defineProperty(req.socket,'remoteAddress',{value:'10.1.2.3',configurable:true});runtime.app(req,res);});
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const call=(path,payload,extra={})=>new Promise((resolve,reject)=>{const data=payload===undefined?null:JSON.stringify(payload),request=http.request({hostname:'127.0.0.1',port:server.address().port,path,method:data===null?'GET':'POST',headers:{host:new URL(origin).host,'x-forwarded-proto':'https','x-forwarded-for':'192.0.2.1','x-grs-pilot':'1','sec-fetch-site':'same-origin',origin,...(data===null?{}:{'content-type':'application/json','content-length':Buffer.byteLength(data)}),...extra}},response=>{let text='';response.setEncoding('utf8');response.on('data',x=>text+=x);response.on('end',()=>resolve({status:response.statusCode,body:JSON.parse(text),cookies:response.headers['set-cookie']??[]}));});request.on('error',reject);request.end(data??undefined);});
  try{
   const signIn=await request(server,'/owner-sign-in',undefined,asset);assert.equal(signIn.status,200);assert.match(signIn.body,/Sign in securely/);assert.match(signIn.headers['content-security-policy'],/script-src 'self'/);assert.equal((await request(server,'/owner-session.js',undefined,{...asset,'sec-fetch-site':'same-origin'})).status,200);assert.equal((await request(server,'/owner-sign-in',undefined,{...asset,'sec-fetch-site':'cross-site'})).status,403);
   assert.equal((await call('/api/pilot/session',undefined)).status,403);assert.equal((await call('/api/pilot/login',{email:policy.recipient,password:body.password,authenticatorCode:nextCodes[0]},{origin:'https://foreign.invalid'})).status,403);
   const login={email:policy.recipient,password:body.password,authenticatorCode:nextCodes[0]},attempts=await Promise.all([call('/api/pilot/login',login),call('/api/pilot/login',login)]);assert.equal(attempts.filter(r=>r.status===200).length,1);const signed=attempts.find(r=>r.status===200);assert.equal(signed.body.status,'authenticated');assert(!Object.hasOwn(signed.body,'bearer'));assert.equal(signed.cookies.length,2);assert(signed.cookies[0].includes('HttpOnly')&&signed.cookies.every(v=>v.includes('Secure')&&v.includes('SameSite=Strict')));
   const cookie=signed.cookies.map(v=>v.split(';')[0]).join('; '),csrf=signed.cookies[1].split(';')[0].split('=')[1];assert.equal((await call('/api/pilot/session',undefined,{cookie})).body.identityId,identityId);assert.equal((await call('/api/pilot/context/'+policy.institutionId,undefined,{cookie})).status,200);assert.equal((await call('/api/pilot/context/'+String(new ObjectId()),undefined,{cookie})).status,403);assert.equal((await call('/api/pilot/logout',{},{cookie})).status,403);assert.equal((await call('/api/pilot/logout',{},{cookie,'x-grs-csrf':csrf})).status,200);assert.equal((await call('/api/pilot/session',undefined,{cookie})).status,403);
   sessionNow+=30000;const second=await call('/api/pilot/login',{...login,authenticatorCode:nextCodes[1]});assert.equal(second.status,200);const cookie2=second.cookies.map(v=>v.split(';')[0]).join('; '),csrf2=second.cookies[1].split(';')[0].split('=')[1];sessionNow+=30000;assert.equal((await call('/api/pilot/revoke-all',{currentPassword:body.password,authenticatorCode:nextCodes[2]},{cookie:cookie2,'x-grs-csrf':csrf2})).status,200);assert.equal((await call('/api/pilot/session',undefined,{cookie:cookie2})).status,403);
   assert.equal((await call('/api/pilot/owner/prepare',{})).status,404);
  }finally{await new Promise(resolve=>server.close(resolve));await runtime.close();}

  // The exact member provider policy and independent school provisioning
  // signature create a verified account only, never a staff/student grant.
  const {accountProvisioningBytes,ACCOUNT_PROVISIONING_SCOPE}=require('../identity/private-pilot-runtime'),{privateProvisioningPayload,createPrivateAccountProvisioning}=require('../identity/production-account-provisioning'),{createPrivateMemberHttp}=require('../identity/private-member-http');
  const records=generateKeyPairSync('ed25519'),recordsKeys={...keys,registry:records.publicKey},recordsSigner={_id:new ObjectId(),institutionId:institution._id,purpose:'provisioning',...common,publicKey:records.publicKey.export({type:'spki',format:'der'}).toString('base64url'),fingerprint:fp(records.publicKey)};
  await f.db.collection('pilot_school_signers').insertOne(recordsSigner);
  // Keep the shared institution's fake clock monotonic across both accounts.
  // The first member session fences the registry at memberNow + 60s.
  // A later independent provider must not see timestamps from its own future.
  const ownerPassword=body.password,ownerMaterials=sessionMaterials;
  const eligibilityKeys=generateKeyPairSync('ed25519'),eligibilitySigner={_id:new ObjectId(),institutionId:institution._id,purpose:'eligibility',...common,publicKey:eligibilityKeys.publicKey.export({type:'spki',format:'der'}).toString('base64url'),fingerprint:fp(eligibilityKeys.publicKey)};
  const department={_id:new ObjectId(),institutionId:institution._id,label:'Fictional department',...common};
  await f.db.collection('pilot_school_signers').insertOne(eligibilitySigner);await f.db.collection('pilot_departments').insertOne(department);
  function testCode(setupKey,time){let acc=0,bits=0,decoded=[];for(const ch of setupKey){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch);bits+=5;if(bits>=8){bits-=8;decoded.push((acc>>>bits)&255);}}const seed=Buffer.from(decoded);try{return totp(seed,Math.floor(time/30000));}finally{seed.fill(0);decoded.fill(0);}}
  let nextMemberNow=sessionNow+30000;
  for(const purpose of ['staff-account','student-account']){
   const memberNow=nextMemberNow,memberPolicy={...policy,purpose,recipient:purpose+'@'+domain,consentDigest:hex()},memberReservation=randomBytes(32),memberProposal={...proposal,registryDigest:providerRegistryDigest(institution,recordsSigner,'provisioning'),providerDigest:providerPolicyDigest(memberPolicy),privacyDigest:hex()};
   const memberReceipts=Object.fromEntries(Object.entries(PURPOSES).map(([k,v])=>{const payload={purpose:v.purpose,claim:v.claim,proposalDigest:proposalDigest(memberProposal),recordDigest:memberProposal[v.digest],issuedAt:now,expiresAt:now+1800000};return [k,{payload,signature:sign(null,evidenceBytes(payload),k==='registry'?records.privateKey:pair[k].privateKey).toString('base64url')}];}));
   const memberRelease={...providerRelease,proposalDigest:proposalDigest(memberProposal),registryKeyDigest:fp(records.publicKey),reservationKeyDigest:reservationDigest(memberReservation)};
   const memberBoundary=await openIdentityProviderBoundary({...env,GRS_CANONICAL_PILOT_MODE:'private-provider-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_PROVIDER_CANDIDATE_V8'},{proposal:memberProposal,receipts:memberReceipts,keys:recordsKeys,approval:{payload:memberRelease,signature:sign(null,providerReleaseBytes(memberRelease),releaseKey.privateKey).toString('base64url')},policy:memberPolicy,reservationKey:memberReservation,connect:async()=>connection,clock:()=>memberNow});
   let memberApp;
   try{
    const provisioningKey=randomBytes(32),mfaKey=materials.mfaKey,memberGrant={scope:ACCOUNT_PROVISIONING_SCOPE,proposalDigest:proposalDigest(memberProposal),providerDigest:providerPolicyDigest(memberPolicy),provisioningKeyDigest:ownerActivationKeyDigest(provisioningKey),mfaKeyDigest:ownerActivationKeyDigest(mfaKey),issuedAt:memberNow,expiresAt:now+1800000};
    let memberCode,dispatches=0;
    const memberDelivery=createCanonicalBrevoDelivery({gate:memberBoundary.gate,policy:memberPolicy,reservationKey:memberReservation,apiKey:hex(),fetchImpl:async(_url,req)=>{const msg=JSON.parse(req.body);assert.equal(msg.to[0].email,memberPolicy.recipient);memberCode=msg.textContent.match(/\b[0-9]{6}\b/)[0];dispatches++;return {status:201};}});
    const options={delivery:memberDelivery,provisioningKey,mfaKey,approval:{payload:memberGrant,signature:sign(null,accountProvisioningBytes(memberGrant),releaseKey.privateKey).toString('base64url')}};
    await assert.rejects(createPrivateAccountProvisioning({...options,delivery}),/unavailable/);
    await assert.rejects(createPrivateAccountProvisioning({...options,mfaKey:randomBytes(32)}),/refused/);
    memberApp=await createPrivateMemberHttp(options);activationServer=serve(memberApp.app);await listen(activationServer);
    const memberPage=await request(activationServer,'/member/setup',undefined,asset);assert.equal(memberPage.status,200);assert.match(memberPage.body,/not a role or student enrollment/);assert.equal((await request(activationServer,'/owner',undefined,asset)).status,403);
    const memberProof={purpose,institutionId:policy.institutionId,email:memberPolicy.recipient,approvalId:randomBytes(32).toString('base64url'),issuedAt:memberNow,expiresAt:memberNow+300000};
    const schoolProof=p=>({payload:p,signature:sign(null,privateProvisioningPayload(p),records.privateKey).toString('base64url')});
    for(const invalid of [{...memberProof,email:'foreign@'+domain},{...memberProof,institutionId:String(new ObjectId())},{...memberProof,purpose:purpose==='staff-account'?'student-account':'staff-account'}]){
     assert.equal((await request(activationServer,'/api/pilot/member/begin',{approval:schoolProof(invalid)})).status,403);
    }
    assert.equal(dispatches,0);
    const start=await request(activationServer,'/api/pilot/member/begin',{approval:schoolProof(memberProof)});assert.equal(start.status,200);assert.equal(start.body.state,'awaiting_code');assert(!Object.hasOwn(start.body,'handle')&&!Object.hasOwn(start.body,'csrf'));assert.equal(dispatches,1);
    const memberCookie=start.cookies.map(v=>v.split(';')[0]).join('; '),memberCsrf=start.cookies[1].split(';')[0].split('=')[1],memberHeaders={cookie:memberCookie,'x-grs-member-csrf':memberCsrf};
    assert.equal((await request(activationServer,'/api/pilot/member/verify',{code:memberCode},{cookie:memberCookie})).status,403);
    const wrong=await request(activationServer,'/api/pilot/member/verify',{code:memberCode==='000000'?'111111':'000000'},memberHeaders);assert.equal(wrong.body.attemptsRemaining,4);
    const verified=await request(activationServer,'/api/pilot/member/verify',{code:memberCode},memberHeaders);assert.equal(verified.body.state,'verified');
    let acc=0,bits=0,decoded=[];for(const ch of verified.body.setupKey){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch);bits+=5;if(bits>=8){bits-=8;decoded.push((acc>>>bits)&255);}}const seed=Buffer.from(decoded),authenticatorCode=totp(seed,Math.floor(memberNow/30000)),loginCode=totp(seed,Math.floor(memberNow/30000)+1),revokeCode=totp(seed,Math.floor(memberNow/30000)+2);seed.fill(0);
    const body={password:randomBytes(24).toString('base64url'),authenticatorCode},race=await Promise.all([request(activationServer,'/api/pilot/member/complete',body,memberHeaders),request(activationServer,'/api/pilot/member/complete',body,memberHeaders)]);
    assert.equal(race.filter(r=>r.status===200).length,1);assert.deepEqual(race.find(r=>r.status===200).body,{status:'created'});
    const account=await f.db.collection('pilot_accounts').findOne({canonicalEmail:memberPolicy.recipient});assert(account);assert.equal(await f.db.collection('pilot_credentials').countDocuments({identityId:account._id}),1);
    for(const name of ['owner_grants','owner_authorities','memberships','enrollments'])assert.equal(await f.db.collection('pilot_'+name).countDocuments({identityId:account._id}),0);
    const row=await f.db.collection('pilot_account_provisioning').findOne({approvalId:memberProof.approvalId});assert.equal(row.state,'completed');assert(!Object.hasOwn(row,'seedCipher')&&!Object.hasOwn(row,'otpDigest'));
    assert.equal((await request(activationServer,'/api/pilot/member/begin',{approval:schoolProof(memberProof)})).status,403);assert.equal(dispatches,1);
    await new Promise(resolve=>activationServer.close(resolve));activationServer=null;
    const {memberSessionBytes,memberSessionSchoolBytes,MEMBER_SESSION_SCOPE}=require('../identity/private-pilot-runtime'),{openPrivateMemberSessionRuntime}=require('../identity/private-owner-session-http');
    const sessionMaterials={session:randomBytes(32),mfa:mfaKey,rate:randomBytes(32)};let memberSessionNow=memberNow+30000;
    const memberSessionGrant={scope:MEMBER_SESSION_SCOPE,proposalDigest:proposalDigest(memberProposal),institutionId:policy.institutionId,identityId:String(account._id),purpose,sessionKeyDigest:ownerSessionKeyDigest(sessionMaterials.session),mfaKeyDigest:ownerSessionKeyDigest(sessionMaterials.mfa),rateKeyDigest:ownerSessionKeyDigest(sessionMaterials.rate),issuedAt:memberSessionNow,expiresAt:now+1800000};
    const schoolSessionGrant={scope:'private-member-session-school-v8',releaseDigest:createHash('sha256').update(memberSessionBytes(memberSessionGrant)).digest('hex'),institutionId:policy.institutionId,identityId:String(account._id),purpose,issuedAt:memberSessionNow,expiresAt:now+1800000};
    const sessionOptions={proposal:memberProposal,receipts:memberReceipts,keys:recordsKeys,approval:{payload:memberSessionGrant,signature:sign(null,memberSessionBytes(memberSessionGrant),releaseKey.privateKey).toString('base64url')},memberApproval:{payload:schoolSessionGrant,signature:sign(null,memberSessionSchoolBytes(schoolSessionGrant),records.privateKey).toString('base64url')},materials:sessionMaterials,connect:async()=>connection,clock:()=>memberSessionNow};
    const sessionEnv={...env,GRS_CANONICAL_PILOT_MODE:'private-member-session-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_MEMBER_SESSION_CANDIDATE_V8'};
    await assert.rejects(openPrivateMemberSessionRuntime(sessionEnv,{...sessionOptions,memberApproval:undefined}),/refused/);
    const memberRuntime=await openPrivateMemberSessionRuntime(sessionEnv,sessionOptions);
    try{
     activationServer=serve(memberRuntime.app);await listen(activationServer);
     const loginPage=await request(activationServer,'/member-sign-in',undefined,asset);assert.equal(loginPage.status,200);assert.match(loginPage.body,/Institution membership must be independently approved/);
     const login={email:memberPolicy.recipient,password:body.password,authenticatorCode:loginCode};
     const signIn=await request(activationServer,'/api/pilot/member-session/login',login);assert.equal(signIn.status,200);const cookies=signIn.cookies.map(v=>v.split(';')[0]).join('; '),csrf=signIn.cookies[1].split(';')[0].split('=')[1];
     assert(signIn.cookies[0].includes('HttpOnly')&&signIn.cookies.every(v=>v.includes('Secure')&&v.includes('SameSite=Strict')));
     const state=await request(activationServer,'/api/pilot/member-session/session',undefined,{cookie:cookies});assert.equal(state.status,200);assert.equal(state.body.identityId,String(account._id));assert.equal(state.body.purpose,purpose);assert.equal(state.body.access,'pending');assert.equal(state.body.role,null);
     assert.equal((await request(activationServer,'/api/pilot/member-session/context/'+String(new ObjectId()),undefined,{cookie:cookies})).status,403);
     assert.equal((await request(activationServer,'/api/pilot/session',undefined,{cookie:cookies})).status,404);
     assert.equal((await request(activationServer,'/api/pilot/member-session/logout',{},{cookie:cookies})).status,403);
     memberSessionNow+=30000;
     nextMemberNow=memberSessionNow+30000;
     assert.equal((await request(activationServer,'/api/pilot/member-session/revoke-all',{currentPassword:body.password,authenticatorCode:revokeCode},{cookie:cookies,'x-grs-csrf':csrf})).status,200);
     assert.equal((await request(activationServer,'/api/pilot/member-session/session',undefined,{cookie:cookies})).status,403);
    }finally{if(activationServer)await new Promise(resolve=>activationServer.close(resolve));activationServer=null;await memberRuntime.close();}
    // Real membership paths use the same canonical transactions, not direct
    // insertion of grants. Signed provider + signed actor sessions are both
    // required. The transport is a capture on the owned disposable Mongo.
    let flowNow=nextMemberNow,otp,dispatchCount=0;
    const membershipPolicy={...memberPolicy,purpose:purpose==='staff-account'?'staff-invite-email-verification':'student-email-verification'};
    const membershipProposal={...memberProposal,providerDigest:providerPolicyDigest(membershipPolicy)},membershipReservation=randomBytes(32),membershipMaterial=randomBytes(32);
    const membershipReceipts=Object.fromEntries(Object.entries(PURPOSES).map(([k,v])=>{const payload={purpose:v.purpose,claim:v.claim,proposalDigest:proposalDigest(membershipProposal),recordDigest:membershipProposal[v.digest],issuedAt:now,expiresAt:now+1800000};return [k,{payload,signature:sign(null,evidenceBytes(payload),k==='registry'?records.privateKey:pair[k].privateKey).toString('base64url')}];}));
    const release={...memberRelease,proposalDigest:proposalDigest(membershipProposal),reservationKeyDigest:reservationDigest(membershipReservation)};
    const membershipBoundary=await openIdentityProviderBoundary({...env,GRS_CANONICAL_PILOT_MODE:'private-provider-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_PROVIDER_CANDIDATE_V8'},{proposal:membershipProposal,receipts:membershipReceipts,keys:recordsKeys,approval:{payload:release,signature:sign(null,providerReleaseBytes(release),releaseKey.privateKey).toString('base64url')},policy:membershipPolicy,reservationKey:membershipReservation,connect:async()=>connection,clock:()=>flowNow});
    let ownerFlow,memberFlow,ownerServer,memberServer;
    try{
     const membershipDelivery=createCanonicalBrevoDelivery({gate:membershipBoundary.gate,policy:membershipPolicy,reservationKey:membershipReservation,apiKey:hex(),fetchImpl:async(_url,req)=>{const msg=JSON.parse(req.body);assert.equal(msg.to[0].email,membershipPolicy.recipient);otp=msg.textContent.match(/\b[0-9]{6}\b/)[0];dispatchCount++;return {status:201};}});
     const membershipOptions={membershipDelivery,membershipMaterial};
     ownerFlow=await openPrivateOwnerSessionRuntime({...env,GRS_CANONICAL_PILOT_MODE:'private-owner-session-candidate',GRS_PILOT_RUNTIME_CONFIRMATION:'PRIVATE_OWNER_SESSION_CANDIDATE_V8'},{proposal,receipts,keys,approval:{payload:sessionPayload,signature:sign(null,ownerSessionBytes(sessionPayload),releaseKey.privateKey).toString('base64url')},materials:ownerMaterials,connect:async()=>connection,clock:()=>flowNow,...membershipOptions});
     memberFlow=await openPrivateMemberSessionRuntime(sessionEnv,{...sessionOptions,clock:()=>flowNow,...membershipOptions,enableCasework:true});
     ownerServer=serve(ownerFlow.app);memberServer=serve(memberFlow.app);await listen(ownerServer);await listen(memberServer);
     const ownerLogin=await request(ownerServer,'/api/pilot/login',{email:policy.recipient,password:ownerPassword,authenticatorCode:testCode(prepared.setupKey,flowNow)});
     const memberLogin=await request(memberServer,'/api/pilot/member-session/login',{email:memberPolicy.recipient,password:body.password,authenticatorCode:testCode(verified.body.setupKey,flowNow)});
     assert.equal(ownerLogin.status,200);assert.equal(memberLogin.status,200);
     const ownerPage=await request(ownerServer,'/owner-sign-in',undefined,asset),memberPage=await request(memberServer,'/member-sign-in',undefined,asset);assert.equal(ownerPage.status,200);assert.equal(memberPage.status,200);assert.match(ownerPage.body,/membership-panel/);assert.match(memberPage.body,/membership-panel/);
     const headers=r=>({cookie:r.cookies.map(v=>v.split(';')[0]).join('; '),'x-grs-csrf':r.cookies[1].split(';')[0].split('=')[1]});
     const ownerHeaders=headers(ownerLogin),memberHeaders2=headers(memberLogin),institutionId=policy.institutionId,departmentId=String(department._id),base='/api/pilot/memberships';
     const fresh=(isOwner)=>{flowNow+=30000;return {currentPassword:isOwner?ownerPassword:body.password,authenticatorCode:testCode(isOwner?prepared.setupKey:verified.body.setupKey,flowNow)};};
     const post=(isOwner,path,data)=>request(isOwner?ownerServer:memberServer,base+path,{...data,...fresh(isOwner)},isOwner?ownerHeaders:memberHeaders2);
     const kind=purpose==='staff-account'?'staff':'student',cases='/api/pilot/grievances/'+institutionId+'/'+kind+'/cases';
     assert.equal((await request(memberServer,cases,undefined,memberHeaders2)).status,403);
     const casePage=await request(memberServer,'/member-casework',undefined,asset);assert.equal(casePage.status,200);assert.match(casePage.body,/GRS · Private casework/);
     const assetUrls=[...casePage.body.matchAll(/(?:src|href)="(\/casework-assets\/[^"]+)"/g)].map(x=>x[1]);assert.equal(assetUrls.length,2);
     for(const url of assetUrls)assert.equal((await request(memberServer,url,undefined,asset)).status,200);
     let relationId;
     if(purpose==='staff-account'){
      // Signed owner may issue only the reviewed recipient in its own school.
      assert.equal((await post(true,'/staff/issue',{institutionId,targetEmail:'foreign@'+domain,role:'Resolver'})).status,403);assert.equal(dispatchCount,0);
      const issued=await post(true,'/staff/issue',{institutionId,targetEmail:memberPolicy.recipient,role:'Resolver'});assert.equal(issued.status,200);assert.equal(issued.body.state,'awaiting_code');assert.equal(dispatchCount,1);
      const invitationId=issued.body.invitationId;
      const verifiedInvite=await post(false,'/staff/verify',{institutionId,invitationId,code:otp});assert.equal(verifiedInvite.status,200);assert.equal(verifiedInvite.body.state,'email_verified');
      const accepted=await post(false,'/staff/accept',{institutionId,invitationId,expectedRevision:verifiedInvite.body.revision});assert.equal(accepted.status,200);assert.equal(accepted.body.state,'accepted');relationId=accepted.body.membershipId;
     }else{
      const started=await post(false,'/student/begin',{institutionId,departmentId});assert.equal(started.status,200);assert.equal(started.body.state,'awaiting_code');assert.equal(dispatchCount,1);
      const pendingId=started.body.pendingId,verifiedStudent=await post(false,'/student/verify',{institutionId,departmentId,pendingId,code:otp});assert.equal(verifiedStudent.status,200);
      const pending=await f.db.collection('pilot_pending').findOne({_id:new ObjectId(pendingId)});assert(pending);
      const {privateEligibilityPayload}=require('../identity/production-memberships'),{ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy');
      const evidence={institutionId,departmentId,pendingId,identityId:String(account._id),email:memberPolicy.recipient,emailRevision:pending.emailRevision,sessionVersion:pending.sessionVersion,expectedRevision:verifiedStudent.body.revision,decision:'approve',reason:'enrollment_verified',issuedAt:flowNow,expiresAt:flowNow+ACTIVATION_WINDOW_MS};
      const eligibility={payload:evidence,signature:sign(null,privateEligibilityPayload(evidence),eligibilityKeys.privateKey).toString('base64url')};
      const reviewed=await post(true,'/student/review',{institutionId,departmentId,pendingId,expectedRevision:verifiedStudent.body.revision,eligibility});assert.equal(reviewed.status,200);assert.equal(reviewed.body.state,'review_approved');
      const activated=await post(false,'/student/activate',{institutionId,departmentId,pendingId,expectedRevision:reviewed.body.revision,eligibility});assert.equal(activated.status,200);assert.equal(activated.body.state,'enrollment_activated');relationId=activated.body.enrollmentId;
     }
     const context=await request(memberServer,'/api/pilot/member-session/session',undefined,memberHeaders2);assert.equal(context.status,200);assert.equal(context.body.access,'active');assert.equal(context.body.role,purpose==='staff-account'?'Resolver':'Student');assert.equal(context.body.relationId,relationId);
     assert.equal((await request(memberServer,'/api/pilot/memberships/context/'+institutionId+'/'+kind,undefined,memberHeaders2)).status,200);
     assert.equal((await request(memberServer,cases,undefined,memberHeaders2)).status,200);
     assert.equal((await request(memberServer,cases.replace(institutionId,String(new ObjectId())),undefined,memberHeaders2)).status,403);
     if(kind==='student'){
      const created=await request(memberServer,cases,{title:'Fictional school concern',description:'Isolated verification only',category:'academic'},memberHeaders2);assert.equal(created.status,201);assert.equal(created.body.state,'submitted');
      assert.equal((await request(memberServer,cases+'/'+created.body.id,undefined,memberHeaders2)).status,200);assert.equal((await request(memberServer,cases,undefined,memberHeaders2)).body.items.length,1);
     }else assert.equal((await request(memberServer,cases,{title:'Unauthorized',description:'Not a student',category:'academic'},memberHeaders2)).status,403);
     const revoked=await post(true,'/revoke',{institutionId,kind:purpose==='staff-account'?'staff':'student',relationId,expectedRevision:context.body.revision});assert.equal(revoked.status,200);
     const after=await request(memberServer,'/api/pilot/member-session/session',undefined,memberHeaders2);assert.equal(after.status,200);assert.equal(after.body.access,'pending');assert.equal((await request(memberServer,cases,undefined,memberHeaders2)).status,403);
     nextMemberNow=flowNow+30000;
    }finally{
     if(ownerServer)await new Promise(resolve=>ownerServer.close(resolve));if(memberServer)await new Promise(resolve=>memberServer.close(resolve));await ownerFlow?.close();await memberFlow?.close();await membershipBoundary.close();membershipMaterial.fill(0);
    }
   }finally{if(activationServer)await new Promise(resolve=>activationServer.close(resolve));activationServer=null;memberApp?.dispose();await memberBoundary.close();}
  }

 }finally{if(activationServer)await new Promise(resolve=>activationServer.close(resolve));activation?.dispose();await boundary?.close();await closeDisposable(f,{drop:true});}
});
