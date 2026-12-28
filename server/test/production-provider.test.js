'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {readPilotEmailConfig,ENDPOINT}=require('../config/production-email-config');
const {createPilotBrevoSandbox,createPilotBrevoRehearsal,isPilotBrevoRehearsal}=require('../notifications/canonical-brevo-sandbox');
const {plannedProductionPrivileges,assertObservedPrivileges,assertAuthenticatedPilotPrincipal}=require('../config/production-principal-verification');
const {DATABASE,PRINCIPAL,MIGRATOR,assertLegacyRuntimeNotPilot}=require('../config/production-reservation');
const {preflight,CATALOG,runtimeActions}=require('../config/production-preflight');
const hex=()=>randomBytes(32).toString('hex');
test('offline provider environment refuses live/mixed endpoints and does not expose private config',()=>{
 assert.deepEqual(readPilotEmailConfig({}),{mode:'off'});
 const domain='fixture-'+randomBytes(16).toString('hex')+'.org';
 // Generated fictional addresses, no lookup or request is made.
 const env={GRS_PILOT_EMAIL_MODE:'sandbox',GRS_PILOT_BREVO_API_KEY:hex(),GRS_PILOT_BREVO_SENDER:'sender@'+domain,GRS_PILOT_BREVO_VERIFIED_DOMAIN:domain,GRS_PILOT_BREVO_APPROVED_RECIPIENT:'recipient@'+domain,GRS_PILOT_BREVO_ENDPOINT:ENDPOINT};
 assert.equal(readPilotEmailConfig(env).mode,'sandbox');
 for(const delta of [{GRS_PILOT_EMAIL_MODE:'live'},{GRS_PILOT_EMAIL_MODE:'sandbox-rehearsal'},{GRS_PILOT_EMAIL_MODE:'off'},{GRS_PILOT_BREVO_ENDPOINT:'https://other.example.invalid/v3/smtp/email'},{GRS_PILOT_BREVO_VERIFIED_DOMAIN:'wrong.example.invalid'},{GRS_PILOT_BREVO_SENDER:'sender@example.invalid'},{GRS_PILOT_BREVO_APPROVED_RECIPIENT:'recipient@sub.example.org'},{GRS_BREVO_API_KEY:hex()}])assert.throws(()=>readPilotEmailConfig({...env,...delta}),/refused/);
 assert.throws(()=>createPilotBrevoSandbox(env,{}),/unavailable/);
 const explicit=createPilotBrevoSandbox(env,{fetchImpl:async()=>{throw Error('must not send');},reserveAttempt:async()=>false});
 assert(!isPilotBrevoRehearsal(explicit));
 const {createOwnerMailboxIssuer}=require('../identity/production-owner-mailbox'),{generateKeyPairSync}=require('node:crypto'),keys=generateKeyPairSync('ed25519');
 assert.throws(()=>createOwnerMailboxIssuer({privateKey:keys.privateKey,publicKey:keys.publicKey,material:randomBytes(32),delivery:explicit}),/unavailable/);
 assert.throws(()=>assertLegacyRuntimeNotPilot(env),/not enabled/);
 const host='fixture.example.mongodb.net',marker=hex();
 const pilot={NODE_ENV:'production',GRS_CANONICAL_PILOT_MODE:'preflight',GRS_PILOT_ORIGIN:'https://grs-pilot-fixture.onrender.com',GRS_PILOT_ATLAS_HOST:host,GRS_PILOT_APP_URI:'mongodb+srv://'+PRINCIPAL+':'+hex()+'@'+host+'/'+DATABASE+'?retryWrites=true&w=majority',GRS_PILOT_SESSION_KEY:hex(),GRS_PILOT_MFA_KEY:hex(),GRS_PILOT_CEREMONY_KEY:hex(),GRS_PILOT_EMAIL_PROOF_KEY:hex(),GRS_PILOT_RATE_KEY:hex(),GRS_PILOT_MARKER:marker,...env};
 const {createHash}=require('node:crypto');
 const manifest={database:DATABASE,principal:PRINCIPAL,migrationPrincipal:MIGRATOR,schemaVersion:8,markerDigest:createHash('sha256').update('grs:pilot:preflight:v8:'+marker).digest('hex'),state:'planned',collections:Object.fromEntries(Object.entries(CATALOG).map(([n,indexes])=>[n,{indexes,validatorMode:'strict-error'}])),permissions:Object.fromEntries(Object.keys(CATALOG).map(n=>[n,runtimeActions(n)]))};
 const result=preflight(pilot,manifest);assert.equal(result.configuration,'PASS');assert.equal(result.emailConfiguration,'SANDBOX_CONFIGURED');assert.equal(result.catalogContract,'PASS');assert.equal(result.releaseApproved,false);
 for(const v of Object.values(pilot))if(v.length>25)assert(!JSON.stringify(result).includes(v));
 assert.equal(preflight({...pilot,GRS_PILOT_EMAIL_MODE:'live'},manifest).configuration,'FAIL');
});
test('sandbox adapter exact request, quota/idempotency, status mapping, no accepted proof or response-body read',async()=>{
 const config={apiKey:hex(),sender:'sender@example.invalid',recipient:'recipient@example.invalid'},now=Date.now(),seen=new Set();let calls=0,code=201;
 const adapter=createPilotBrevoRehearsal(config,{clock:()=>now,reserveAttempt:async({requestId})=>{if(seen.has(requestId))return false;seen.add(requestId);return true;},fetchImpl:async(url,options)=>{
  calls++;assert.equal(url,ENDPOINT);assert.equal(options.redirect,'error');assert.equal(options.method,'POST');assert.equal(options.headers['api-key'],config.apiKey);
  const payload=JSON.parse(options.body);assert.deepEqual(payload.to,[{email:config.recipient}]);assert.equal(payload.sender.email,config.sender);assert.equal(payload.headers['X-Sib-Sandbox'],'drop');assert.match(payload.textContent,/does not grant institution authority/);
  if(code===-1)throw Error('ambiguous fixture');
  return {status:code,get body(){throw Error('must not read');},json(){throw Error('must not read');}};
 }});
 const message={email:config.recipient,purpose:'mailbox-owner-possession',otp:String(randomBytes(2).readUInt16BE()).padStart(6,'0'),expiresAt:now+60000,requestId:randomBytes(24).toString('hex')};
 assert(isPilotBrevoRehearsal(adapter));
 assert.throws(()=>createPilotBrevoRehearsal(config,{fetchImpl:globalThis.fetch,reserveAttempt:async()=>true}),/unavailable/);
 assert.deepEqual(await adapter.send(message),{status:'sandbox_validated'});
 assert.deepEqual(await adapter.send(message),{status:'duplicate_or_quota'});assert.equal(calls,1);
 assert.deepEqual(await adapter.send({...message,email:'foreign@example.invalid'}),{status:'rejected'});assert.equal(calls,1);
 for(const [status,expected] of [[429,'throttled'],[401,'configuration_error'],[400,'rejected'],[503,'unknown'],[-1,'unknown']]){
  code=status;const r=await adapter.send({...message,requestId:randomBytes(24).toString('hex')});assert.deepEqual(r,{status:expected});
 }
 assert.equal(calls,6);
 const blocked=createPilotBrevoRehearsal(config,{clock:()=>now,reserveAttempt:async()=>false,fetchImpl:async()=>{throw Error('must not call');}});
 assert.deepEqual(await blocked.send(message),{status:'duplicate_or_quota'});
 let timeoutCalls=0,signal;const timed=createPilotBrevoRehearsal(config,{clock:()=>now,timeoutMs:25,reserveAttempt:async()=>true,fetchImpl:async(_url,opts)=>{timeoutCalls++;signal=opts.signal;return new Promise(()=>{});}});
 assert.deepEqual(await timed.send(message),{status:'unknown'});assert.equal(timeoutCalls,1);assert(signal.aborted);
});
test('authenticated production principal proof requires exact observed effective privileges and TLS target, not declaration',async()=>{
 const host='fixture.example.mongodb.net';
 for(const kind of ['runtime','migration']){
  const plan=plannedProductionPrivileges(kind),authInfo={authenticatedUsers:[{user:plan.user,db:'admin'}],authenticatedUserRoles:[{role:plan.role,db:'admin'}],authenticatedUserPrivileges:structuredClone(plan.privileges)};
  const calls=[],connection={readyState:1,name:DATABASE,getClient:()=>({options:{srvHost:host,tls:true,credentials:{username:plan.user,source:'admin'}}}),db:{databaseName:DATABASE,admin:()=>({command:async command=>{calls.push(command);return {isWritablePrimary:true,setName:'fixture-rs'};}}),command:async command=>{calls.push(command);return {ok:1,authInfo};}}};
  const result=await assertAuthenticatedPilotPrincipal(connection,{host,kind});assert.equal(result.status,'observed');assert.equal(result.releaseApproved,false);assert.deepEqual(calls,[{hello:1},{connectionStatus:1,showPrivileges:true}]);
  for(const change of [a=>a.authenticatedUsers=[],a=>a.authenticatedUsers[0].user='unexpected',a=>a.authenticatedUserRoles[0].db='other',a=>a.authenticatedUserRoles[0].role='unexpected',a=>a.authenticatedUserRoles.push({role:'root',db:'admin'}),a=>a.authenticatedUserPrivileges[0].actions.push('dropCollection'),a=>a.authenticatedUserPrivileges[0].resource.db='other',a=>a.authenticatedUserPrivileges[0].resource.db='',a=>a.authenticatedUserPrivileges[0].resource.collection='',a=>a.authenticatedUserPrivileges.push({resource:{cluster:true},actions:['serverStatus']}),a=>a.authenticatedUserPrivileges.pop()]){
   const bad=structuredClone(authInfo);change(bad);assert.throws(()=>assertObservedPrivileges(bad,kind),/refused/);
  }
  await assert.rejects(assertAuthenticatedPilotPrincipal({...connection,name:'grs_staging'},{host,kind}),/refused/);
  await assert.rejects(assertAuthenticatedPilotPrincipal({...connection,getClient:()=>({options:{srvHost:host,tls:false,credentials:{username:plan.user,source:'admin'}}})},{host,kind}),/refused/);
  for(const opts of [{srvHost:'foreign.example.mongodb.net',tls:true,credentials:{username:plan.user,source:'admin'}},{srvHost:host,tls:true,credentials:{username:'unexpected',source:'admin'}},{srvHost:host,tls:true,credentials:{username:plan.user,source:'other'}}])await assert.rejects(assertAuthenticatedPilotPrincipal({...connection,getClient:()=>({options:opts})},{host,kind}),/refused/);
  assert.equal(calls.length,2);
  await assert.rejects(assertAuthenticatedPilotPrincipal(connection,{host,kind,expectedReplicaSet:'unexpected-rs'}),/refused/);
  assert.equal(calls.length,3);
  assert.equal((await assertAuthenticatedPilotPrincipal(connection,{host,kind,expectedReplicaSet:'fixture-rs'})).status,'observed');
 }
});
