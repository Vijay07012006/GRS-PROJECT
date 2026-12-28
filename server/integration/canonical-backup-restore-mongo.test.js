'use strict';
// Disposable integration only: fixed local replica with marker-owned scratch DB.
// The fixture creates valid synthetic identity/receipt specimens directly; the
// production membership/provisioning suite separately proves actual ceremonies.
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign,createCipheriv,createHash}=require('node:crypto');
const {execFileSync}=require('node:child_process');
const bcrypt=require('bcrypt'),mongoose=require('mongoose');
const {openDisposable,closeDisposable}=require('../identity/production-migration-disposable');
const {migrate,observed}=require('../identity/production-identity-migration');
const {CATALOG}=require('../config/production-preflight');
const {roleContract,ROLE_NAMES}=require('../identity/production-identity-schema');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createMembershipCapture}=require('../identity/production-memberships');
const {governancePayload,COMMAND_TTL}=require('../identity/production-registry');
const {totp}=require('../identity/mfa-crypto');
const {TTL_MS}=require('../identity/email-challenge');
const {INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
const oid=()=>new mongoose.Types.ObjectId();
const denied=e=>e?.code==='AUTH_UNAVAILABLE';
const envelope=(seed,key,identity)=>{const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from('grs:canonical-pilot-totp:v1:'+identity));const encrypted=Buffer.concat([cipher.update(seed),cipher.final()]);return ['v1',iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),encrypted.toString('base64url')].join('.');};
// The Database Tools execute ONLY inside the exact GitHub Actions Compose
// replica already started by this repository workflow. No URI/env credential
// interpolation, arbitrary host, shell command, --drop, or external destination.
const NS=/^grs_test_[a-f0-9]{24}$/, ARCHIVE=/^\/tmp\/grs-ci-canonical\.[A-Za-z0-9]{8}$/;
function compose(args){
 try{return execFileSync('docker',['--host','unix:///var/run/docker.sock','compose','-f','compose.integration.yml',...args],{encoding:'utf8',timeout:120000,maxBuffer:1024*1024,stdio:['ignore','pipe','pipe']});}catch{throw Error('CI Database Tools operation failed');}
}
function ciBoundary(){
 if(process.env.GITHUB_ACTIONS!=='true'||!/^grs-ci-[0-9]+-[0-9]+$/.test(process.env.COMPOSE_PROJECT_NAME||''))throw Error('CI backup rehearsal boundary refused');
 if(compose(['port','mongo','27029']).trim()!=='127.0.0.1:27029')throw Error('CI replica port refused');
}
const mongoExec=(args)=>compose(['exec','-T','mongo',...args]);
async function exactOwnedEmptyTarget(destination){
 const {connection,db,marker}=destination,name=db.databaseName,opts=connection.getClient()?.options;
 if(!NS.test(name)||connection.name!==name||connection.host!=='127.0.0.1'||connection.port!==27029||opts?.directConnection!==true||opts?.replicaSet!=='grsrs'||opts?.hosts?.length!==1||String(opts.hosts[0])!=='127.0.0.1:27029')throw Error('Restore namespace refused');
 const hello=await db.admin().command({hello:1}),names=await db.listCollections({},{nameOnly:true}).toArray(),owner=db.collection('grs_test_owner');
 if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true||names.length!==1||names[0].name!=='grs_test_owner'||await owner.countDocuments({},{limit:2})!==1||await owner.countDocuments({marker},{limit:2})!==1||(await db.command({rolesInfo:1})).roles?.length!==0)throw Error('Restore namespace unavailable');
}
const stable=v=>Array.isArray(v)?v.map(stable):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])):v;
function fingerprint(value){
 const encoded=mongoose.mongo.BSON.EJSON.serialize(value,{relaxed:false});
 return createHash('sha256').update(JSON.stringify(stable(encoded))).digest('hex');
}
// Includes every canonical collection and the ownership marker. Snapshot
// remains in memory; never print rows, digests, credentials, or namespace IDs.
async function snapshot(db){
 const names=['grs_test_owner',...Object.keys(CATALOG)].sort(),actual=(await db.listCollections({},{nameOnly:false}).toArray()).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 if(actual.length!==names.length||actual.some((r,i)=>r.name!==names[i]))throw Error('Catalog mismatch');
 const result=[];
 for(const col of actual){
  const handle=db.collection(col.name),rows=await handle.find({}).sort({_id:1}).limit(129).toArray();
  if(rows.length>128)throw Error('Synthetic snapshot limit exceeded');
  const indexes=(await handle.indexes()).sort((a,b)=>a.name.localeCompare(b.name));
  result.push([col.name,rows.length,fingerprint(rows),fingerprint({type:col.type,options:col.options,indexes:indexes.map(i=>({...i,key:Object.entries(i.key)}))})]);
 }
 return result;
}
test('CI-only full canonical Mongo Database Tools backup/restore and post-restore tenant invariants',async()=>{
 ciBoundary();
 let f,core,restored,destination,archive,stage='source creation';const seeds=[],keyMaterial=[];
 try{
  f=await openDisposable();stage='source migration';
  const {db,connection,marker}=f;await migrate(connection,marker);let now=Date.now();
  const platform=generateKeyPairSync('ed25519'),mail=generateKeyPairSync('ed25519'),config={connection,marker,sessionKey:randomBytes(32),mfaKey:randomBytes(32),ceremonyKey:randomBytes(32),rateKey:randomBytes(32),platformGovernancePublicKey:platform.publicKey,mailboxPublicKey:mail.publicKey,membershipProofKey:randomBytes(32),membershipDelivery:createMembershipCapture(async()=>true),clock:()=>now};
  keyMaterial.push(config.sessionKey,config.mfaKey,config.ceremonyKey,config.rateKey,config.membershipProofKey);
  stage='synthetic fixture';core=await createCanonicalPilotAuth(config);
  const org=oid(),foreign=oid(),dept=oid(),foreignDept=oid(),issuer=oid(),grant=oid(),membership=oid();
  async function command(action,institutionId,departmentId,label,expectedRevision=null){
   const payload={action,institutionId:String(institutionId),departmentId:departmentId?String(departmentId):null,purpose:null,publicKey:null,label,expectedRevision,commandId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+COMMAND_TTL};
   return core.registry.apply({payload,signature:sign(null,governancePayload(payload),platform.privateKey).toString('base64url')});
  }
  await command('register-school',org,null,'Synthetic School A');await command('register-school',foreign,null,'Synthetic School B');
  await command('register-department',org,dept,'Synthetic Department A');await command('register-department',foreign,foreignDept,'Synthetic Department B');
  const c=n=>db.collection('pilot_'+n);
  async function specimen(name,school,role,departmentId=dept){
   const identityId=oid(),relationId=oid(),source=oid(),email=name+'@example.invalid',seed=randomBytes(20),password=randomBytes(24).toString('base64url');
   seeds.push(seed);const verifiedAt=new Date(now),issuedAt=new Date(now-2000),emailVerifiedAt=new Date(now-1000),stamp={createdAt:verifiedAt,updatedAt:verifiedAt};
   await c('accounts').insertOne({_id:identityId,canonicalEmail:email,emailVerifiedAt:verifiedAt,emailRevision:0,sessionVersion:0,disabled:false,fence:0,...stamp});
   await c('credentials').insertOne({_id:oid(),identityId,active:true,passwordHash:await bcrypt.hash(password,12),mfaCipher:envelope(seed,config.mfaKey,String(identityId)),mfaKeyVersion:1,lastStep:-1,passwordChangedAt:verifiedAt,mfaConfiguredAt:verifiedAt,passkeyHandle:randomBytes(32).toString('base64url'),...stamp});
   const relation={_id:relationId,institutionId:school,identityId,active:true,verifiedAt,revision:0,fence:0,revokedAt:null,...stamp};
   const challenge={challengeId:randomBytes(24).toString('hex'),issuedAt:issuedAt.valueOf(),expiresAt:issuedAt.valueOf()+TTL_MS,attempts:1,consumedAt:emailVerifiedAt.valueOf()};
   if(role==='Student'){
    const review={reviewerId:issuer,authorityGrantId:grant,authorityGrantVerifiedAt:issuedAt,authorityGrantRevision:0,reviewerMembershipId:membership,reviewerMembershipVerifiedAt:issuedAt,reviewerMembershipRevision:0,reviewerSessionVersion:0,actorRole:'InstitutionAdmin',decision:'approve',reason:'enrollment_verified',reviewedRevision:2,reviewedEmailVerifiedAt:emailVerifiedAt,decidedAt:verifiedAt,eligibilityProofDigest:randomBytes(32).toString('hex'),eligibilitySignerId:oid(),eligibilitySignerRevision:0};
    await c('pending').insertOne({_id:source,institutionId:school,departmentId,identityId,email,emailRevision:0,sessionVersion:0,state:'enrollment_activated',challenge,revision:4,emailVerifiedAt,review,activationReceipt:{identityId,enrollmentId:relationId,approvedRevision:3,activatedAt:verifiedAt},...stamp});
    await c('enrollments').insertOne({...relation,departmentId,sourcePendingId:source,reviewerId:issuer,reviewAuthorityGrantId:grant,reviewerMembershipId:membership,approvedRevision:3});
   }else{
    const issuerFields={issuerGrantId:grant,issuerGrantRevision:0,issuerMembershipId:membership,issuerMembershipRevision:0};
    await c('invites').insertOne({_id:source,institutionId:school,targetIdentityId:identityId,targetEmail:email,role,issuerIdentityId:issuer,...issuerFields,issuedAt,expiresAt:new Date(issuedAt.valueOf()+INVITE_MAX_MS),state:'accepted',open:false,revision:3,challenge,emailVerifiedAt,consumedAt:verifiedAt,closedAt:verifiedAt,emailProofChallengeId:challenge.challengeId,emailProofPurpose:'staff-invite-email-verification',emailProofConsumedAt:emailVerifiedAt,verifiedIdentityId:identityId,verifiedEmailRevision:0,verifiedSessionVersion:0,acceptanceReceipt:{membershipId:relationId,identityId,acceptedAt:verifiedAt,acceptedRevision:2},...stamp});
    await c('memberships').insertOne({...relation,...issuerFields,role,sourceInvitationId:source});
   }
   now+=30000;const logged=await core.login({email,password,authenticatorCode:totp(seed,Math.floor(now/30000))});
   return {identityId,relationId,args:[logged.bearer,logged.csrf,{institutionId:String(school),kind:role==='Student'?'student':'staff'}]};
  }
  const st=await specimen('backup-student',org,'Student'),sameSchool=await specimen('backup-other-student',org,'Student'),tri=await specimen('backup-triage',org,'Triage'),res=await specimen('backup-resolver',org,'Resolver'),sup=await specimen('backup-supervisor',org,'Supervisor'),foreignRes=await specimen('backup-foreign-resolver',foreign,'Resolver'),foreignStudent=await specimen('backup-foreign-student',foreign,'Student',foreignDept);
  stage='source workflow';const api=core.grievances,body={title:'Synthetic archival concern',description:'Synthetic backup specimen.',category:'academic'};
  const x=await api.submit(...st.args,body),y=await api.submit(...foreignStudent.args,body);
  const t=(actor,action,expectedRevision,input={})=>api.transition(...actor.args,x.id,{action,expectedRevision,input});
  await t(tri,'triage',0,{priority:'high'});await t(tri,'assign',1,{assigneeId:String(res.identityId)});await t(res,'start',2);await t(res,'propose_resolution',3,{note:'Synthetic private proposal'});await t(sup,'approve_resolution',4,{note:'Synthetic approved remedy'});
  const beforeStudent=await api.read(...st.args,x.id),beforeAudit=await api.audit(...sup.args,x.id);
  assert.equal(beforeStudent.state,'resolved');assert.equal(beforeAudit.events.length,6);
  await assert.rejects(api.read(...sameSchool.args,x.id),denied);await assert.rejects(api.read(...foreignRes.args,x.id),denied);
  // Full schema/validator/index/role check on source. No application writes
  // occur while the Database Tools run; this is a quiescent owned CI fixture.
  stage='source catalog verification';await observed(connection,marker);
  const before=await snapshot(db),source=db.databaseName;
  // Independently reserve the destination using the same guarded helper.
  // Never restore the source ownership marker over this reservation.
  stage='destination reservation';destination=await openDisposable();const target=destination.db.databaseName,targetConnection=destination.connection;
  if(!NS.test(source)||!NS.test(target)||source===target||marker===destination.marker)throw Error('Namespace refused');
  await exactOwnedEmptyTarget(destination);
  archive=mongoExec(['mktemp','/tmp/grs-ci-canonical.XXXXXXXX']).trim();if(!ARCHIVE.test(archive))throw Error('Archive path refused');
  stage='database tools dump';mongoExec(['mongodump','--host','localhost','--port','27029','--db',source,'--archive='+archive,'--gzip']);
  mongoExec(['test','-s',archive]);
  // Explicit collection include list, with one exact namespace-remap pair;
  // source owner marker is in archive only, never restored to destination.
  await exactOwnedEmptyTarget(destination);
  stage='database tools restore';mongoExec(['mongorestore','--host','localhost','--port','27029','--archive='+archive,'--gzip',...Object.keys(CATALOG).map(name=>'--nsInclude='+source+'.'+name),'--nsFrom='+source+'.*','--nsTo='+target+'.*','--stopOnError']);
  stage='full snapshot verification';assert.equal(fingerprint(await snapshot(db))===fingerprint(before),true,'Source changed during quiescent backup');
  const owner=destination.db.collection('grs_test_owner');
  if(await owner.countDocuments({},{limit:2})!==1||await owner.countDocuments({marker:destination.marker},{limit:2})!==1)throw Error('Restore ownership refused');
  // Data+metadata including the original canonical migration marker must
  // match exactly before rebind. Only independently created owner differs.
  const canonical=s=>s.filter(row=>row[0]!=='grs_test_owner');
  assert.equal(fingerprint(canonical(await snapshot(destination.db)))===fingerprint(canonical(before)),true,'Canonical data or metadata differs after restore');
  // Ownership digest is local to the disposable database. Rebind exactly
  // the restored migration marker to the new independently verified owner,
  // and recreate namespace-bound privileges; never restore users/roles.
  stage='target marker and roles';const markerCol=destination.db.collection('pilot_migration_marker'),original=await db.collection('pilot_migration_marker').findOne({});
  const bound=createHash('sha256').update('grs:pilot:disposable-migration:v'+original.schemaVersion+':'+destination.marker).digest('hex');
  const updated=await markerCol.updateOne({_id:original._id,schemaVersion:original.schemaVersion,ownershipDigest:original.ownershipDigest,schemaDigest:original.schemaDigest,state:'ready',syntheticOnly:true},{$set:{ownershipDigest:bound}});
  if(updated.modifiedCount!==1||(await destination.db.command({rolesInfo:1})).roles?.length!==0)throw Error('Restore marker or roles refused');
  for(const kind of Object.keys(ROLE_NAMES)){
   const role=roleContract(target,kind);await destination.db.command({createRole:role.role,privileges:role.privileges,roles:role.roles});
  }
  const verified=await observed(targetConnection,destination.marker);
  assert.equal(verified.collections,Object.keys(CATALOG).length);assert.equal(verified.roles,2);assert.equal(verified.syntheticOnly,true);assert.equal(verified.releaseApproved,false);
  // Restore only the synthetic fixture's in-memory key material for this
  // narrow test: the existing session proof and tenant fences must still work.
  // Production disaster recovery must rotate/revoke sessions, never copy
  // live bearer values into archives.
  stage='restored authority and tenant checks';restored=await createCanonicalPilotAuth({...config,connection:targetConnection,marker:destination.marker});
  const restoredApi=restored.grievances;
  assert.equal(fingerprint(await restoredApi.read(...st.args,x.id))===fingerprint(beforeStudent),true,'Restored student detail differs');
  assert.equal(fingerprint(await restoredApi.audit(...sup.args,x.id))===fingerprint(beforeAudit),true,'Restored audit differs');
  assert.equal((await restoredApi.list(...st.args)).items.length,1);
  assert.equal((await restoredApi.read(...foreignStudent.args,y.id)).id,y.id);
  await assert.rejects(restoredApi.read(...sameSchool.args,x.id),denied);
  await assert.rejects(restoredApi.read(...foreignRes.args,x.id),denied);
  await assert.rejects(restoredApi.audit(...foreignRes.args,x.id),denied);
  await assert.rejects(restoredApi.read(foreignRes.args[0],foreignRes.args[1],{institutionId:String(org),kind:'staff'},x.id),denied);
  const context=await restored.memberships.roleContext(st.args[0],st.args[2]);assert.equal(context.role,'Student');assert.equal(context.departmentId,dept.toString());
  await restored.logout(st.args[0],st.args[1]);await assert.rejects(restoredApi.read(...st.args,x.id),denied);
  assert.equal((await core.grievances.read(...st.args,x.id)).id,x.id,'Destination logout affected source');
  assert.equal(await destination.db.collection('pilot_grievances').countDocuments(),2);
  assert.equal(await db.collection('pilot_grievances').countDocuments(),2);
  console.log('Canonical synthetic backup/restore: exact '+verified.collections+' catalog collections, strict validators, indexes, all fixture records, role reconstruction and tenant/session checks verified');
 }catch{throw Error('Canonical synthetic backup/restore failed at '+stage);}
 finally{
  for(const key of [...seeds,...keyMaterial])key.fill(0);core?.dispose();restored?.dispose();
  try{
   try{if(archive&&ARCHIVE.test(archive))mongoExec(['rm','-f','--',archive]);}
   finally{try{if(destination?.db)await closeDisposable(destination,{drop:true});else if(destination?.connection)await destination.connection.close();}
    finally{if(f)await closeDisposable(f,{drop:true});}}
  }catch{throw Error('Canonical synthetic backup/restore cleanup failed');}
 }
});
