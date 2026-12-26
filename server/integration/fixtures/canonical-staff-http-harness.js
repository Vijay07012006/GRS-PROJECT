'use strict';
// CI-only fixture setup/cleanup. No real mailbox, credentials, production URLs or logs.
const http=require('node:http'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto'),mongoose=require('mongoose'),bcrypt=require('bcrypt');
const Account=require('../../model/CanonicalAccount'),Credential=require('../../model/CanonicalCredentialFixture'),Invite=require('../../model/CanonicalStaffInvitation'),Membership=require('../../model/CanonicalStaffMembership'),College=require('../../model/collage');
const {OwnerGrantFixture:Grant,OwnerAuthorityFixture:Authority}=require('../../model/CanonicalOwnerFixture');
const {createCanonicalIdentityFixtureRepository}=require('../../identity/canonical-identity-fixture-repository');
const {encryptSecret,totp}=require('../../identity/mfa-crypto');
const {createCanonicalStaffFixtureApp}=require('./canonical-staff-http-app');
const oid=()=>String(new mongoose.Types.ObjectId());
const uri='mongodb://127.0.0.1:27029/?replicaSet=grsrs&directConnection=true';
async function openCanonicalStaffHttpFixture(limits={}){
 const name='grs_test_'+randomBytes(12).toString('hex'),marker=randomBytes(16).toString('hex');let owned=false,server;
 async function close(){
  try{if(server){server.closeAllConnections();await new Promise(resolve=>server.close(()=>resolve()));}}
  finally{
   if(owned&&mongoose.connection.name===name&&/^grs_test_[a-f0-9]{24}$/.test(name)&&await mongoose.connection.db.collection('grs_test_owner').findOne({marker}))await mongoose.connection.dropDatabase();
   await mongoose.disconnect();
  }
 }
 try{
  await mongoose.connect(uri,{dbName:name,serverSelectionTimeoutMS:4000,autoIndex:false,autoCreate:false});
  assert.equal(mongoose.connection.host,'127.0.0.1');assert.equal(mongoose.connection.port,27029);assert.equal(mongoose.connection.name,name);
  assert.equal((await mongoose.connection.db.admin().command({hello:1})).setName,'grsrs');assert.equal((await mongoose.connection.db.listCollections().toArray()).length,0);
  await mongoose.connection.db.createCollection('grs_test_owner');await mongoose.connection.db.collection('grs_test_owner').insertOne({marker});owned=true;
  for(const model of [Account,Credential,Invite,Membership,College,Grant,Authority]){await model.createCollection();await model.createIndexes();}
  let now=Date.now();const initial=Math.floor(now/30000),emailKey=randomBytes(32),mfaMaterial=randomBytes(32),school=oid(),otherSchool=oid(),users={},mailbox=new Map();
  await College.insertMany([{_id:school,name:'Synthetic HTTP school A',code:'HTTP-A'},{_id:otherSchool,name:'Synthetic HTTP school B',code:'HTTP-B'}]);
  const identities=createCanonicalIdentityFixtureRepository({marker,clock:()=>now});
  for(const label of ['owner','foreignowner','staff','outsider','expired']){
   const email=label+'@example.invalid',identityId=(await identities.provisionSyntheticFixture({canonicalEmail:email})).identityId,phrase=randomBytes(24).toString('hex');
   let secret;do{secret=randomBytes(20);}while(new Set(Array.from({length:100},(_,i)=>totp(secret,initial-1+i))).size!==100);
   await Credential.create({identityId,active:true,passwordHash:await bcrypt.hash(phrase,4),mfaCipher:encryptSecret(secret,mfaMaterial,identityId)});
   users[label]={identityId,email,phrase,secret};
  }
  for(const [org,label] of [[school,'owner'],[otherSchool,'foreignowner']]){
   await Grant.create({institutionId:org,identityId:users[label].identityId,active:true,verifiedAt:new Date(now)});
   await Authority.create({institutionId:org,identityId:users[label].identityId,active:true,role:'InstitutionAdmin',verifiedAt:new Date(now)});
  }
  server=http.createServer();
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const origin='http://127.0.0.1:'+server.address().port;
  const app=await createCanonicalStaffFixtureApp({marker,origin,emailKey,mfaMaterial,clock:()=>now,mockTransport:async delivery=>{
   if(!delivery.email.endsWith('.invalid')||delivery.purpose!=='staff-invite-email-verification')return 'failed';
   mailbox.set(delivery.email,delivery.otp);return 'accepted';
  },...limits});
  server.on('request',app);
  function step(n=1){now+=30000*n;}
  function advance(ms){now+=ms;}
  const credential=label=>({currentPassword:users[label].phrase,authenticatorCode:totp(users[label].secret,Math.floor(now/30000))});
  return {origin,school,otherSchool,step,advance,close,credential,login:label=>({email:users[label].email,...credential(label)}),email:label=>users[label].email,id:label=>users[label].identityId,mail:label=>mailbox.get(users[label].email)};
 }catch(e){await close();throw e;}
}
module.exports={openCanonicalStaffHttpFixture};
