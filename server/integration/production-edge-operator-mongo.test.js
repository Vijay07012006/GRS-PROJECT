'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {openDisposableEdgePreviewContext}=require('../identity/edge-preview-context');
const {createCanonicalPilotAuth}=require('../identity/production-auth-core');
const {createEdgeFixtureMaterial,ensureEdgeFixtureSchool}=require('../identity/edge-preview-fixture');
const {createEdgeFixtureOperator}=require('../identity/edge-preview-operator');
const {totp}=require('../identity/mfa-crypto');
function seedOf(v){let acc=0,n=0;const b=[];for(const c of v){acc=(acc<<5)|'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);n+=5;if(n>=8){n-=8;b.push((acc>>>n)&255);}}return Buffer.from(b);}
const otp=(seed,offset=0)=>totp(seed,Math.floor(Date.now()/30000)+offset),pw=()=>randomBytes(24).toString('base64url');
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function freshWindow(){const remaining=30000-Date.now()%30000;if(remaining<3000)await delay(remaining+100);}
test('actual edge fixture operator binds synthetic durable challenges and one-read independent proofs',async()=>{
 let opened,fixture,operator,core;const seeds=[];
 try{
  opened=await openDisposableEdgePreviewContext();const {context,connection,config}=opened;
  fixture=await createEdgeFixtureMaterial(context,connection);operator=await createEdgeFixtureOperator({context,connection,fixture});
  const material=['session','mfa','ceremony','rate','mailbox-proof','membership-proof','provisioning','account-proof'].map(n=>fixture.derive(n));
  try{core=await createCanonicalPilotAuth({connection,edgeContext:context,passkeyOrigin:config.externalOrigin,sessionKey:material[0],mfaKey:material[1],ceremonyKey:material[2],rateKey:material[3],platformGovernancePublicKey:fixture.keys.platform.publicKey,mailboxPublicKey:fixture.keys.mailbox.publicKey,mailboxPrivateKey:fixture.keys.mailbox.privateKey,mailboxProofKey:material[4],mailboxDelivery:operator.deliveries.mailbox,membershipProofKey:material[5],membershipDelivery:operator.deliveries.membership,provisioningMaterial:material[6],provisioningDelivery:operator.deliveries.provisioning,accountProofKey:material[7],accountDelivery:operator.deliveries.account});}finally{for(const m of material)m.fill(0);}
  await operator.bindCore(core);await ensureEdgeFixtureSchool(core,context,connection,fixture);
  const scope=await operator.context(),[owner,,resolver,,,,next]=scope.emails,student=scope.emails[5],institutionId=scope.institutionId,departmentId=scope.departmentId;
  assert.deepEqual(Object.keys(scope).sort(),['departmentId','emails','institutionId','syntheticOnly']);
  await assert.rejects(operator.bindCore(core),/REFUSED/);await assert.rejects(operator.issueProof({kind:'provisioning',email:resolver,purpose:'staff-account'}),/REFUSED/);
  await assert.rejects(operator.readMailbox({email:'owner@grs-preview.invalid',purpose:'mailbox-owner-possession'}),/REFUSED/);
  const setup=await core.prepareOwner({institutionId,email:owner}),ownerProof={kind:'owner',email:owner,ceremonyId:setup.ceremonyId};
  await assert.rejects(operator.issueProof(ownerProof),/REFUSED/);
  const started=await core.ownerMailbox.start(setup.handle,setup.csrf,{});assert.equal(started.state,'awaiting_code');
  const mail={email:owner,purpose:'mailbox-owner-possession'},reads=await Promise.allSettled([operator.readMailbox(mail),operator.readMailbox(mail)]);assert.equal(reads.filter(x=>x.status==='fulfilled').length,1);
  const code=reads.find(x=>x.status==='fulfilled').value;assert.equal(code.syntheticOnly,true);
  assert.equal((await core.ownerMailbox.verify(setup.handle,setup.csrf,{code:code.code})).state,'verified');
  const approval=await operator.issueProof(ownerProof);await assert.rejects(operator.issueProof(ownerProof),/REFUSED/);
  const ownerSeed=seedOf(setup.setupKey),ownerPassword=pw();seeds.push(ownerSeed);await freshWindow();
  assert.equal((await core.bootstrapOwner(setup.handle,{approval,password:ownerPassword,authenticatorCode:otp(ownerSeed,-1)},setup.csrf)).status,'created');
  const provision=async(email,purpose)=>{
   const receipt=await operator.issueProof({kind:'provisioning',email,purpose});
   const st=await core.accountProvisioning.begin({approval:receipt});assert.equal(st.state,'awaiting_code');
   const body={email,purpose},captured=await operator.readMailbox(body);await assert.rejects(operator.readMailbox(body),/REFUSED/);
   const checked=await core.accountProvisioning.verify(st.handle,st.csrf,{code:captured.code}),seed=seedOf(checked.setupKey),password=pw();seeds.push(seed);await freshWindow();
   await core.accountProvisioning.complete(st.handle,st.csrf,{password,authenticatorCode:otp(seed,-1)});return {email,seed,password};
  };
  const staff=await provision(resolver,'staff-account'),pupil=await provision(student,'student-account');
  const ownerSession=await core.login({email:owner,password:ownerPassword,authenticatorCode:otp(ownerSeed)});
  const invite=await core.memberships.issue(ownerSession.bearer,ownerSession.csrf,{institutionId,targetEmail:staff.email,role:'Resolver',currentPassword:ownerPassword,authenticatorCode:otp(ownerSeed,1)});assert.equal(invite.state,'awaiting_code');
  const invMail={email:staff.email,purpose:'staff-invite-email-verification'};assert(/^[0-9]{6}$/.test((await operator.readMailbox(invMail)).code));await assert.rejects(operator.readMailbox(invMail),/REFUSED/);
  const studentSession=await core.login({email:pupil.email,password:pupil.password,authenticatorCode:otp(pupil.seed)});
  const pending=await core.memberships.beginStudent(studentSession.bearer,studentSession.csrf,{institutionId,departmentId,currentPassword:pupil.password,authenticatorCode:otp(pupil.seed,1)});assert.equal(pending.state,'awaiting_code');
  const studentMail={email:pupil.email,purpose:'student-email-verification'},studentCode=await operator.readMailbox(studentMail);await assert.rejects(operator.readMailbox(studentMail),/REFUSED/);await assert.rejects(operator.issueProof({kind:'eligibility',pendingId:pending.pendingId,decision:'approve'}),/REFUSED/);
  // One further fresh TOTP step is necessary for actual student verification.
  await delay(30000-Date.now()%30000+100);
  const verified=await core.memberships.verifyStudent(studentSession.bearer,studentSession.csrf,{institutionId,departmentId,pendingId:pending.pendingId,code:studentCode.code,currentPassword:pupil.password,authenticatorCode:otp(pupil.seed,1)});assert.equal(verified.state,'email_verified');
  const eligibility=await operator.issueProof({kind:'eligibility',pendingId:pending.pendingId,decision:'approve'});assert.equal(eligibility.payload.email,pupil.email);assert.equal(eligibility.payload.expectedRevision,verified.revision);await assert.rejects(operator.issueProof({kind:'eligibility',pendingId:pending.pendingId,decision:'deny'}),/REFUSED/);
  const staffSession=await core.login({email:staff.email,password:staff.password,authenticatorCode:otp(staff.seed)});
  const changed=await core.accountSecurity.start(staffSession.bearer,staffSession.csrf,{newEmail:next,currentPassword:staff.password,authenticatorCode:otp(staff.seed,1)});assert.equal(changed.state,'awaiting_codes');
  const old=await operator.readMailbox({email:staff.email,purpose:'canonical-email-change-old'}),fresh=await operator.readMailbox({email:next,purpose:'canonical-email-change-new'});assert.notEqual(old.code,fresh.code);await assert.rejects(operator.readMailbox({email:next,purpose:'canonical-email-change-new'}),/REFUSED/);
  assert.equal(await connection.db.collection('pilot_owner_grants').countDocuments(),1);assert.equal(await connection.db.collection('pilot_memberships').countDocuments(),0);assert.equal(await connection.db.collection('pilot_enrollments').countDocuments(),0);
  operator.dispose();await assert.rejects(operator.context(),/REFUSED/);
 }finally{operator?.dispose();core?.dispose();fixture?.dispose();seeds.forEach(s=>s.fill(0));await opened?.close({drop:true});}
});
