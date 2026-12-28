'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {openCanonicalStaffHttpFixture}=require('./fixtures/canonical-staff-http-harness');
const Account=require('../model/CanonicalAccount'),Invite=require('../model/CanonicalStaffInvitation'),Membership=require('../model/CanonicalStaffMembership');
const {INVITE_MAX_MS}=require('../identity/canonical-identity-policy');
function client(origin){
 let cookie='',csrf='';
 return {get cookie(){return cookie;},get csrf(){return csrf;},
  async call(path,method='GET',body,headers={}){
   const h={...(cookie?{Cookie:cookie}:{}),...(csrf?{'X-GRS-CSRF':csrf}:{}),'X-GRS-Fixture':'1',...(method==='POST'?{Origin:origin,'Content-Type':'application/json'}:{}),...headers};
   const res=await fetch(origin+'/api/fixture/'+path,{method,headers:h,...(body===undefined?{}:{body:JSON.stringify(body)})});
   const cookies=res.headers.getSetCookie();
   if(cookies.length){const value=cookies[0].split(';')[0];cookie=value.endsWith('=')?'':value;}
   const value=await res.json();if(value.csrfToken)csrf=value.csrfToken;
   assert.equal(res.headers.get('cache-control'),'no-store');
   return {status:res.status,value,cookieFlags:cookies.length?{httpOnly:/HttpOnly/i.test(cookies[0]),strict:/SameSite=Strict/i.test(cookies[0]),path:/Path=\//i.test(cookies[0])}:null};
  }};
}
test('real disposable HTTP staff invitation with server-only actor, CSRF, session isolation and Mongo activation',async()=>{
 let f;
 try{
  f=await openCanonicalStaffHttpFixture({loginLimit:12,sourceLimit:120,sessionLimit:25});
  const anonymous=client(f.origin),owner=client(f.origin),staff=client(f.origin),outsider=client(f.origin),foreign=client(f.origin);
  const post=(c,path,body,headers)=>c.call(path,'POST',body,headers);
  const result=(r,status,state)=>{assert.equal(r.status,status);if(state)assert.equal(r.value.state,state);return r.value;};
  const issueBody=(label,org=f.school)=>({institutionId:org,targetEmail:f.email('staff'),role:'Resolver',...f.credential(label)});
  const page=await fetch(f.origin+'/');assert.equal(page.status,200);assert.ok((await page.text()).includes('Staff onboarding'));assert.ok(page.headers.get('content-security-policy')?.includes("script-src 'self'"));
  assert.equal((await anonymous.call('context/'+f.school)).status,401);
  assert.equal((await post(anonymous,'invitations',issueBody('owner'))).status,401);
  assert.equal((await post(anonymous,'login',f.login('owner'),{Origin:'https://foreign.example.invalid'})).status,403);
  assert.equal((await post(anonymous,'login',f.login('owner'),{'X-GRS-Fixture':'wrong'})).status,403);
  assert.equal((await post(anonymous,'login',{...f.login('owner'),identityId:f.id('owner')})).status,400);
  const signed=await post(owner,'login',f.login('owner'));result(signed,200,'authenticated');
  assert.deepEqual(signed.cookieFlags,{httpOnly:true,strict:true,path:true});assert.equal(Object.hasOwn(signed.value,'identityId'),false);
  assert.equal((await post(owner,'invitations',issueBody('owner'))).status,403); // login TOTP consumed
  f.step();
  assert.equal((await post(owner,'invitations',{...issueBody('owner'),role:'InstitutionAdmin'})).status,400);
  assert.equal((await post(owner,'invitations',{...issueBody('owner'),mfaVerified:true})).status,400);
  assert.equal((await post(owner,'invitations',issueBody('owner'),{'X-GRS-CSRF':'wrong'})).status,403);
  const issued=result(await post(owner,'invitations',issueBody('owner')),200,'awaiting_code');
  for(const field of ['targetEmail','otp','challenge','digest','identityId','password'])assert.equal(Object.hasOwn(issued,field),false);
  assert.equal(typeof f.mail('staff'),'string');
  const sid=issued.invitationId;
  // Sessions are independently authenticated; a foreign school owner and outsider cannot grant access.
  result(await post(foreign,'login',f.login('foreignowner')),200,'authenticated');
  result(await post(staff,'login',f.login('staff')),200,'authenticated');
  result(await post(outsider,'login',f.login('outsider')),200,'authenticated');
  assert.ok(owner.cookie!==staff.cookie&&staff.cookie!==outsider.cookie);
  assert.equal((await staff.call('context/'+f.school)).status,403);
  assert.equal((await staff.call('session','GET',undefined,{Cookie:staff.cookie+'; '+owner.cookie})).status,401);
  // Duplicate cookie request clears only the browser cookie, not either live session.
  // Sign the recipient in again using a fresh TOTP step.
  f.step();result(await post(staff,'login',f.login('staff')),200,'authenticated');
  assert.equal((await post(foreign,'invitations',issueBody('foreignowner',f.school))).status,409);
  const verifyBody=label=>({institutionId:f.school,code:f.mail('staff'),...f.credential(label)});
  assert.equal((await post(outsider,'invitations/'+sid+'/verify',verifyBody('outsider'))).status,409);
  f.step();
  assert.equal((await post(staff,'invitations/'+sid+'/verify',verifyBody('staff'),{'X-GRS-CSRF':owner.csrf})).status,403);
  assert.equal((await post(staff,'invitations/'+sid+'/verify',{...verifyBody('staff'),institutionId:f.otherSchool})).status,409);
  const wrong=f.mail('staff')==='000000'?'000001':'000000';
  assert.equal((await post(staff,'invitations/'+sid+'/verify',{...verifyBody('staff'),code:wrong})).status,400);
  f.step();const verified=result(await post(staff,'invitations/'+sid+'/verify',verifyBody('staff')),200,'email_verified');
  const accept=label=>({institutionId:f.school,expectedRevision:verified.revision,...f.credential(label)});
  assert.equal((await post(staff,'invitations/'+sid+'/accept',accept('staff'))).status,403);
  f.step();
  assert.equal((await post(owner,'invitations/'+sid+'/accept',accept('owner'))).status,409);
  assert.equal((await post(staff,'invitations/'+sid+'/accept',{...accept('staff'),identityId:f.id('owner')})).status,400);
  assert.equal((await post(staff,'invitations/'+sid+'/accept',{...accept('staff'),expectedRevision:verified.revision-1})).status,409);
  const accepted=result(await post(staff,'invitations/'+sid+'/accept',accept('staff')),200,'accepted');
  const context=result(await staff.call('context/'+f.school),200);assert.equal(context.role,'Resolver');assert.equal(context.membershipId,accepted.membershipId);
  assert.equal((await staff.call('context/'+f.otherSchool)).status,403);
  assert.equal(await Membership.countDocuments({}),1);
  const persisted=await Invite.findById(sid).select('+challenge +acceptanceReceipt').lean();assert.equal(persisted.state,'accepted');assert.equal(Object.hasOwn(persisted.challenge,'digest'),false);assert.equal(String(persisted.acceptanceReceipt.membershipId),accepted.membershipId);
  f.step();assert.equal((await post(staff,'invitations/'+sid+'/accept',accept('staff'))).status,409);
  await Account.updateOne({_id:f.id('staff')},{$inc:{sessionVersion:1}});
  assert.equal((await staff.call('context/'+f.school)).status,401);
  result(await post(staff,'login',f.login('staff')),200,'authenticated');
  assert.equal(result(await staff.call('context/'+f.school),200).membershipId,accepted.membershipId);
  const loggedOutCookie=staff.cookie;result(await post(staff,'logout',{}),200,'signed_out');assert.equal((await staff.call('context/'+f.school)).status,401);
  assert.equal((await staff.call('session','GET',undefined,{Cookie:loggedOutCookie})).status,401);
  const expiry=result(await post(owner,'invitations',{...issueBody('owner'),targetEmail:f.email('expired')}),200,'awaiting_code');
  f.advance(INVITE_MAX_MS+60000);
  assert.equal((await owner.call('session')).status,401);
  const expiredRecipient=client(f.origin);result(await post(expiredRecipient,'login',f.login('expired')),200,'authenticated');
  f.step(2);assert.equal((await post(expiredRecipient,'invitations/'+expiry.invitationId+'/verify',{institutionId:f.school,code:f.mail('expired'),...f.credential('expired')})).status,409);
  assert.equal(await Membership.countDocuments({}),1);
  // Per-session mutation budget isolates an authenticated client's repeated failures.
  let perSessionCapped=false;
  for(let i=0;i<28;i++){
   const bad=await post(expiredRecipient,'invitations/'+expiry.invitationId+'/verify',{institutionId:f.school,code:'000000',...f.credential('expired'),role:'Admin'});
   if(bad.status===429){assert.equal(bad.value.error,'RATE_LIMITED');perSessionCapped=true;break;}
   assert.equal(bad.status,400);
  }
  assert.equal(perSessionCapped,true);
  // Shared source login budget: repeated invalid proof attempts are eventually throttled.
  let capped=false;
  for(let i=0;i<14;i++){const bad=await post(anonymous,'login',{...f.login('outsider'),currentPassword:'invalid-fixture-input'});if(bad.status===429){assert.equal(bad.value.error,'RATE_LIMITED');capped=true;break;}assert.equal(bad.status,401);}
  assert.equal(capped,true);
 }finally{if(f)await f.close();}
});
