'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),{randomBytes}=require('node:crypto');
const {HTML,JS,css}=require('../identity/private-member-browser');
const {provisioningPayload,privateProvisioningPayload,createAccountProvisioning,createPrivateAccountProvisioning}=require('../identity/production-account-provisioning');
const {accountProvisioningBytes,ACCOUNT_PROVISIONING_SCOPE}=require('../identity/private-pilot-runtime');
const {providerPolicyDigest,assertCanonicalOwnerMailboxDelivery,assertCanonicalAccountDelivery}=require('../notifications/canonical-brevo-live');
const {ENDPOINT}=require('../config/production-email-config');
const hex=()=>randomBytes(32).toString('hex'),id=()=>randomBytes(12).toString('hex'),now=Date.now();
test('member approval and release signatures are domain separated; reserved identities and role injection rejected',()=>{
 const payload={purpose:'staff-account',institutionId:id(),email:'fixture@domain.invalid',approvalId:randomBytes(32).toString('base64url'),issuedAt:now,expiresAt:now+300000};
 assert.doesNotThrow(()=>provisioningPayload(payload));assert.throws(()=>privateProvisioningPayload(payload));
 const real={...payload,email:'fixture@'+hex().slice(0,18)+'.org'};assert.doesNotThrow(()=>privateProvisioningPayload(real));assert.throws(()=>provisioningPayload(real));assert.throws(()=>privateProvisioningPayload({...real,role:'InstitutionAdmin'}));
 const release={scope:ACCOUNT_PROVISIONING_SCOPE,proposalDigest:hex(),providerDigest:hex(),provisioningKeyDigest:hex(),mfaKeyDigest:hex(),issuedAt:now,expiresAt:now+300000};assert.doesNotThrow(()=>accountProvisioningBytes(release));assert.throws(()=>accountProvisioningBytes({...release,scope:'private-owner-activation-v8'}));assert.throws(()=>accountProvisioningBytes({...release,mfaKeyDigest:release.provisioningKeyDigest}));
});
test('exact delivery recipient, purpose and tenant signatures are distinct; no fake capability accepted',async()=>{
 const domain=hex().slice(0,18)+'.org',policy={mode:'live',sender:'sender@'+domain,domain,recipient:'recipient@'+domain,institutionId:id(),purpose:'staff-account',consentDigest:hex(),dailyLimit:3,endpoint:ENDPOINT};
 const digest=providerPolicyDigest(policy);for(const p of [{...policy,purpose:'student-account'},{...policy,institutionId:id()},{...policy,recipient:'another@'+domain}])assert.notEqual(providerPolicyDigest(p),digest);
 assert.throws(()=>providerPolicyDigest({...policy,purpose:'admin'}));assert.throws(()=>assertCanonicalAccountDelivery({send(){}}));assert.throws(()=>assertCanonicalOwnerMailboxDelivery({send(){}}));assert.throws(()=>createAccountProvisioning({material:randomBytes(32),delivery:{send(){}}}));await assert.rejects(createPrivateAccountProvisioning({delivery:{send(){}}}));
});
test('browser only accepts signed approval and uses same-origin secure requests without browser storage',()=>{
 new vm.Script(JS);assert.match(HTML,/not a role or student enrollment/);assert.match(HTML,/No public self-registration/);assert.match(JS,/credentials:'same-origin'/);assert.match(JS,/X-GRS-Member-CSRF/);assert.match(JS,/cache:'no-store'/);assert.match(JS,/redirect:'error'/);assert(!/innerHTML|localStorage|sessionStorage|document\.write/.test(JS));assert.match(css,/max-width/);
});
test('member sign-in release is domain separated and requires school proof bound to exact account',()=>{
 const {memberSessionBytes,memberSessionSchoolBytes,ownerSessionBytes,MEMBER_SESSION_SCOPE}=require('../identity/private-pilot-runtime'),{createHash}=require('node:crypto');
 const grant={scope:MEMBER_SESSION_SCOPE,proposalDigest:hex(),institutionId:id(),identityId:id(),purpose:'student-account',sessionKeyDigest:hex(),mfaKeyDigest:hex(),rateKeyDigest:hex(),issuedAt:now,expiresAt:now+300000};
 const releaseDigest=createHash('sha256').update(memberSessionBytes(grant)).digest('hex');
 assert.throws(()=>ownerSessionBytes(grant));assert.throws(()=>memberSessionBytes({...grant,purpose:'InstitutionAdmin'}));
 const school={scope:'private-member-session-school-v8',releaseDigest,institutionId:grant.institutionId,identityId:grant.identityId,purpose:grant.purpose,issuedAt:now,expiresAt:now+300000};
 const bytes=memberSessionSchoolBytes(school);assert.notDeepEqual(bytes,memberSessionSchoolBytes({...school,identityId:id()}));assert.throws(()=>memberSessionSchoolBytes({...school,role:'InstitutionAdmin'}));
});
test('member session UI uses distinct URLs and cookies and cannot present owner authority',()=>{
 const {memberSessionHtml,memberSessionJs}=require('../identity/private-owner-browser');new vm.Script(memberSessionJs);
 assert.match(memberSessionHtml,/Private member workspace/);assert.match(memberSessionJs,/Pending institution approval/);
 assert.match(memberSessionJs,/__Host-grs_real_member_session_csrf/);assert.match(memberSessionJs,/\/api\/pilot\/member-session\//);
 assert(!memberSessionJs.includes("role!=='InstitutionAdmin'"));assert(!/innerHTML|localStorage|sessionStorage/.test(memberSessionJs));
});

test('real enrollment evidence has an independent signature domain and membership refuses unbranded sessions or providers',async()=>{
 const {privateEligibilityPayload,eligibilityPayload,createPrivateMemberships}=require('../identity/production-memberships');
 const {assertCanonicalMembershipDelivery}=require('../notifications/canonical-brevo-live');
 const {ACTIVATION_WINDOW_MS}=require('../identity/pending-student-review-policy');
 const base={institutionId:id(),departmentId:id(),pendingId:id(),identityId:id(),email:'candidate@'+hex().slice(0,18)+'.org',emailRevision:0,sessionVersion:1,expectedRevision:2,decision:'approve',reason:'enrollment_verified',issuedAt:now,expiresAt:now+ACTIVATION_WINDOW_MS};
 assert.doesNotThrow(()=>privateEligibilityPayload(base));assert.throws(()=>eligibilityPayload(base));assert.throws(()=>privateEligibilityPayload({...base,email:'candidate@domain.invalid'}));assert.throws(()=>privateEligibilityPayload({...base,role:'InstitutionAdmin'}));
 assert.throws(()=>assertCanonicalMembershipDelivery({send(){}}));
 await assert.rejects(createPrivateMemberships({sessionCore:{},delivery:{send(){}},material:randomBytes(32)}));
});

test('conditional membership interface exposes only actor-appropriate actions and no stored secrets',()=>{
 const {membershipAssets}=require('../identity/private-membership-browser');
 const staffOwner=membershipAssets({member:false,purpose:'staff-invite-email-verification'}),staffMember=membershipAssets({member:true,purpose:'staff-invite-email-verification'}),studentOwner=membershipAssets({member:false,purpose:'student-email-verification'}),student=membershipAssets({member:true,purpose:'student-email-verification'});
 assert.match(staffOwner.panel,/Issue staff invitation/);assert.doesNotMatch(staffOwner.panel,/Accept invitation/);
 assert.match(staffMember.panel,/Accept invitation/);assert.doesNotMatch(staffMember.panel,/Issue staff invitation/);
 assert.match(studentOwner.panel,/Review student eligibility/);assert.doesNotMatch(studentOwner.panel,/Activate approved enrollment/);
 assert.match(student.panel,/Activate approved enrollment/);assert.doesNotMatch(student.panel,/Review student eligibility/);
 for(const asset of [staffOwner,staffMember,studentOwner,student]){new vm.Script(asset.js);assert.doesNotMatch(asset.js,/innerHTML|localStorage|sessionStorage|document\.write/);assert.match(asset.js,/credentials:'same-origin'/);assert.match(asset.panel,/aria-live="polite"/);assert.match(asset.css,/overflow-wrap:anywhere/);}
 assert.throws(()=>membershipAssets({member:true,purpose:'staff-account'}));
});
