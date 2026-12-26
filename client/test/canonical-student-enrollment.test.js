import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {Buffer} from 'node:buffer';
import {consistentEnrollmentReceipt,enrollmentErrorMessage,enrollmentRequest,enrollmentReceipt,parseEnrollmentEligibility,performEnrollmentAction,validateEnrollmentEligibility} from '../src/workflow/canonical/studentEnrollmentProtocol.js';
const school='1'.repeat(24),department='2'.repeat(24),pending='3'.repeat(24),identity='4'.repeat(24),enrollment='5'.repeat(24),other='6'.repeat(24);
const scope={institutionId:school,departmentId:department},app={...scope,pendingId:pending};
const credentials=()=>({currentPassword:randomBytes(24).toString('hex'),authenticatorCode:'000000'});
const {privateKey}=generateKeyPairSync('ed25519');
function eligibility(overrides={}){
 const payload={...app,identityId:identity,email:'synthetic@example.invalid',emailRevision:0,sessionVersion:0,expectedRevision:2,decision:'approve',reason:'enrollment_verified',issuedAt:100000,expiresAt:86500000,...overrides};
 return {payload,signature:sign(null,Buffer.from(JSON.stringify(payload)),privateKey).toString('base64url')};
}
const pendingDto=(state,revision)=>({...app,state,revision});
test('student begin, verify and status follow exact private pilot scope and never accept email/role/credentials in GET',()=>{
 const begin={...scope,...credentials()},verify={...app,code:'000001',...credentials()};
 assert.deepEqual(enrollmentRequest('begin',begin),{method:'POST',path:'/api/pilot/memberships/student/begin',body:begin});
 assert.deepEqual(enrollmentRequest('verify',verify),{method:'POST',path:'/api/pilot/memberships/student/verify',body:verify});
 assert.deepEqual(enrollmentRequest('status',app),{method:'GET',path:'/api/pilot/memberships/student/status/'+school+'/'+department+'/'+pending});
 assert.deepEqual(enrollmentRequest('context',scope),{method:'GET',path:'/api/pilot/memberships/context/'+school+'/student'});
 for(const injected of [{email:'someone@example.invalid'},{role:'Student'},{identityId:identity},{sessionVersion:0},{mfaVerified:true}])assert.throws(()=>enrollmentRequest('begin',{...begin,...injected}),{code:'INVALID_INPUT'});
 assert.throws(()=>enrollmentRequest('status',{...app,...credentials()}),{code:'INVALID_INPUT'});
 assert.throws(()=>enrollmentRequest('verify',{...verify,pendingId:'../escape'}),{code:'INVALID_INPUT'});
 assert.throws(()=>enrollmentRequest('verify',{...verify,code:'12345'}),{code:'INVALID_INPUT'});
 assert.throws(()=>enrollmentRequest('context',{...scope,kind:'staff'}),{code:'INVALID_INPUT'});
});
test('sealed signed evidence is bound to exact school, department, pending record and immutable review revision',()=>{
 const signed=eligibility(),review={...app,expectedRevision:2,eligibility:signed,...credentials()},activate={...app,expectedRevision:3,eligibility:signed,...credentials()};
 assert.equal(enrollmentRequest('review',review).path,'/api/pilot/memberships/student/review');
 assert.equal(enrollmentRequest('activate',activate).path,'/api/pilot/memberships/student/activate');
 assert.deepEqual(parseEnrollmentEligibility(JSON.stringify(signed)),signed);
 assert.throws(()=>parseEnrollmentEligibility('not-json'),{code:'INVALID_INPUT'});
 assert.throws(()=>parseEnrollmentEligibility(' '.repeat(8193)),{code:'INVALID_INPUT'});
 for(const changed of [{institutionId:other},{departmentId:other},{pendingId:other},{expectedRevision:3},{email:'real@example.com'},{decision:'approve',reason:'ineligible'},{expiresAt:12}])assert.throws(()=>validateEnrollmentEligibility('review',review,eligibility(changed)),{code:'INVALID_INPUT'});
 assert.throws(()=>validateEnrollmentEligibility('review',review,{...signed,decision:'approve'}),{code:'INVALID_INPUT'});
 assert.throws(()=>validateEnrollmentEligibility('review',review,{...signed,signature:'invalid'}),{code:'INVALID_INPUT'});
 const denied=eligibility({decision:'deny',reason:'ineligible'});
 assert.deepEqual(validateEnrollmentEligibility('review',review,denied),denied);
 assert.throws(()=>validateEnrollmentEligibility('activate',activate,denied),{code:'INVALID_INPUT'});
 assert.throws(()=>enrollmentRequest('review',{...review,role:'InstitutionAdmin'}),{code:'INVALID_INPUT'});
});
test('strict pending receipts distinguish delivery, mailbox verification, review and activation; role context is independently confirmed',()=>{
 const begin={...scope,...credentials()},verify={...app,code:'000001',...credentials()};
 assert.deepEqual(enrollmentReceipt('begin',begin,pendingDto('awaiting_code',1)),pendingDto('awaiting_code',1));
 assert.deepEqual(enrollmentReceipt('begin',begin,pendingDto('delivery_failed',1)),pendingDto('delivery_failed',1));
 assert.deepEqual(enrollmentReceipt('verify',verify,pendingDto('email_verified',4)),pendingDto('email_verified',4));
 for(const state of ['prepared','awaiting_code','delivery_failed','email_verified','locked','review_approved','review_denied','enrollment_activated'])assert.deepEqual(enrollmentReceipt('status',app,pendingDto(state,state==='prepared'?0:3)),pendingDto(state,state==='prepared'?0:3));
 const review={...app,expectedRevision:2,eligibility:eligibility(),...credentials()};
 assert.deepEqual(enrollmentReceipt('review',review,pendingDto('review_approved',3)),pendingDto('review_approved',3));
 for(const value of [{...pendingDto('review_approved',3),institutionId:other},{...pendingDto('review_approved',3),departmentId:other},{...pendingDto('review_approved',3),pendingId:other},{...pendingDto('review_approved',3),role:'Student'},pendingDto('review_denied',3),pendingDto('review_approved',2)])assert.throws(()=>enrollmentReceipt('review',review,value),{code:'REQUEST_UNAVAILABLE'});
 const activate={...app,expectedRevision:3,eligibility:review.eligibility,...credentials()};
 const activated={...pendingDto('enrollment_activated',4),enrollmentId:enrollment};assert.deepEqual(enrollmentReceipt('activate',activate,activated),activated);
 assert.throws(()=>enrollmentReceipt('status',app,activated),{code:'REQUEST_UNAVAILABLE'});
 assert.throws(()=>enrollmentReceipt('activate',activate,pendingDto('enrollment_activated',4)),{code:'REQUEST_UNAVAILABLE'});
 const raw={...scope,identityId:identity,role:'Student',enrollmentId:enrollment,revision:0};
 assert.deepEqual(enrollmentReceipt('context',scope,raw),{...scope,role:'Student',enrollmentId:enrollment,revision:0});
 assert.throws(()=>enrollmentReceipt('context',scope,{...raw,role:'Administrator'}),{code:'REQUEST_UNAVAILABLE'});
 assert.throws(()=>enrollmentReceipt('context',scope,{...raw,departmentId:other}),{code:'REQUEST_UNAVAILABLE'});
});
test('receipt transitions reject stale state, wrong tenant or terminal reopening, permit status progress and verification revision jumps',()=>{
 const initial=pendingDto('awaiting_code',1);
 for(const next of [pendingDto('prepared',0),pendingDto('email_verified',1),{...pendingDto('email_verified',2),pendingId:other},{...pendingDto('email_verified',2),departmentId:other}])assert.equal(consistentEnrollmentReceipt(initial,next),false);
 for(const next of [pendingDto('awaiting_code',2),pendingDto('email_verified',4),pendingDto('review_denied',5),pendingDto('enrollment_activated',6)])assert.equal(consistentEnrollmentReceipt(initial,next),true);
 assert.equal(consistentEnrollmentReceipt(pendingDto('review_denied',3),pendingDto('enrollment_activated',4)),false);
 assert.equal(consistentEnrollmentReceipt(pendingDto('locked',3),pendingDto('awaiting_code',4)),false);
 assert.equal(consistentEnrollmentReceipt(pendingDto('enrollment_activated',5),pendingDto('review_approved',6)),false);
});
test('unavailable or malformed routes fail closed with only generic error text, abort prevents stale responses',async()=>{
 const ac=new AbortController(),expected=pendingDto('email_verified',2);
 const transport=async(request,opts)=>{assert.deepEqual(request,enrollmentRequest('status',app));assert.equal(opts.signal,ac.signal);return {ok:true,json:async()=>expected};};
 assert.deepEqual(await performEnrollmentAction(transport,'status',app,ac.signal),expected);
 for(const code of ['AUTH_UNAVAILABLE','REQUEST_REFUSED','THROTTLED'])await assert.rejects(performEnrollmentAction(async()=>({ok:false,json:async()=>({error:code})}),'status',app),{code});
 await assert.rejects(performEnrollmentAction(async()=>({ok:false,json:async()=>({error:'private provider output'})}),'status',app),{code:'REQUEST_UNAVAILABLE'});
 await assert.rejects(performEnrollmentAction(async()=>({ok:true,json:async()=>({...expected,email:'private@example.invalid'})}),'status',app),{code:'REQUEST_UNAVAILABLE'});
 await assert.rejects(performEnrollmentAction(null,'status',app),{code:'REQUEST_UNAVAILABLE'});
 assert.equal(enrollmentErrorMessage('raw unexpected error'),enrollmentErrorMessage('REQUEST_UNAVAILABLE'));
 ac.abort();let calls=0;await assert.rejects(performEnrollmentAction(async()=>{calls++;},'status',app,ac.signal),{code:'REQUEST_UNAVAILABLE'});assert.equal(calls,0);
});
