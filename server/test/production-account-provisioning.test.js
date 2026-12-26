'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {provisioningPayload,createProvisioningCapture,isProvisioningCapture,TTL}=require('../identity/production-account-provisioning');
const {validatorFor}=require('../identity/production-identity-schema');
const {CATALOG,runtimeActions}=require('../config/production-preflight');
test('only exact signed account approvals, independent purpose and canonical reserved email',()=>{
 const keys=generateKeyPairSync('ed25519'),p={purpose:'student-account',institutionId:randomBytes(12).toString('hex'),email:'student@example.invalid',approvalId:randomBytes(32).toString('base64url'),issuedAt:1,expiresAt:1+TTL};
 assert.equal(sign(null,provisioningPayload(p),keys.privateKey).length,64);
 for(const bad of [{...p,purpose:'InstitutionAdmin'},{...p,email:'student@example.org'},{...p,email:' Student@example.invalid'},{...p,role:'Student'},{...p,expiresAt:p.expiresAt+1},{...p,approvalId:'x'}])assert.throws(()=>provisioningPayload(bad));
});
test('capture is branded and refuses real addresses or owner purpose',async()=>{
 const messages=[],d=createProvisioningCapture(m=>{messages.push(m);return true;});
 assert.equal(isProvisioningCapture(d),true);assert.equal(isProvisioningCapture({...d}),false);
 const m={email:'student@example.invalid',purpose:'student-account',otp:'012345',requestId:randomBytes(32).toString('base64url'),expiresAt:1};
 assert.equal((await d.send(m)).status,'accepted');assert.equal((await d.send({...m,email:'student@example.org'})).status,'rejected');assert.equal((await d.send({...m,purpose:'owner'})).status,'rejected');assert.equal(messages.length,1);
});
test('v7 catalog durable unique approval and strict lifecycle, runtime no deletion',()=>{
 const indexes=CATALOG.pilot_account_provisioning;
 assert.deepEqual(indexes.map(x=>x.key),[{approvalId:1},{handleDigest:1},{expiresAt:1}]);assert.equal(indexes[0].unique,true);assert.equal(indexes[2].expireAfterSeconds,0);
 assert.deepEqual(runtimeActions('pilot_account_provisioning'),['find','insert','update']);
 const schema=validatorFor('pilot_account_provisioning');assert.equal(schema.$jsonSchema.additionalProperties,false);assert.equal(schema.$or.length,4);assert.deepEqual(validatorFor('pilot_migration_marker').$jsonSchema.properties.schemaVersion.enum,[7]);
});
