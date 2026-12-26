'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {passkeyOrigin,counterOK}=require('../identity/production-passkeys');
const {validatorFor}=require('../identity/production-identity-schema');
const {CATALOG}=require('../config/production-preflight');
test('canonical passkeys refuse non-local RP, counter rollback and invalid backup state',()=>{
 assert.deepEqual(passkeyOrigin('http://localhost:31337'),{origin:'http://localhost:31337',rpID:'localhost'});
 for(const bad of ['http://127.0.0.1:31337','https://localhost:31337','http://localhost:31337/','http://example.invalid:31337','http://localhost:80'])assert.throws(()=>passkeyOrigin(bad),/refused/);
 assert(counterOK(0,0,'multiDevice',true));assert(counterOK(0,1,'singleDevice',false));assert(counterOK(5,6,'singleDevice',false));
 for(const args of [[5,5,'singleDevice',false],[5,4,'multiDevice',true],[0,0,'singleDevice',true],[0,-1,'multiDevice',false],[0,4294967296,'multiDevice',true],[0,1,'unknown',false]])assert(!counterOK(...args));
 const challenge=validatorFor('pilot_passkey_challenges');
 assert(challenge.$jsonSchema.required.includes('challengeDigest'));assert(!Object.hasOwn(challenge.$jsonSchema.properties,'challenge'));
 assert(CATALOG.pilot_passkey_challenges.some(i=>i.unique&&i.key.challengeDigest===1));
 assert(CATALOG.pilot_passkey_challenges.some(i=>i.expireAfterSeconds===0));
 assert.deepEqual(validatorFor('pilot_passkeys').$or,[{active:true,revokedAt:null},{active:false,revokedAt:{$type:'date'}}]);
 assert.deepEqual(validatorFor('pilot_sessions').$jsonSchema.properties.authMethod.enum,['password_totp','passkey_uv']);
});
