'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,randomBytes,sign}=require('node:crypto');
const {governancePayload,keyString,COMMAND_TTL}=require('../identity/production-registry');
const {CATALOG,runtimeActions}=require('../config/production-preflight');
const {validatorFor}=require('../identity/production-identity-schema');
const oid=()=>randomBytes(12).toString('hex'),token=()=>randomBytes(32).toString('base64url');
test('governance receipts require exact action-specific fields, approved IDs, bounded expiry and Ed25519 public key',()=>{
 const p={action:'register-school',institutionId:oid(),departmentId:null,purpose:null,publicKey:null,label:'Synthetic school',expectedRevision:null,commandId:token(),issuedAt:1,expiresAt:1+COMMAND_TTL};
 const keys=generateKeyPairSync('ed25519');assert.equal(sign(null,governancePayload(p),keys.privateKey).length,64);
 for(const bad of [{...p,role:'InstitutionAdmin'},{...p,expectedRevision:0},{...p,label:'<script>'},{...p,expiresAt:p.expiresAt+1},{...p,departmentId:oid()},{...p,action:'set-signer',purpose:'eligibility',publicKey:'invalid',label:null},{...p,action:'revoke-signer',purpose:'owner',label:null}])assert.throws(()=>governancePayload(bad));
 assert.doesNotThrow(()=>governancePayload({...p,action:'set-signer',purpose:'owner',publicKey:keyString(keys.publicKey),label:null}));
 assert.throws(()=>keyString(keys.privateKey));
});
test('registry strict catalog forbids duplicate active purpose, historical key reuse and mutable governance log',()=>{
 assert(CATALOG.pilot_school_signers.some(i=>i.unique&&i.key.fingerprint===1));
 assert(CATALOG.pilot_school_signers.some(i=>i.unique&&i.key.purpose===1&&i.partialFilterExpression?.active===true));
 assert(CATALOG.pilot_governance_receipts.some(i=>i.unique&&i.key.commandId===1));
 assert.deepEqual(runtimeActions('pilot_governance_receipts'),['find','insert']);
 assert.equal(validatorFor('pilot_institutions').$or.length,2);
 assert.equal(validatorFor('pilot_departments').$or.length,2);
 assert.equal(validatorFor('pilot_school_signers').$or.length,2);
 assert.deepEqual(validatorFor('pilot_migration_marker').$jsonSchema.properties.schemaVersion.enum,[8]);
});

test('private registry commands are scoped to a certified database binding and do not accept an unbound signature',()=>{
 const {privateGovernanceBytes}=require('../identity/production-registry'),{verify}=require('node:crypto');
 const payload={action:'register-school',institutionId:oid(),departmentId:null,purpose:null,publicKey:null,label:'Fictional private school',expectedRevision:null,commandId:token(),issuedAt:1,expiresAt:1+COMMAND_TTL};
 const keys=generateKeyPairSync('ed25519'),a=randomBytes(32).toString('hex'),b=randomBytes(32).toString('hex'),signature=sign(null,privateGovernanceBytes(payload,a),keys.privateKey);
 assert(verify(null,privateGovernanceBytes(payload,a),keys.publicKey,signature));
 assert(!verify(null,privateGovernanceBytes(payload,b),keys.publicKey,signature));
 assert(!verify(null,governancePayload(payload),keys.publicKey,signature));
 assert.throws(()=>privateGovernanceBytes(payload,'invalid'));
});
