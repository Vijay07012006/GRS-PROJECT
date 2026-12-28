'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync}=require('node:crypto');
const {createOwnerMailboxCapture,isOwnerMailboxCapture}=require('../notifications/canonical-owner-mailbox-delivery');
const {createOwnerMailboxIssuer}=require('../identity/production-owner-mailbox');
const {validatorFor}=require('../identity/production-identity-schema');
const {CATALOG}=require('../config/production-preflight');
test('disposable-only mailbox capture refuses real addresses and unknown purposes, never calls provider',async()=>{
 let calls=0;const sender=createOwnerMailboxCapture({capture:()=>{calls++;return true;}});
 const otp=String(Number(randomBytes(2).readUInt16BE())).padStart(6,'0'),message={purpose:'mailbox-owner-possession',email:'fixture@example.invalid',otp,expiresAt:Date.now()+60000};
 assert(isOwnerMailboxCapture(sender));assert(!isOwnerMailboxCapture({send:sender.send}));
 assert.deepEqual(await sender.send({...message,email:'real@example.org'}),{status:'rejected'});
 assert.deepEqual(await sender.send({...message,purpose:'staging-email-test'}),{status:'rejected'});
 assert.equal(calls,0);assert.deepEqual(await sender.send(message),{status:'accepted'});assert.equal(calls,1);
 assert.throws(()=>createOwnerMailboxCapture({capture:null}),/unavailable/);
});
test('issuer requires separate matching private/public signer and branded no-send capability; schema closes proof state',()=>{
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519'),delivery=createOwnerMailboxCapture({capture:()=>true}),material=randomBytes(32);
 assert.throws(()=>createOwnerMailboxIssuer({privateKey:a.privateKey,publicKey:b.publicKey,material,delivery}),/unavailable/);
 assert.throws(()=>createOwnerMailboxIssuer({privateKey:a.privateKey,publicKey:a.publicKey,material,delivery:{send:()=>{throw Error('network');}}}),/unavailable/);
 const validator=validatorFor('pilot_owner_mailbox_proofs');assert(validator.$jsonSchema.required.includes('emailDigest'));assert(!Object.hasOwn(validator.$jsonSchema.properties,'otp'));
 assert(CATALOG.pilot_owner_mailbox_proofs.some(i=>i.key.ceremonyRecordId===1&&i.unique));assert(CATALOG.pilot_owner_mailbox_proofs.some(i=>i.expireAfterSeconds===0));
});
