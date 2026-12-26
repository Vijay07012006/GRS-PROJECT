'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process'),path=require('node:path');
const {randomBytes}=require('node:crypto');
const {CATALOG}=require('../config/production-preflight');
const {validatorFor,schemaDigest,roleContract}=require('../identity/production-identity-schema');
const {migrate,observed}=require('../identity/production-identity-migration');
test('every catalog collection has closed BSON validator; private credentials separated; access contracts least privilege',()=>{
 for(const name of Object.keys(CATALOG)){
  const schema=validatorFor(name).$jsonSchema;
  assert.equal(schema.additionalProperties,false);assert(schema.required.includes('_id'));
  assert(schema.required.length>=3);
 }
 const account=validatorFor('pilot_accounts').$jsonSchema.properties;
 for(const banned of ['passwordHash','mfaCipher','role','institutionId','passkeys'])assert(!Object.hasOwn(account,banned));
 assert.deepEqual(validatorFor('pilot_memberships').$jsonSchema.properties.role.enum,['Triage','Resolver','Supervisor','Auditor']);
 assert.equal(validatorFor('pilot_credentials').$jsonSchema.properties.passwordHash.maxLength,60);
 assert.deepEqual(validatorFor('pilot_owner_ceremonies').$or.map(x=>x.state),['prepared','claimed','completed','failed']);
 assert(CATALOG.pilot_owner_ceremonies.some(i=>i.expireAfterSeconds===0));
 assert.equal(schemaDigest(),schemaDigest());assert.match(schemaDigest(),/^[a-f0-9]{64}$/);
 const name='grs_test_'+randomBytes(12).toString('hex'),runtime=roleContract(name,'runtime'),migration=roleContract(name,'migration');
 assert.deepEqual(runtime.privileges.find(p=>p.resource.collection==='pilot_migration_marker').actions,['find']);
 assert.deepEqual(runtime.privileges.find(p=>p.resource.collection==='pilot_audit').actions,['find','insert']);
 assert.deepEqual(runtime.privileges.find(p=>p.resource.collection==='pilot_governance_receipts').actions,['find','insert']);
 assert.deepEqual(runtime.privileges.find(p=>p.resource.collection==='pilot_grievance_events').actions,['find','insert']);
 assert(!runtime.privileges.some(p=>p.actions.includes('createIndex')));
 assert(!migration.privileges.some(p=>p.actions.some(a=>['dropCollection','dropDatabase','bypassDocumentValidation','grantRole','createUser'].includes(a))));
 assert.throws(()=>roleContract('grs_production_pilot','runtime'),/refused/);
});
test('incorrect or unproven targets are rejected before DB I/O; CLI refuses arbitrary args',async()=>{
 let touched=false;
 const connection={readyState:1,host:'127.0.0.1',port:27029,name:'grs_production_pilot',getClient(){touched=true;throw Error('unexpected');}};
 const mark=randomBytes(16).toString('hex');
 await assert.rejects(migrate(connection,mark),/refused/);await assert.rejects(observed(connection,mark),/refused/);assert.equal(touched,false);
 const result=spawnSync(process.execPath,[path.resolve(__dirname,'../production-identity-migration-rehearsal.js'),'other-target'],{env:{},encoding:'utf8'});
 assert.equal(result.status,1);assert.equal(result.stderr,'');assert.deepEqual(JSON.parse(result.stdout),{status:'REFUSED',releaseApproved:false});
});
