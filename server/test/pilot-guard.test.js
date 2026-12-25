const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {readRuntime}=require('../config/runtime');
const {URI,pilotDatabaseConfig,assertTarget}=require('../identity/operator');
const {syntheticKey,managedFilter}=require('../identity/policy');
const config={NODE_ENV:'test',GRS_WORKFLOW_ENABLED:'true',GRS_DISTRIBUTED_RATE_LIMIT:'true',PUBLIC_REGISTRATION_ENABLED:'false',TRUST_PROXY:'0',FRONTEND_URL:'http://127.0.0.1:43198',MONGO_URI:URI,GRS_OPERATOR_DB:'grs_test_'+randomBytes(12).toString('hex'),GRS_OPERATOR_MARKER:randomBytes(16).toString('hex'),JWT_SECRET:randomBytes(32).toString('hex')};
test('protected pilot refuses every unmarked or remote startup target before connecting',()=>{
 assert.deepEqual(pilotDatabaseConfig(config),{name:config.GRS_OPERATOR_DB,marker:config.GRS_OPERATOR_MARKER});assert.equal(readRuntime(config).port,5000);
 for(const delta of [{MONGO_URI:'mongodb+srv://remote.example.invalid/testing'},{MONGO_URI:URI.replace('27029','27017')},{MONGO_URI:URI.replace('127.0.0.1','localhost')},{GRS_OPERATOR_DB:'test'},{GRS_OPERATOR_MARKER:''},{TRUST_PROXY:'1'},{GRS_DISTRIBUTED_RATE_LIMIT:'false'},{PUBLIC_REGISTRATION_ENABLED:'true'},{NODE_ENV:'production',FRONTEND_URL:'https://example.invalid'}])assert.throws(()=>readRuntime({...config,...delta}),/isolated/i);
});
test('connection target must match marked DB and exact replica identity',async()=>{
 const target=pilotDatabaseConfig(config),conn={name:target.name,host:'127.0.0.1',port:27029,db:{admin:()=>({command:async()=>({setName:'grsrs',isWritablePrimary:true})}),collection:()=>({findOne:async q=>q.marker===target.marker?{marker:q.marker}:null})}};
 await assertTarget(conn,target);await assert.rejects(assertTarget({...conn,name:'other'},target),/refused/);await assert.rejects(assertTarget(conn,{...target,marker:randomBytes(16).toString('hex')}),/marker/);
});
test('synthetic identity requires canonical reserved domain, never a lookalike',()=>{
 assert.equal(syntheticKey('fixture@example.invalid'),true);for(const value of ['fixture@example.com','fixture@example.invalid.com','fixture@EXAMPLE.INVALID','fixture@example.invalid\n',null])assert.equal(syntheticKey(value),false);
 assert(managedFilter.loginKey.$regex.test('fixture@example.invalid'));assert(!managedFilter.loginKey.$regex.test('fixture@example.invalid.com'));
});
