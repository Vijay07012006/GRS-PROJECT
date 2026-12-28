import test from 'node:test';
import assert from 'node:assert/strict';
import {createEdgeTransport} from '../preview/edge-transport.js';
import {createPreviewTransport} from '../preview/transport.js';
import {roleReceipt,workspaceActionAllowed} from '../preview/workspace-roles.js';
const school='a'.repeat(24),identity='b'.repeat(24),other='c'.repeat(24),relation='d'.repeat(24),dept='e'.repeat(24),token='A'.repeat(43);
const session={identityId:identity,expiresAt:'2026-12-31T00:00:00Z'};
const owner={institutionId:school,identityId:identity,role:'InstitutionAdmin',grantRevision:0,authorityRevision:1};
const staff={institutionId:school,identityId:identity,role:'Resolver',membershipId:relation,revision:0};
const student={institutionId:school,identityId:identity,role:'Student',departmentId:dept,enrollmentId:relation,revision:2};
const unavailable={error:'AUTH_UNAVAILABLE'};
const response=(data,status=200)=>({ok:status<400,status,json:async()=>data});
function setup(factory,name,lookup){
 let cookies='__Host-grs_'+name+'_csrf='+token,calls=[],changes=[];
 const client=factory({readCookie:()=>cookies,onSessionChange:v=>changes.push(v),fetchImpl:async(path,opts)=>{calls.push({path,opts});if(path==='/api/pilot/session')return response(session);return lookup(path,opts);}});
 return {client,calls,changes,clear:()=>{cookies='';}};
}
test('role cards accept only exact current-account and school DTOs, not role input or extra fields',()=>{
 assert.equal(roleReceipt('owner',school,identity,owner),'InstitutionAdmin');
 assert.equal(roleReceipt('staff',school,identity,staff),'Resolver');
 assert.equal(roleReceipt('student',school,identity,student),'Student');
 for(const forged of [{...staff,identityId:other},{...staff,institutionId:other},{...staff,role:'InstitutionAdmin'},{...staff,email:'x.invalid'},{...staff,revision:-1}])assert.throws(()=>roleReceipt('staff',school,identity,forged));
 assert.equal(workspaceActionAllowed(['InstitutionAdmin'],'staff-case'),false);
 assert.equal(workspaceActionAllowed(['Resolver'],'staff-case'),true);
 assert.equal(workspaceActionAllowed(['Auditor'],'staff-issue'),false);
 assert.equal(workspaceActionAllowed(['Student'],'student-case'),true);
});
test('both preview transports check exact read-only routes and distinct CSRF contracts',async()=>{
 for(const [factory,name] of [[createEdgeTransport,'edge'],[createPreviewTransport,'pilot']]){
  const e=setup(factory,name,(path)=>path.includes('/context/'+school+'/staff')?response(staff):path.includes('/context/'+school+'/student')?response(unavailable,401):response(owner));
  assert.equal(await e.client.restore(),true);assert.deepEqual(await e.client.workspaceRoles(school),['InstitutionAdmin','Resolver']);
  const calls=e.calls.filter(c=>c.path!=='/api/pilot/session');
  assert.equal(calls.length,3);assert.deepEqual(calls.map(c=>c.path),['/api/pilot/context/'+school,'/api/pilot/memberships/context/'+school+'/staff','/api/pilot/memberships/context/'+school+'/student']);
  for(const c of calls){assert.equal(c.opts.method,'GET');assert.equal(c.opts.credentials,'same-origin');assert.equal(c.opts.cache,'no-store');assert.equal(c.opts.redirect,'error');assert.equal(Object.hasOwn(c.opts,'body'),false);}
  assert.equal(calls[0].opts.headers['X-GRS-CSRF'],undefined);
  assert.equal(calls[1].opts.headers['X-GRS-CSRF'],token);
  assert.equal(calls[2].opts.headers['X-GRS-CSRF'],token);
  await assert.rejects(e.client.workspaceRoles('../owner'));assert.equal(e.calls.filter(c=>c.path!=='/api/pilot/session').length,3);
 }
});
test('no verified roles returns empty only after active session recheck; malformed or throttled receipt fails closed',async()=>{
 const empty=setup(createEdgeTransport,'edge',()=>response(unavailable,401));await empty.client.restore();assert.deepEqual(await empty.client.workspaceRoles(school),[]);
 assert.equal(empty.calls.filter(c=>c.path==='/api/pilot/session').length,2);
 const invalid=setup(createEdgeTransport,'edge',()=>response({...owner,identityId:other}));await invalid.client.restore();await assert.rejects(invalid.client.workspaceRoles(school));assert.equal(invalid.calls.length,2);
 const throttle=setup(createEdgeTransport,'edge',()=>response({error:'THROTTLED'},429));await throttle.client.restore();await assert.rejects(throttle.client.workspaceRoles(school));assert.equal(throttle.calls.length,2);
});
test('session loss or abort during lookup prevents stale verified roles',async()=>{
 const aborted=new AbortController();const a=setup(createEdgeTransport,'edge',()=>{aborted.abort();return response(owner);});await a.client.restore();await assert.rejects(a.client.workspaceRoles(school,{signal:aborted.signal}));assert.equal(a.calls.length,2);
 const b=setup(createEdgeTransport,'edge',()=>{b.clear();return response(owner);});await b.client.restore();await assert.rejects(b.client.workspaceRoles(school));assert.equal(b.changes.at(-1).authenticated,false);
});
