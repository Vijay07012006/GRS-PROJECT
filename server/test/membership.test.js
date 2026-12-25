const test=require('node:test');
const assert=require('node:assert/strict');
const {createMembershipService}=require('../institution/membership-service');
const {hash,staffRoles}=require('../institution/membership-policy');
const {PolicyError}=require('../workflow/policy');
const id=c=>c.repeat(24),org=id('a'),other=id('b'),owner=id('c'),regular=id('d'),target=id('e'),wrong=id('f'),auditor=id('1');
const auth=(id,role='Admin',version=0)=>({id,role,sessionVersion:version});
function fixture(){
 const invitations=[],members=[],events=[];let n=10,validOwner=true,activeTarget=true;const next=()=>String(n++).padStart(24,'0');
 const repo={transaction:async fn=>fn('s'),assertReady:async()=>{},checkActor:async(a,o)=>{if(o!==org||![owner,regular,auditor].includes(a.id))throw new PolicyError('FORBIDDEN');return {id:a.id,role:a.id===auditor?'Auditor':'InstitutionAdmin',institutionId:o,verified:true};},owner:async(o,a)=>validOwner&&o===org&&a===owner,
 targetAccount:async a=>activeTarget&&[target,wrong].includes(a),authenticatedAccount:async a=>activeTarget&&[target,wrong].includes(a.id)&&a.sessionVersion===0,
 membership:async(o,a)=>members.some(x=>x.institutionId===o&&x.adminId===a),currentIssuer:async(o,a)=>validOwner&&o===org&&a===owner,
 expirePending:async(o,a,at)=>{const i=invitations.find(x=>x.institutionId===o&&x.targetAdminId===a&&x.state==='pending'&&x.expiresAt<=at);if(i)i.state='expired';return i;},
 createInvite:async d=>{if(invitations.some(x=>x.institutionId===d.institutionId&&x.targetAdminId===d.targetAdminId&&x.state==='pending'))throw new PolicyError('INVITE_UNAVAILABLE');const row={...d,_id:next(),createdAt:new Date()};invitations.push(row);return row;},
 findInvite:async(d,a,at)=>invitations.find(x=>x.tokenHash===d&&x.targetAdminId===a&&x.state==='pending'&&x.expiresAt>at),
 consume:async(i,o,d,a,at)=>{const row=invitations.find(x=>x._id===i&&x.institutionId===o&&x.tokenHash===d&&x.targetAdminId===a&&x.state==='pending'&&x.expiresAt>at);if(row)row.state='accepted';return row;},
 createMembership:async d=>members.push({...d,_id:next()}),
 revokeInvite:async(o,i)=>{const x=invitations.find(x=>x.institutionId===o&&x._id===i&&x.state==='pending');if(x)x.state='revoked';return x;},
 revokeMembership:async(o,i,a)=>{const x=members.find(x=>x.institutionId===o&&x._id===i&&x.adminId!==a&&staffRoles.includes(x.role)&&x.active);if(x)x.active=false;return x;},
 listInvites:async(o)=>invitations.filter(x=>x.institutionId===o),listEvents:async o=>events.filter(x=>x.institutionId===o),event:async d=>events.push({...d,_id:next()})};
 return {service:createMembershipService(repo),invitations,members,events,disableOwner:()=>validOwner=false,disableTarget:()=>activeTarget=false};
}
test('only separately verified owner can issue account-bound operational invitations',async()=>{
 const {service,invitations,events}=fixture();const body={targetAccountId:target,role:'Resolver'};
 await assert.rejects(service.issue(auth(regular),org,body),/FORBIDDEN/);await assert.rejects(service.issue(auth(owner),other,body),/FORBIDDEN/);await assert.rejects(service.issue(auth(owner),org,{...body,role:'InstitutionAdmin'}),/INVALID_INPUT/);await assert.rejects(service.issue(auth(owner),org,{...body,owner:true}),/INVALID_INPUT/);await assert.rejects(service.issue(auth(owner),org,{...body,targetAccountId:owner}),/FORBIDDEN/);
 const i=await service.issue(auth(owner),org,body);assert.match(i.token,/^[A-Za-z0-9_-]{43}$/);assert.equal(invitations[0].tokenHash,hash(i.token));assert.equal(invitations[0].token,undefined);assert.equal(i.tokenHash,undefined);assert(i.expiresAt.valueOf()>Date.now());assert.equal(events.length,1);
 const list=await service.invites(auth(owner),org,{});assert.equal(list.items[0].token,undefined);assert.equal(list.items[0].tokenHash,undefined);
 await assert.rejects(service.issue(auth(owner),org,body),/INVITE_UNAVAILABLE/);await assert.rejects(service.accept(auth(wrong),{token:i.token}),/INVITE_UNAVAILABLE/);await assert.rejects(service.accept(auth(target,'Student'),{token:i.token}),/FORBIDDEN/);await assert.rejects(service.accept(auth(target,'Admin',1),{token:i.token}),/INVITE_UNAVAILABLE/);await assert.rejects(service.accept(auth(target),{token:i.token,role:'Supervisor'}),/INVITE_UNAVAILABLE/);
 const result=await service.accept(auth(target),{token:i.token});assert.deepEqual(result,{institutionId:org,role:'Resolver',status:'accepted'});await assert.rejects(service.accept(auth(target),{token:i.token}),/INVITE_UNAVAILABLE/);assert.equal(invitations[0].state,'accepted');assert.equal(events.length,2);
 const audit=await service.events(auth(auditor),org,{});assert.equal(audit.items.length,2);assert(audit.items.every(e=>e.actorId===undefined&&e.targetAdminId===undefined&&e.token===undefined));
});
test('expired or revoked invitations and revoked owners cannot grant access',async()=>{
 const {service,invitations,disableOwner}=fixture();const body={targetAccountId:target,role:'Triage'};
 const first=await service.issue(auth(owner),org,body);invitations[0].expiresAt=new Date(0);
 await assert.rejects(service.accept(auth(target),{token:first.token}),/INVITE_UNAVAILABLE/);
 const second=await service.issue(auth(owner),org,body);assert.notEqual(second.token,first.token);assert.equal(invitations[0].state,'expired');
 await service.revokeInvite(auth(owner),org,second.id);await assert.rejects(service.accept(auth(target),{token:second.token}),/INVITE_UNAVAILABLE/);
 const third=await service.issue(auth(owner),org,body);disableOwner();await assert.rejects(service.accept(auth(target),{token:third.token}),/INVITE_UNAVAILABLE/);
});
test('membership revocation is scoped, excludes owner and administrative roles, and is audited',async()=>{
 const {service,members,events,disableTarget}=fixture();const i=await service.issue(auth(owner),org,{targetAccountId:target,role:'Auditor'});await service.accept(auth(target),{token:i.token});
 members.push({_id:id('2'),institutionId:org,adminId:owner,role:'InstitutionAdmin',active:true},{_id:id('3'),institutionId:other,adminId:wrong,role:'Resolver',active:true},{_id:id('4'),institutionId:org,adminId:regular,role:'InstitutionAdmin',active:true});
 await assert.rejects(service.revokeMembership(auth(owner),org,id('2')),/NOT_FOUND/);await assert.rejects(service.revokeMembership(auth(owner),org,id('3')),/NOT_FOUND/);await assert.rejects(service.revokeMembership(auth(owner),org,id('4')),/NOT_FOUND/);await assert.rejects(service.revokeMembership(auth(regular),org,members[0]._id),/FORBIDDEN/);
 assert.equal((await service.revokeMembership(auth(owner),org,members[0]._id)).active,false);assert.equal(events.at(-1).kind,'membership_revoked');await assert.rejects(service.revokeMembership(auth(owner),org,members[0]._id),/NOT_FOUND/);await assert.rejects(service.issue(auth(owner),org,{targetAccountId:target,role:'Resolver'}),/INVITE_UNAVAILABLE/);
 disableTarget();await assert.rejects(service.issue(auth(owner),org,{targetAccountId:wrong,role:'Resolver'}),/INVITE_UNAVAILABLE/);
});
