import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createPreviewTransport} from '../preview/transport.js';
import {createEdgeTransport} from '../preview/edge-transport.js';
const id='a'.repeat(24),now=new Date().toISOString(),token=()=>randomBytes(32).toString('base64url');
const pilot=token(),edge=token(),account=token();
const cookie=(name,value)=>'__Host-grs_'+name+'='+value;
const session={identityId:id,expiresAt:now};
const response=(data,status=200)=>({ok:status<400,status,json:async()=>data});
function setup(factory,initial){let header=initial,calls=[],changes=[];const client=factory({readCookie:()=>header,onSessionChange:v=>changes.push(v),fetchImpl:async(path,opts)=>{calls.push({path,opts});if(path.endsWith('/session'))return response(session);if(path.endsWith('/account/prepare')){header=cookie('edge_account_csrf',account);return response({state:'awaiting_code'},201)}if(path.endsWith('/account/complete'))header='';if(path.endsWith('/passkeys/login/options'))return response({options:{challenge:token()}});if(path.endsWith('/passkeys/login/verify')){header=cookie('edge_csrf',edge);return response({status:'authenticated',expiresAt:now})}if(path.endsWith('/passkeys/list'))return response({items:[]});return response({status:'revoked'});}});return {client,calls,changes,setHeader:v=>{header=v}}}
test('closed namespaces: edge never falls back to pilot; default never uses edge',async()=>{
 const e=setup(createEdgeTransport,cookie('pilot_csrf',pilot));assert.equal(await e.client.restore(),false);assert.equal(e.changes.length,0);
 await assert.rejects(e.client.protectedAction({method:'GET',path:'/api/pilot/memberships/context/'+id+'/staff'}));
 const p=setup(createPreviewTransport,cookie('edge_csrf',edge));assert.equal(await p.client.restore(),false);
 e.setHeader(cookie('edge_csrf',edge)+'; '+cookie('pilot_csrf',pilot));assert.equal(await e.client.restore(),true);
 const path='/api/pilot/memberships/context/'+id+'/staff';await e.client.protectedAction({method:'GET',path});
 assert.equal(e.calls.at(-1).opts.headers['X-GRS-CSRF'],edge);
 assert.equal(e.calls.at(-1).opts.headers['X-GRS-Account-CSRF'],undefined);
 e.setHeader(cookie('pilot_csrf',pilot));await assert.rejects(e.client.protectedAction({method:'GET',path}));assert.equal(e.changes.at(-1).authenticated,false);
 e.setHeader(cookie('edge_csrf',edge)+'; '+cookie('edge_csrf',edge));assert.equal(await e.client.restore(),false);
});
test('account ceremony only exact edge account CSRF, no arbitrary URL and no fallback',async()=>{
 const e=setup(createEdgeTransport,cookie('pilot_account_csrf',pilot));assert.equal(e.client.hasCeremony(),false);
 const req=action=>({method:'POST',path:'/api/pilot/account/'+action,body:{}});
 await assert.rejects(e.client.account(req('verify')));
 assert.equal(e.calls.length,0);await e.client.account(req('prepare'));assert.equal(e.client.hasCeremony(),true);
 assert.equal(e.calls.at(-1).opts.headers['X-GRS-Account-CSRF'],undefined);
 await e.client.account(req('verify'));assert.equal(e.calls.at(-1).opts.headers['X-GRS-Account-CSRF'],account);
 assert.equal(e.calls.at(-1).opts.headers['X-GRS-CSRF'],undefined);
 await assert.rejects(e.client.account({...req('verify'),path:'https://foreign.example.invalid/'}));
 await e.client.account(req('complete'));assert.equal(e.client.hasCeremony(),false);
});
test('passkey login and authorized list are exact same-origin requests with edge proof only',async()=>{
 const e=setup(createEdgeTransport,cookie('pilot_csrf',pilot));const email='person@example.invalid';
 await e.client.security('passkey-login-options',{email});
 const credentialId=token();await e.client.security('passkey-login-verify',{email,response:{id:credentialId,rawId:credentialId,type:'public-key',response:{}}});
 await e.client.security('passkey-list');
 const passkeys=e.calls.filter(x=>x.path.includes('/passkeys/'));assert.equal(passkeys.length,3);
 for(const x of passkeys){assert(x.path.startsWith('/api/pilot/passkeys/'));assert.equal(x.opts.credentials,'same-origin');assert.equal(x.opts.redirect,'error');assert.equal(x.opts.cache,'no-store');assert.equal(x.opts.headers['X-GRS-Pilot'],'1');}
 assert.equal(passkeys[0].opts.headers['X-GRS-CSRF'],undefined);assert.equal(passkeys[1].opts.headers['X-GRS-CSRF'],undefined);
 assert.equal(passkeys[2].opts.headers['X-GRS-CSRF'],edge);
});
