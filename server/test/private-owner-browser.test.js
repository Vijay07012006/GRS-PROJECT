'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm');
const {activationHtml,activationJs,sessionHtml,sessionJs,css}=require('../identity/private-owner-browser');
const {authorizePrivateOwnerIngress,readCookie,readCsrf}=require('../identity/private-owner-session-http');
const view={origin:'https://grs-pilot-fixture.onrender.com',proxyIps:['10.1.2.3']};
const req=(over={},method='GET',ip='10.1.2.3')=>({method,socket:{remoteAddress:ip},get:k=>({host:new URL(view.origin).host,'x-forwarded-proto':'https','x-forwarded-for':'192.0.2.1','x-grs-pilot':'1','sec-fetch-site':'same-origin',...over}[k])});
test('real owner browser assets are fixed, syntax valid, same-origin and contain no rehearsal mailbox or script injection',()=>{
 for(const js of [activationJs,sessionJs]){new vm.Script(js);assert.match(js,/credentials:'same-origin'/);assert.match(js,/cache:'no-store'/);assert.match(js,/redirect:'error'/);assert(!/innerHTML|localStorage|sessionStorage|document\.write/.test(js));}
 for(const html of [activationHtml,sessionHtml]){assert(!/https?:\/\/|<script[^>]*>[^<]+|on(?:click|submit)=/i.test(html));assert.match(html,/viewport/);assert.match(html,/aria-live="polite"/);}
 assert(!/operator mailbox|reserved rehearsal email|example\.invalid|No provider delivery/i.test(activationHtml));assert.match(activationHtml,/approved mailbox/);assert.match(sessionHtml,/Revoke all sessions/);assert.match(css,/max-width/);
});
test('only fixed asset reads have a navigation exception; API still rejects absent header, foreign origin and proxy',()=>{
 assert(authorizePrivateOwnerIngress(req(),view));assert(!authorizePrivateOwnerIngress(req({'x-grs-pilot':undefined}),view));
 const nav={'x-grs-pilot':undefined,'sec-fetch-site':'none'};
 assert(authorizePrivateOwnerIngress(req(nav),view,{asset:true}));
 assert(!authorizePrivateOwnerIngress(req(nav,'POST'),view,{asset:true}));
 assert(!authorizePrivateOwnerIngress(req({...nav,'sec-fetch-site':'cross-site'}),view,{asset:true}));
 assert(!authorizePrivateOwnerIngress(req({...nav,origin:'https://foreign.invalid'}),view,{asset:true}));
 assert(!authorizePrivateOwnerIngress(req(nav,'GET','127.0.0.1'),view,{asset:true}));
 assert(!authorizePrivateOwnerIngress(req({},'POST'),view));
 assert(authorizePrivateOwnerIngress(req({origin:view.origin},'POST'),view));
});
test('browser cookie parser fails closed on duplicate or malformed CSRF values',()=>{
 const name='__Host-grs_real_owner_ceremony_csrf',value=Buffer.alloc(32,7).toString('base64url');
 const withCookie=extra=>req({cookie:name+'='+value,...extra});
 assert.equal(readCookie(withCookie({}),name),value);
 assert.equal(readCsrf(withCookie({'x-grs-ceremony-csrf':value}),name,'x-grs-ceremony-csrf'),value);
 assert.throws(()=>readCsrf(withCookie({}),name,'x-grs-ceremony-csrf'));
 assert.throws(()=>readCookie(req({cookie:name+'='+value+'; '+name+'='+value}),name));
 assert.throws(()=>readCookie(req({cookie:name+'=not-valid'}),name));
});
