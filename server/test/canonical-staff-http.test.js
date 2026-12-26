'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),{randomBytes}=require('node:crypto');
const {createCanonicalStaffFixtureApp,readCookie,safeOrigin}=require('../integration/fixtures/canonical-staff-http-app');
const ui=require('../integration/fixtures/canonical-staff-http-ui');
test('fixture app accepts only explicit loopback origin and refuses disconnected or unmarked storage',async()=>{
 assert.equal(safeOrigin('http://127.0.0.1:43198'),true);
 for(const origin of ['http://localhost:43198','https://127.0.0.1:43198','http://127.0.0.1:80','http://127.0.0.1:65536','http://127.0.0.1:43198/path','http://127.0.0.1.evil.example:43198'])assert.equal(safeOrigin(origin),false);
 await assert.rejects(createCanonicalStaffFixtureApp({origin:'https://example.org'}),/Loopback fixture configuration unavailable/);
 await assert.rejects(createCanonicalStaffFixtureApp({origin:'http://127.0.0.1:43198'}),/expected disposable marker/);
 await assert.rejects(createCanonicalStaffFixtureApp({origin:'http://127.0.0.1:43198',marker:randomBytes(16).toString('hex'),loginLimit:0}),/Loopback fixture configuration unavailable/);
 await assert.rejects(createCanonicalStaffFixtureApp({origin:'http://127.0.0.1:43198',marker:randomBytes(16).toString('hex')}),/requires isolated test database/);
});
test('cookie parser requires one exact opaque token and rejects duplicates/invalid values',()=>{
 const a=randomBytes(32).toString('base64url'),b=randomBytes(32).toString('base64url');
 assert.equal(readCookie('x=y; grs_fixture_session='+a)===a,true);
 for(const h of [undefined,'grs_fixture_session='+a+'; grs_fixture_session='+b,'grs_fixture_session=','grs_fixture_session=%encoded','other='+a,'grs_fixture_session='+a+'='])assert.equal(readCookie(h),null);
});
test('fixture UI has real same-origin forms with hidden secret inputs and safe text output',()=>{
 for(const name of ['login','issue','verify','accept','context'])assert.ok(ui.html.includes('id="'+name+'"'));
 assert.ok(ui.html.includes('name="authenticatorCode" type="password"'));
 assert.ok(ui.html.includes('name="code" type="password"'));
 assert.ok(ui.js.includes("fetch('/api/fixture/'"));assert.ok(ui.js.includes('result.textContent'));assert.ok(!ui.js.includes('innerHTML'));
 assert.ok(!ui.html.includes('value="000000"'));assert.ok(ui.js.includes('X-GRS-CSRF'));
});
