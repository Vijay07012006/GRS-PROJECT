import test from 'node:test';
import assert from 'node:assert/strict';
import {buildTotpUri,createTotpQr} from '../src/Components/totpQr.js';

// Deliberately fictional and generated in-memory; never real credentials.
const key='A'.repeat(32);
test('authenticator URI is canonical, encoded and matches server TOTP parameters',()=>{
 const uri=buildTotpUri('  Student+Lab@Example.Invalid ',key);
 const parsed=new URL(uri);
 assert.equal(parsed.protocol,'otpauth:');
 assert.equal(parsed.host,'totp');
 assert.equal(decodeURIComponent(parsed.pathname),'/GRS:student+lab@example.invalid');
 assert.equal(parsed.searchParams.get('secret'),key);
 assert.equal(parsed.searchParams.get('issuer'),'GRS');
 assert.equal(parsed.searchParams.get('algorithm'),'SHA1');
 assert.equal(parsed.searchParams.get('digits'),'6');
 assert.equal(parsed.searchParams.get('period'),'30');
 assert.equal([...parsed.searchParams.keys()].length,5);
});
test('malformed identities and unexpected enrollment keys fail closed',()=>{
 for(const email of ['<img>@example.invalid','owner@bad..invalid','owner@@example.invalid','owner:other@example.invalid','owner@example','a'.repeat(65)+'@example.invalid',null])
  assert.equal(buildTotpUri(email,key),null);
 for(const invalid of ['','A'.repeat(31),'A'.repeat(33),'1'.repeat(32),'a'.repeat(32),key+'?x=y',null])
  assert.equal(createTotpQr('student@example.invalid',invalid),null);
});
test('QR output contains geometry only, uses a four-module quiet zone and changes with account/key',()=>{
 const qr=createTotpQr('student@example.invalid',key);
 assert.deepEqual(Object.keys(qr).sort(),['path','size']);
 assert.ok(qr.size>29);
 assert.ok((qr.size-8-21)%4===0);
 assert.match(qr.path,/^(?:M\d+ \d+h1v1h-1z)+$/);
 assert.equal(qr.path.includes('otpauth'),false);
 assert.equal(qr.path.includes(key),false);
 assert.ok(qr.path.startsWith('M4 4h1v1h-1z'));
 for(const [,x,y] of qr.path.matchAll(/M(\d+) (\d+)/g)){
  assert.ok(Number(x)>=4&&Number(x)<qr.size-4);
  assert.ok(Number(y)>=4&&Number(y)<qr.size-4);
 }
 assert.deepEqual(qr,createTotpQr('STUDENT@example.invalid',key));
 assert.notEqual(qr.path,createTotpQr('different@example.invalid',key).path);
 assert.notEqual(qr.path,createTotpQr('student@example.invalid','B'.repeat(32)).path);
});
