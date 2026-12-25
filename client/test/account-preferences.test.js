import test from 'node:test';
import assert from 'node:assert/strict';
import {THEME_PREFERENCE_KEY,effectiveTheme,normalizeTheme,readTheme,saveTheme,passwordProblem} from '../src/workflow/accountPreferences.js';

test('workspace theme preference stores only a validated appearance enum',()=>{
 const writes=[];const storage={getItem:key=>{assert.equal(key,THEME_PREFERENCE_KEY);return 'dark';},setItem:(key,value)=>writes.push([key,value])};
 assert.equal(readTheme(storage),'dark');saveTheme(storage,'light');saveTheme(storage,'untrusted-value');assert.deepEqual(writes,[[THEME_PREFERENCE_KEY,'light'],[THEME_PREFERENCE_KEY,'system']]);
 assert.equal(normalizeTheme(null),'system');assert.equal(effectiveTheme('system',true),'dark');assert.equal(effectiveTheme('system',false),'light');assert.equal(effectiveTheme('light',true),'light');assert.equal(effectiveTheme('dark',false),'dark');
 const blocked={getItem(){throw Error('blocked');},setItem(){throw Error('blocked');}};assert.equal(readTheme(blocked),'system');assert.doesNotThrow(()=>saveTheme(blocked,'dark'));
});

test('password-change input validates confirmation, UTF-8 bounds and fresh numeric proof',()=>{
 const original='initial-account-password',updated='replacement-long-password',otp='012345';
 assert.equal(passwordProblem(original,updated,updated,otp),'');
 assert.match(passwordProblem('',updated,updated,otp),/current password/);
 assert.match(passwordProblem(original,'short','short',otp),/16 characters/);
 assert.match(passwordProblem(original,'😀'.repeat(19),'😀'.repeat(19),otp),/72 UTF-8 bytes/);
 assert.match(passwordProblem(original,' '.repeat(16),' '.repeat(16),otp),/16 characters/);
 assert.match(passwordProblem(original,'password-with-null\u0000','password-with-null\u0000',otp),/16 characters/);
 assert.match(passwordProblem(original,original,original,otp),/different/);
 assert.match(passwordProblem(original,updated,'mismatch',otp),/do not match/);
 assert.match(passwordProblem(original,updated,updated,'12345x'),/6-digit/);
});
