import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {exerciseHttpsBrowser,openReviewBrowserFixture} from './edge-https-browser-harness.mjs';
const require=createRequire(new URL('../server/package.json',import.meta.url));
test('owned HTTPS Chromium, Worker-shaped origin, signed B1 to raw B2/D3 review fixture',async()=>{
 const {chromium}=require('playwright');
 const result=await exerciseHttpsBrowser({chromium,fixture:await openReviewBrowserFixture()});
 assert.deepEqual(result,{signedBrowserRequests:4,secureContext:true,virtualRp:true,distinctCookies:3});
});
