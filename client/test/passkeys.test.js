import test from 'node:test';
import assert from 'node:assert/strict';
import {toBase64url,fromBase64url,creationOptions,requestOptions,credentialResponse,passkeyBrowserError,passkeyCapable} from '../src/lib/passkeys.js';

const host='grs-staging-v2.onrender.com';
const binary=Uint8Array.from([0,1,2,253,254,255]);
const encoded='AAEC_f7_';
test('binary WebAuthn JSON values round-trip without hex or padded base64',()=>{
 assert.equal(toBase64url(binary),encoded);
 assert.deepEqual(fromBase64url(encoded),binary);
 assert.deepEqual(fromBase64url(toBase64url(binary.buffer)),binary);
 for(const invalid of ['', 'A','a=', 'abc+','a/b','AB'])assert.throws(()=>fromBase64url(invalid));
});
test('registration and assertion options require exact RP, UV and discoverable registration',()=>{
 const reg={challenge:encoded,rp:{id:host,name:'GRS'},user:{id:encoded,name:'test',displayName:'Test'},authenticatorSelection:{residentKey:'required',userVerification:'required'},excludeCredentials:[{type:'public-key',id:encoded,transports:['internal']}]};
 const parsed=creationOptions(reg,host);
 assert.deepEqual(parsed.challenge,binary);assert.deepEqual(parsed.user.id,binary);assert.deepEqual(parsed.excludeCredentials[0].id,binary);
 assert.equal(reg.challenge,encoded);assert.throws(()=>creationOptions(reg,'othersite.example'));assert.throws(()=>creationOptions({...reg,authenticatorSelection:{residentKey:'preferred',userVerification:'required'}},host));
 const auth={challenge:encoded,rpId:host,userVerification:'required',allowCredentials:[]};
 assert.deepEqual(requestOptions(auth,host).challenge,binary);
 assert.throws(()=>requestOptions({...auth,userVerification:'preferred'},host));assert.throws(()=>requestOptions({...auth,allowCredentials:[{}]},host));assert.throws(()=>requestOptions(auth,'othersite.example'));
});
test('credential serialization includes registration transports and real assertion userHandle',()=>{
 const sample={id:encoded,rawId:binary.buffer,type:'public-key',authenticatorAttachment:'platform',getClientExtensionResults:()=>({credProps:{rk:true}}),response:{clientDataJSON:binary.buffer,attestationObject:binary.buffer,getTransports:()=>['internal']}};
 const reg=credentialResponse(sample,true);
 assert.deepEqual(reg.response,{clientDataJSON:encoded,attestationObject:encoded,transports:['internal']});
 assert.equal(reg.id,reg.rawId);assert.equal(reg.authenticatorAttachment,'platform');
 const assertion={...sample,response:{clientDataJSON:binary.buffer,authenticatorData:binary.buffer,signature:binary.buffer,userHandle:Uint8Array.from([4,5]).buffer}};
 assert.equal(credentialResponse(assertion,false).response.userHandle,'BAU');
 assert.throws(()=>credentialResponse({...assertion,response:{...assertion.response,userHandle:null}},false));
 assert.throws(()=>credentialResponse({...sample,id:'not-real'},true));
});
test('errors are generic and raw server/browser strings are not displayed',()=>{
 assert.match(passkeyBrowserError({name:'NotAllowedError',message:'private challenge'}),/cancelled/);
 assert.doesNotMatch(passkeyBrowserError(Error('private challenge')),/private challenge/);
 assert.equal(passkeyCapable(),false);
});
