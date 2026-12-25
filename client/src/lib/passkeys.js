// First-party WebAuthn adapter. The server validates the actual challenge,
// exact origin/RP ID, user verification, account and credential ownership.
// Public options and authenticator responses are kept in memory only.
export function passkeyCapable(){
 return typeof window!=='undefined'&&window.isSecureContext===true&&typeof window.PublicKeyCredential==='function'&&typeof navigator.credentials?.create==='function'&&typeof navigator.credentials?.get==='function';
}
export function toBase64url(value){
 const bytes=ArrayBuffer.isView(value)?new Uint8Array(value.buffer,value.byteOffset,value.byteLength):new Uint8Array(value);
 let binary='';for(let i=0;i<bytes.length;i+=4096)binary+=String.fromCharCode(...bytes.subarray(i,i+4096));
 return btoa(binary).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
export function fromBase64url(value){
 if(typeof value!=='string'||!value||value.length>16384||!/^[A-Za-z0-9_-]+$/.test(value)||value.length%4===1)throw Error('Invalid credential options');
 const base64=value.replace(/-/g,'+').replace(/_/g,'/');
 const binary=atob(base64+'='.repeat((4-base64.length%4)%4));
 const result=Uint8Array.from(binary,c=>c.charCodeAt(0));
 if(toBase64url(result)!==value)throw Error('Invalid credential options');
 return result;
}
function credentialList(list){
 if(!Array.isArray(list))throw Error('Invalid credential options');
 return list.map(item=>({type:'public-key',id:fromBase64url(item.id),...(Array.isArray(item.transports)?{transports:item.transports}: {})}));
}
export function creationOptions(value,hostname){
 if(!value||value.rp?.id!==hostname||typeof value.user?.id!=='string'||value.authenticatorSelection?.userVerification!=='required'||value.authenticatorSelection?.residentKey!=='required')throw Error('Invalid credential options');
 const options={...value,challenge:fromBase64url(value.challenge),user:{...value.user,id:fromBase64url(value.user.id)}};
 if(value.excludeCredentials!==undefined)options.excludeCredentials=credentialList(value.excludeCredentials);
 return options;
}
export function requestOptions(value,hostname){
 if(!value||value.rpId!==hostname||value.userVerification!=='required'||(value.allowCredentials!==undefined&&(!Array.isArray(value.allowCredentials)||value.allowCredentials.length!==0)))throw Error('Invalid credential options');
 return {...value,challenge:fromBase64url(value.challenge),allowCredentials:[]};
}
export function credentialResponse(credential,registration){
 if(!credential||credential.type!=='public-key'||typeof credential.id!=='string'||credential.id!==toBase64url(credential.rawId)||!credential.response)throw Error('Invalid credential response');
 const r=credential.response;
 const response={clientDataJSON:toBase64url(r.clientDataJSON)};
 if(registration){
  response.attestationObject=toBase64url(r.attestationObject);
  if(typeof r.getTransports==='function')response.transports=r.getTransports();
 }else{
  response.authenticatorData=toBase64url(r.authenticatorData);response.signature=toBase64url(r.signature);
  if(!r.userHandle||r.userHandle.byteLength===0)throw Error('The selected passkey is not discoverable');
  response.userHandle=toBase64url(r.userHandle);
 }
 return {id:credential.id,rawId:toBase64url(credential.rawId),type:'public-key',clientExtensionResults:typeof credential.getClientExtensionResults==='function'?credential.getClientExtensionResults():{},response,...(credential.authenticatorAttachment?{authenticatorAttachment:credential.authenticatorAttachment}:{})};
}
export async function registerPasskey(options,signal){
 if(!passkeyCapable())throw Error('Passkeys are not supported');
 const credential=await navigator.credentials.create({publicKey:creationOptions(options,window.location.hostname),signal});
 return credentialResponse(credential,true);
}
export async function authenticatePasskey(options,signal){
 if(!passkeyCapable())throw Error('Passkeys are not supported');
 const credential=await navigator.credentials.get({publicKey:requestOptions(options,window.location.hostname),signal});
 return credentialResponse(credential,false);
}
export function passkeyBrowserError(error){
 if(error?.name==='NotAllowedError'||error?.name==='AbortError')return 'Passkey request cancelled or timed out. You can try again.';
 if(error?.name==='InvalidStateError')return 'That authenticator may already have a registered passkey.';
 if(error?.name==='NotSupportedError')return 'This browser or authenticator cannot complete this passkey request.';
 return 'Passkey request could not be confirmed. Try again or use your password and authenticator.';
}
