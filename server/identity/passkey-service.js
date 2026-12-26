const bcrypt=require('bcrypt');
const webauthn=require('@simplewebauthn/server');
const {exact,fail}=require('./policy');
const {mfaKey,studentMfaKey,decryptSecret,matchedStep}=require('./mfa-crypto');
const {TTL,MAX_CREDENTIALS,countOK,digest,random,url64,challengeOK,rpConfig,actor,validOld,labelOK,codeOK,loginInput,credentialResponse,credentials,dto,validAccount}=require('./passkey-policy');
const algorithms=[-7,-257]; // ES256 and RS256, widely supported by platforms.
function createPasskeyService(repo,{clock=()=>new Date(),config=()=>rpConfig(),keyProvider=role=>role==='Student'?studentMfaKey():mfaKey(),passwords=bcrypt,authenticator=webauthn}={}){
 function current(a,row,at){if(!validAccount(row,a.role,at,a))fail('PASSKEY_SESSION_CHANGED');return row;}
 async function proof(a,row,body,at){
  const material=keyProvider(a.role);if(!Buffer.isBuffer(material)||material.length!==32||typeof row.password!=='string')fail('PASSKEY_UNAVAILABLE');
  let secret,step;try{secret=decryptSecret(row.mfaCipher,material,a.id,a.role==='Student'?String(row.collageId):undefined);step=matchedStep(secret,body.code,at.valueOf(),row.mfaLastStep);}
  catch{fail('PASSKEY_UNAVAILABLE');}finally{secret?.fill(0);}
  if(step===null||!await passwords.compare(body.currentPassword,row.password))fail('PASSKEY_VERIFICATION_FAILED');
  return step;
 }
 const validateProof=body=>validOld(body.currentPassword)&&codeOK(body.code);
 function checkedHandle(row){if(!challengeOK(row.passkeyHandle))fail('PASSKEY_UNAVAILABLE');return row.passkeyHandle;}
 async function list(auth){
  config();const a=actor(auth),row=current(a,await repo.read(a),clock());return {items:credentials(row).map(dto)};
 }
 async function registerOptions(auth,body){
  const {origin,rpID}=config(),a=actor(auth);
  if(!exact(body,['currentPassword','code','label'])||!validateProof(body)||!labelOK(body.label))fail('PASSKEY_INPUT');
  const at=clock(),row=current(a,await repo.read(a),at),existing=credentials(row);
  if(existing.length>=MAX_CREDENTIALS)fail('PASSKEY_CONFLICT');
  const step=await proof(a,row,body,at),handle=row.passkeyHandle===undefined||row.passkeyHandle===null?random():checkedHandle(row);
  if(existing.length&&row.passkeyHandle===undefined)fail('PASSKEY_UNAVAILABLE');
  const options=await authenticator.generateRegistrationOptions({rpName:'GRS',rpID,userName:row.email,userDisplayName:row.email,userID:Buffer.from(handle,'base64url'),timeout:TTL,attestationType:'none',authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},excludeCredentials:existing.filter(c=>c.rpID===rpID).map(c=>({id:c.id})),supportedAlgorithmIDs:algorithms});
  if(!challengeOK(options.challenge))fail('PASSKEY_UNAVAILABLE');
  const challenge={digest:digest(options.challenge),version:a.sessionVersion,origin,expiresAt:new Date(at.valueOf()+TTL),label:body.label};
  if(!await repo.beginEnrollment(a,row,step,challenge,handle))fail('PASSKEY_SESSION_CHANGED');
  return {options};
 }
 async function registerVerify(auth,body){
  const {origin,rpID}=config(),a=actor(auth);
  if(!exact(body,['response']))fail('PASSKEY_INPUT');
  const {challenge}=credentialResponse(body.response,true),at=clock(),row=await repo.claimEnrollment(a,digest(challenge),origin,at);
  if(!validAccount(row,a.role,at,a))fail('PASSKEY_INVALID');
  checkedHandle(row);
  if(!labelOK(row.passkeyRegistration?.label))fail('PASSKEY_UNAVAILABLE');
  let verified;try{verified=await authenticator.verifyRegistrationResponse({response:body.response,expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:rpID,expectedType:'webauthn.create',supportedAlgorithmIDs:algorithms,requireUserVerification:true,requireUserPresence:true});}catch{fail('PASSKEY_INVALID');}
  const info=verified?.registrationInfo,c=info?.credential;
  if(!verified?.verified||!info?.userVerified||info.origin!==origin||info.rpID!==rpID||!c||c.id!==body.response.id||!countOK(c.counter)||!['singleDevice','multiDevice'].includes(info.credentialDeviceType)||typeof info.credentialBackedUp!=='boolean')fail('PASSKEY_INVALID');
  const publicKey=Buffer.from(c.publicKey).toString('base64url');if(!url64(publicKey,2,2048))fail('PASSKEY_INVALID');
  const record={id:c.id,publicKey,rpID,counter:c.counter,deviceType:info.credentialDeviceType,backedUp:info.credentialBackedUp,label:row.passkeyRegistration.label,createdAt:at,lastUsedAt:null};
  if(!await repo.completeEnrollment(a,row,record,at))fail('PASSKEY_CONFLICT');return {item:dto(record)};
 }
 async function loginOptions(body){
  const {origin,rpID}=config(),{role,email}=loginInput(body);
  const at=clock(),options=await authenticator.generateAuthenticationOptions({rpID,timeout:TTL,userVerification:'required',allowCredentials:[]});
  if(!challengeOK(options.challenge))fail('PASSKEY_UNAVAILABLE');
  if(email)await repo.beginLogin(role,email,digest(options.challenge),origin,rpID,new Date(at.valueOf()+TTL));
  // Deliberately identical options for unknown, disabled, and existing users;
  // never return account existence, credential IDs or protected user handles.
  return {options};
 }
 async function loginVerify(body){
  const {origin,rpID}=config(),{role,email}=loginInput(body,true),{challenge}=credentialResponse(body.response,false);
  if(!email)fail('PASSKEY_INVALID');
  const at=clock(),row=await repo.claimLogin(role,email,digest(challenge),origin,at);
  if(!validAccount(row,role,at)||row.email!==email||checkedHandle(row)!==body.response.response.userHandle)fail('PASSKEY_INVALID');
  const match=credentials(row).find(c=>c.id===body.response.id&&c.rpID===rpID);
  if(!match)fail('PASSKEY_INVALID');
  // The mandatory TOTP enrollment itself must still be decryptable: opting
  // into a passkey does not weaken the MFA/recovery/identity boundary.
  const material=keyProvider(role);if(!Buffer.isBuffer(material)||material.length!==32)fail('PASSKEY_UNAVAILABLE');
  try{decryptSecret(row.mfaCipher,material,String(row._id),role==='Student'?String(row.collageId):undefined).fill(0);}catch{fail('PASSKEY_UNAVAILABLE');}
  let verified;try{verified=await authenticator.verifyAuthenticationResponse({response:body.response,expectedChallenge:challenge,expectedOrigin:origin,expectedRPID:rpID,expectedType:'webauthn.get',requireUserVerification:true,credential:{id:match.id,publicKey:Buffer.from(match.publicKey,'base64url'),counter:match.counter}});}catch{fail('PASSKEY_INVALID');}
  const info=verified?.authenticationInfo;
  if(!verified?.verified||!info?.userVerified||info.origin!==origin||info.rpID!==rpID||info.credentialID!==match.id||info.credentialDeviceType!==match.deviceType||typeof info.credentialBackedUp!=='boolean'||!countOK(info.newCounter)||(match.counter!==0||info.newCounter!==0)&&info.newCounter<=match.counter)fail('PASSKEY_INVALID');
  const a={role,id:String(row._id),sessionVersion:row.sessionVersion};
  if(!await repo.completeLogin(a,row,match,info.newCounter,info.credentialBackedUp,at))fail('PASSKEY_INVALID');
  return {_id:a.id,role,sessionVersion:a.sessionVersion};
 }
 async function remove(auth,body){
  config();const a=actor(auth);
  if(!exact(body,['id','currentPassword','code'])||!validateProof(body)||!url64(body.id,2,1400))fail('PASSKEY_INPUT');
  const at=clock(),row=current(a,await repo.read(a),at);
  if(!credentials(row).some(c=>c.id===body.id))fail('PASSKEY_VERIFICATION_FAILED');
  const step=await proof(a,row,body,at);
  if(!await repo.remove(a,row,body.id,step,at))fail('PASSKEY_SESSION_CHANGED');
  return {removed:true};
 }
 return {list,registerOptions,registerVerify,loginOptions,loginVerify,remove};
}
module.exports={createPasskeyService};
