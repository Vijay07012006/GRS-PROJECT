// Generates a fresh in-memory software authenticator for tests. No fixture
// credentials are persisted or usable outside the test's random challenge.
const {randomBytes,generateKeyPairSync,createHash,sign}=require('node:crypto');
const {isoCBOR}=require('@simplewebauthn/server/helpers');
const hash=s=>createHash('sha256').update(s).digest();
function client(type,challenge,origin){
 return Buffer.from(JSON.stringify({type,challenge,origin,crossOrigin:false}));
}
function createAuthenticator(){
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const id=randomBytes(32),b64=b=>b.toString('base64url'),key=publicKey.export({format:'jwk'});
 const cose=Buffer.from(isoCBOR.encode(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(key.x,'base64url')],[-3,Buffer.from(key.y,'base64url')]])));
 const base=(rpID,flags,count)=>{const n=Buffer.alloc(4);n.writeUInt32BE(count);return Buffer.concat([hash(rpID),Buffer.from([flags]),n]);};
 const outer=response=>({id:b64(id),rawId:b64(id),type:'public-key',clientExtensionResults:{},response});
 function register(options,origin,{rpID=options.rp.id,uv=true}={}){
  const length=Buffer.alloc(2);length.writeUInt16BE(id.length);
  const data=Buffer.concat([base(rpID,uv?0x45:0x41,0),Buffer.alloc(16),length,id,cose]);
  const attestationObject=Buffer.from(isoCBOR.encode(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]])));
  return outer({clientDataJSON:b64(client('webauthn.create',options.challenge,origin)),attestationObject:b64(attestationObject)});
 }
 function assertion(options,origin,userHandle,counter=1,{rpID=options.rpId,uv=true}={}){
  const json=client('webauthn.get',options.challenge,origin),data=base(rpID,uv?5:1,counter);
  const signature=sign('sha256',Buffer.concat([data,hash(json)]),privateKey);
  return outer({clientDataJSON:b64(json),authenticatorData:b64(data),signature:b64(signature),userHandle});
 }
 return {id:b64(id),register,assertion};
}
module.exports={createAuthenticator};
