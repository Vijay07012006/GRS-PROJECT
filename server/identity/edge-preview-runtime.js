'use strict';
// Dedicated unmounted signed-edge composition. The caller owns the branded D1
// context and raw listener. No app, environment selector, network, real provider
// or unsigned route is exposed here.
const {assertEdgePreviewContext,isEdgePreviewContext,edgePreviewContextMaterial}=require('./edge-preview-context');
const {createEdgeGate,parseEdgeCookies,sessionProof,clearAllEdgeCookies}=require('./edge-cookie-contract');
const {createEdgeFixtureMaterial,ensureEdgeFixtureSchool}=require('./edge-preview-fixture');
const {readEdgeAssets}=require('./edge-preview-assets');
const {createCanonicalPilotAuth,isEdgeCanonicalPilotAuth}=require('./production-auth-core');
const {createCanonicalPilotHttp}=require('./production-auth-http');
const {exact}=require('./policy');
const refuse=()=>{throw Error('EDGE_PREVIEW_RUNTIME_REFUSED');};
const CSP="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'";
const ownerAssets=new Set(['/owner','/owner.js','/owner.css','/owner-qr.js']);
function exactInput(input){if(!input||typeof input!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(input)))return false;const descriptors=Object.getOwnPropertyDescriptors(input);return Reflect.ownKeys(descriptors).length===2&&['edgeContext','connection'].every(k=>Object.hasOwn(descriptors,k)&&Object.hasOwn(descriptors[k],'value')&&descriptors[k].enumerable);}
function response(res,status,type,body,options={}){
 const headers={'Cache-Control':'no-store, private',Pragma:'no-cache','Referrer-Policy':options.form?'same-origin':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','X-Robots-Tag':'noindex, nofollow, noarchive','Content-Security-Policy':CSP,'Strict-Transport-Security':'max-age=31536000','Cross-Origin-Resource-Policy':'same-origin','Cross-Origin-Opener-Policy':'same-origin','Permissions-Policy':'camera=(), microphone=(), geolocation=()'};
 if(type)headers['Content-Type']=type;if(options.location)headers.Location=options.location;if(options.cookies)headers['Set-Cookie']=options.cookies;
 res.writeHead(status,headers);res.end(body);
}
const html=(res,text,form=false)=>response(res,200,'text/html; charset=utf-8',text,{form});
const json=(res,body,status=200)=>response(res,status,'application/json; charset=utf-8',JSON.stringify(body));
const denied=res=>json(res,{error:'UNAVAILABLE'},403);
const redirect=(res,location,cookies)=>response(res,303,null,undefined,{location,cookies});
async function createEdgePreviewRuntime(input){
 // No caller-supplied verifier, fixture, provider, clock, asset root, mode or
 // trusted callback. The production D1 module owns configuration and authority.
 if(!exactInput(input))refuse();const {edgeContext,connection}=input;
 if(!isEdgePreviewContext(edgeContext,connection))refuse();
 let fixture,gate,operator,core,bridge,disposed=false;
 const dispose=async()=>{if(disposed)return;disposed=true;let failed=false;for(const close of [()=>bridge?.dispose(),()=>operator?.dispose(),()=>core?.dispose(),()=>fixture?.dispose(),()=>gate?.close()]){try{await close();}catch{failed=true;}}if(failed)refuse();};
 try{
  const origin=await assertEdgePreviewContext(edgeContext,connection),assets=readEdgeAssets();
  if(typeof origin!=='string'||!isEdgePreviewContext(edgeContext,connection,origin))refuse();
  const {createEdgeRequestBridge,readEdgeRequest}=require('../../edge/edge-request-bridge.mjs');
  const {page,CSS,OP_HTML,OP_JS}=require('./hosted-preview-runtime');
  const {createEdgeFixtureOperator}=require('./edge-preview-operator');
  if(typeof page!=='function'||[CSS,OP_HTML,OP_JS].some(v=>typeof v!=='string'||!v.length)||typeof createEdgeFixtureOperator!=='function')refuse();
  gate=createEdgeGate({origin,accessKey:edgePreviewContextMaterial(edgeContext,connection,'access'),operatorKey:edgePreviewContextMaterial(edgeContext,connection,'operator')});
  fixture=await createEdgeFixtureMaterial(edgeContext,connection);
  operator=await createEdgeFixtureOperator({context:edgeContext,connection,fixture});
  if(!operator||!operator.deliveries||['mailbox','membership','provisioning','account'].some(k=>!operator.deliveries[k])||['bindCore','context','readMailbox','issueProof','dispose'].some(k=>typeof operator[k]!=='function'))refuse();
  const materials=[];try{
   for(const name of ['session','mfa','ceremony','rate','mailbox-proof','membership-proof','provisioning','account-proof'])materials.push(fixture.derive(name));
   core=await createCanonicalPilotAuth({connection,edgeContext,sessionKey:materials[0],mfaKey:materials[1],ceremonyKey:materials[2],rateKey:materials[3],platformGovernancePublicKey:fixture.keys.platform.publicKey,mailboxPublicKey:fixture.keys.mailbox.publicKey,mailboxPrivateKey:fixture.keys.mailbox.privateKey,mailboxProofKey:materials[4],mailboxDelivery:operator.deliveries.mailbox,membershipProofKey:materials[5],membershipDelivery:operator.deliveries.membership,provisioningMaterial:materials[6],provisioningDelivery:operator.deliveries.provisioning,accountProofKey:materials[7],accountDelivery:operator.deliveries.account,passkeyOrigin:origin});
  }finally{for(const material of materials)material.fill(0);}
  if(!isEdgeCanonicalPilotAuth(core,edgeContext,connection,origin)||['ownerMailbox','memberships','accountProvisioning','accountSecurity','grievances','passkeys'].some(k=>!core[k]))refuse();
  await operator.bindCore(core);await ensureEdgeFixtureSchool(core,edgeContext,connection,fixture);
  const pilot=createCanonicalPilotHttp({core,origin,edgeContext,connection});
  bridge=await createEdgeRequestBridge({edgeContext,connection,assetPaths:assets.assetPaths});
  if(await assertEdgePreviewContext(edgeContext,connection,origin)!==origin)refuse();
  function requireOrigin(view){if(view.header('origin')!==origin||view.header('sec-fetch-site')!==undefined&&view.header('sec-fetch-site')!=='same-origin')refuse();}
  async function downstream(req,res){
   // D3 has consumed and verified the original stream before any access gate,
   // static asset, Express handler, cookie issue or canonical operation.
   const view=readEdgeRequest(req,edgeContext,connection);
   if(disposed||await assertEdgePreviewContext(edgeContext,connection,origin)!==origin||readEdgeRequest(req,edgeContext,connection)!==view)refuse();
   const path=view.path,method=view.method,cookie=view.header('cookie');
   const parsed=parseEdgeCookies(cookie),access=gate.verifyAccess(cookie);
   if(method==='GET'&&path==='/')return redirect(res,'/preview');
   if(method==='GET'&&path==='/access')return html(res,page('access'),true);
   if(method==='GET'&&path==='/preview-gate.css')return response(res,200,'text/css; charset=utf-8',CSS);
   if(method==='POST'&&path==='/access'){
    requireOrigin(view);if(!exact(view.body,['key']))refuse();return redirect(res,'/preview',[gate.issueAccess(view.body.key)]);
   }
   if(!access){if(method==='GET'&&!path.startsWith('/api/'))return redirect(res,'/access');return denied(res);}
   if(method==='GET'&&path==='/preview')return html(res,assets.index());
   if(method==='GET'&&assets.assetPaths.includes(path)){const asset=assets.asset(path);if(!asset)refuse();return response(res,200,asset.type,asset.bytes);}
   if(method==='POST'&&path==='/access/logout'){
    requireOrigin(view);if(view.body!==undefined&&!exact(view.body,[]))refuse();
    if(parsed.session){if(view.header('x-grs-pilot')!=='1')refuse();const p=sessionProof(cookie,view.header('x-grs-csrf'));await core.logout(p.bearer,p.csrf);}
    return redirect(res,'/access',clearAllEdgeCookies());
   }
   const operatorOK=gate.verifyOperator(cookie);
   if(method==='GET'&&path==='/operator')return operatorOK?html(res,OP_HTML):html(res,page('operator'),true);
   if(method==='POST'&&path==='/operator'){
    requireOrigin(view);if(!exact(view.body,['key']))refuse();return redirect(res,'/operator',[gate.issueOperator(view.body.key)]);
   }
   if(method==='GET'&&path==='/preview-operator.js')return operatorOK?response(res,200,'application/javascript; charset=utf-8',OP_JS):denied(res);
   if(path.startsWith('/api/preview/operator/')){
    if(!operatorOK||view.header('x-grs-preview-operator')!=='1'||view.header('sec-fetch-site')!==undefined&&view.header('sec-fetch-site')!=='same-origin')return denied(res);
    if(method==='GET'&&path==='/api/preview/operator/context')return json(res,await operator.context());
    if(method==='POST'){requireOrigin(view);if(path==='/api/preview/operator/mailbox')return json(res,await operator.readMailbox(view.body));if(path==='/api/preview/operator/proof')return json(res,await operator.issueProof(view.body));}
    return denied(res);
   }
   if(method==='GET'&&ownerAssets.has(path)||path.startsWith('/api/pilot/')){
    // Real fixed canonical adapter validates the same production binding,
    // current context and access independently. No parser or path rewrite here.
    return pilot(req,res);
   }
   return denied(res);
  }
  function dispatch(req,res){return bridge.dispatch(req,res,async(r,s)=>{try{await downstream(r,s);}catch{if(!s.headersSent&&!s.writableEnded)denied(s);else r.destroy();}});}
  // Exact asset manifest Paths are public internal metadata; preserve copies.
  return Object.freeze({dispatch,dispose,assetPaths:assets.assetPaths,assetDigest:assets.digest,origin});
 }catch{try{await dispose();}catch{}refuse();}
}
module.exports={createEdgePreviewRuntime};
