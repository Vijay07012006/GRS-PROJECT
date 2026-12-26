'use strict';
// Fixed signed-edge cookie contract. Call only after branded signed admission
// with the immutable B2 canonical application Cookie header. This module
// provides format/CSRF/gate checks, not session, role or DB authorization.
const {createHmac,timingSafeEqual,randomBytes}=require('node:crypto');
const EDGE_COOKIE=Object.freeze({access:'__Host-grs_edge_access',operator:'__Host-grs_edge_operator',session:'__Host-grs_edge_session',csrf:'__Host-grs_edge_csrf',ceremony:'__Host-grs_edge_ceremony',ceremonyCsrf:'__Host-grs_edge_ceremony_csrf',account:'__Host-grs_edge_account',accountCsrf:'__Host-grs_edge_account_csrf'});
const names=Object.freeze(Object.values(EDGE_COOKIE));
const fields=Object.freeze(Object.keys(EDGE_COOKIE));
const SESSION_TTL_MS=28800000,CEREMONY_TTL_MS=300000,GATE_TTL_MS=28800000;
const refuse=()=>{throw Object.assign(new Error('EDGE_COOKIE_REFUSED'),{code:'EDGE_COOKIE_REFUSED'});};
const exact=(v,keys)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const validTime=n=>Number.isSafeInteger(n)&&n>=100000000000&&n<=999999999999999-GATE_TTL_MS;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').length===32&&Buffer.from(v,'base64url').toString('base64url')===v;
const gateToken=v=>typeof v==='string'&&/^[1-9][0-9]{11,14}\.[a-f0-9]{32}\.[a-f0-9]{64}$/.test(v)&&Number.isSafeInteger(Number(v.split('.')[0]));
const safeEqual=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
// B2 signs a canonical, stripped header. Requiring its exact order/spacing here
// prevents a second interpretation and refuses unknown/legacy/case-lookalikes.
function parseEdgeCookies(header=''){
 if(typeof header!=='string'||header.length>4096||!/^[\x20-\x7e]*$/.test(header))refuse();
 const result=Object.create(null);if(header==='')return Object.freeze(result);let previous=-1;
 for(const pair of header.split('; ')){const i=pair.indexOf('=');if(i<1)refuse();const name=pair.slice(0,i),value=pair.slice(i+1),index=names.indexOf(name);if(index<=previous||index<0||!(index<2?gateToken(value):token(value)))refuse();previous=index;result[fields[index]]=value;}
 return Object.freeze(result);
}
const readSession=header=>{const v=parseEdgeCookies(header).session;if(!v)refuse();return v;};
function proof(header,presented,key,csrfKey){const values=parseEdgeCookies(header),value=values[key],csrf=values[csrfKey];if(!value||!token(presented)||!csrf||!safeEqual(csrf,presented))refuse();return Object.freeze({[key==='session'?'bearer':'handle']:value,csrf});}
const sessionProof=(header,presented)=>proof(header,presented,'session','csrf');
const ceremonyProof=(header,presented)=>proof(header,presented,'ceremony','ceremonyCsrf');
const accountProof=(header,presented)=>proof(header,presented,'account','accountCsrf');
// Cookie names, attributes and lifetimes are fixed; caller cannot supply
// browser-selected names, domain, path, mode, flags or arbitrary max-age.
function suffix(field){return '; Path=/'+(['csrf','ceremonyCsrf','accountCsrf'].includes(field)?'':'; HttpOnly')+'; Secure; SameSite=Strict';}
function line(field,value,age){return EDGE_COOKIE[field]+'='+value+'; Max-Age='+age+suffix(field);}
function clear(field){return EDGE_COOKIE[field]+'=; Max-Age=0'+suffix(field);}
function pair(fields,receipt,now,max){const [first,second]=fields,key=first==='session'?'bearer':'handle';if(!exact(receipt,[key,'csrf','expiresAt'])||!token(receipt[key])||!token(receipt.csrf)||safeEqual(receipt[key],receipt.csrf)||!validTime(now)||!(receipt.expiresAt instanceof Date))refuse();const end=receipt.expiresAt.valueOf(),delta=end-now,age=Math.floor(delta/1000);if(!Number.isSafeInteger(end)||delta>max||age<1)refuse();return Object.freeze([line(first,receipt[key],age),line(second,receipt.csrf,age)]);}
const edgeSessionCookies=(receipt,now)=>pair(['session','csrf'],receipt,now,SESSION_TTL_MS);
const edgeCeremonyCookies=(receipt,now)=>pair(['ceremony','ceremonyCsrf'],receipt,now,CEREMONY_TTL_MS);
const edgeAccountCookies=(receipt,now)=>pair(['account','accountCsrf'],receipt,now,CEREMONY_TTL_MS);
const clearSessionCookies=()=>Object.freeze([clear('session'),clear('csrf')]);
const clearCeremonyCookies=()=>Object.freeze([clear('ceremony'),clear('ceremonyCsrf')]);
const clearAccountCookies=()=>Object.freeze([clear('account'),clear('accountCsrf')]);
const clearAllEdgeCookies=()=>Object.freeze(fields.map(clear));
const keyOK=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function originOK(origin){try{const u=new URL(origin);return u.origin===origin&&u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.workers\.dev$/.test(u.hostname);}catch{return false;}}
function createEdgeGate(options){
 if(!exact(options,['origin','accessKey','operatorKey',...(options&&Object.hasOwn(options,'clock')?['clock']:[])]))refuse();
 const {origin,accessKey,operatorKey,clock=Date.now}=options;
 if(!originOK(origin)||!keyOK(accessKey)||!keyOK(operatorKey)||safeEqual(accessKey,operatorKey)||typeof clock!=='function')refuse();
 const keys={access:Buffer.from(accessKey,'hex'),operator:Buffer.from(operatorKey,'hex')};let closed=false;
 function mac(kind,value){return createHmac('sha256',keys[kind]).update('grs:signed-edge-preview:v1:'+origin+':'+kind+':'+value).digest('hex');}
 function issue(kind,provided){const now=clock();if(closed||!validTime(now)||!keyOK(provided)||!timingSafeEqual(keys[kind],Buffer.from(provided,'hex')))refuse();const value=String(now+GATE_TTL_MS)+'.'+randomBytes(16).toString('hex');return line(kind,value+'.'+mac(kind,value),GATE_TTL_MS/1000);}
 function verify(kind,header){try{const now=clock(),v=parseEdgeCookies(header)[kind];if(closed||!validTime(now)||!v)return false;const [expires,nonce,sig]=v.split('.'),end=Number(expires);return end>now&&end-now<=GATE_TTL_MS&&safeEqual(sig,mac(kind,expires+'.'+nonce));}catch{return false;}}
 return Object.freeze({issueAccess:provided=>issue('access',provided),issueOperator:provided=>issue('operator',provided),verifyAccess:header=>verify('access',header),verifyOperator:header=>verify('operator',header),close(){if(!closed){closed=true;Object.values(keys).forEach(k=>k.fill(0));}}});
}
module.exports={EDGE_COOKIE,SESSION_TTL_MS,CEREMONY_TTL_MS,GATE_TTL_MS,parseEdgeCookies,readSession,sessionProof,ceremonyProof,accountProof,edgeSessionCookies,edgeCeremonyCookies,edgeAccountCookies,clearSessionCookies,clearCeremonyCookies,clearAccountCookies,clearAllEdgeCookies,createEdgeGate};
