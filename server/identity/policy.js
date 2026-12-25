const {PolicyError}=require('../workflow/policy');
const fail=code=>{throw new PolicyError(code);};
const id=v=>typeof v==='string'&&/^[a-f0-9]{24}$/.test(v);
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
function normalizeStaffEmail(value){
 if(typeof value!=='string'||value.length>254)return null;
 const email=value.trim().toLowerCase();const parts=email.split('@');if(parts.length!==2)return null;
 const [local,domain]=parts;if(!/^[a-z0-9][a-z0-9._+\-]{0,63}$/.test(local)||local.endsWith('.')||local.includes('..')||domain.length>189||!domain.includes('.')||!domain.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))return null;
 return email;
}
const strongPassword=v=>typeof v==='string'&&v.length>=16&&Buffer.byteLength(v,'utf8')<=72&&!/^\s+$/.test(v)&&!/\u0000/.test(v);
const safeName=v=>typeof v==='string'&&v.trim().length>0&&v.length<=100&&!/[\u0000-\u001f\u007f]/u.test(v);
const code=v=>typeof v==='string'&&/^[A-Z0-9][A-Z0-9-]{1,31}$/.test(v);
const syntheticKey=k=>typeof k==='string'&&normalizeStaffEmail(k)===k&&k.endsWith('.invalid');
const managedFilter={loginKey:{$type:'string',$regex:/\.invalid$/}};
module.exports={fail,id,exact,normalizeStaffEmail,strongPassword,safeName,code,syntheticKey,managedFilter};
