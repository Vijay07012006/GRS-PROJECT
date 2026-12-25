// Only display identity is held in memory. The credential is a server-issued
// HttpOnly cookie. The server is authoritative for every protected action.
let identity=null;
export const getIdentity=()=>identity;
export const setIdentity=value=>{identity=value;};
export const clearIdentity=()=>{identity=null;};
export function apiFetch(url,options={}){
 if(typeof url!=='string'||!/^\/api(?:\/|$)/.test(url))throw Error('Only first-party API paths are allowed');
 return fetch(url,{...options,credentials:'same-origin',redirect:'error',cache:'no-store'});
}
export async function signOut(role,id){
 const path=role==='Admin'?'/api/admin/logout':'/api/student/logout';
 const response=await apiFetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(role==='Admin'?{}:{userId:id})});
 if(!response.ok&&response.status!==401)throw Error('Server did not confirm sign-out');
 clearIdentity();
}
