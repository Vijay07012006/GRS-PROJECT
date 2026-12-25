const production=()=>process.env.NODE_ENV==='production';
const cookieName=()=>production()?'__Host-grs_session':'grs_dev_session';
const options=()=>({httpOnly:true,secure:production(),sameSite:'strict',path:'/'});
const maxAge=role=>role==='Admin'?30*60*1000:60*60*1000;
function setSessionCookie(res,token,role){res.cookie(cookieName(),token,{...options(),maxAge:maxAge(role)});}
function clearSessionCookie(res){res.clearCookie(cookieName(),options());}
function readSessionCookie(req){
 // Reject legacy bearer headers and ambiguous duplicate or alternate session cookies.
 if(req.get('authorization')!==undefined)return null;
 const raw=req.get('cookie');
 if(typeof raw!=='string'||raw.length>8192)return null;
 const entries=raw.split(';').map(x=>x.trim()).filter(x=>x.startsWith('__Host-grs_session=')||x.startsWith('grs_dev_session='));
 if(entries.length!==1||!entries[0].startsWith(cookieName()+'='))return null;
 const value=entries[0].slice(cookieName().length+1);
 return value.length<=4096&&/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value)?value:null;
}
module.exports={setSessionCookie,clearSessionCookie,readSessionCookie,cookieName,maxAge};
