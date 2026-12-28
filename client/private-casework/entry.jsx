import {useEffect,useState} from 'react';
import {createRoot} from 'react-dom/client';
import CanonicalGrievances from '../src/workflow/canonical/CanonicalGrievances.jsx';
import '../src/workflow/workflow.css';
import '../preview/shell.css';
const id=v=>typeof v==='string'&&/^[a-f0-9]{24}$/.test(v);
const cookie='__Host-grs_real_member_session_csrf=';
function csrf(){const matches=document.cookie.split(';').map(v=>v.trim()).filter(v=>v.startsWith(cookie));const token=matches.length===1?matches[0].slice(cookie.length):'';if(!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(token))throw Error('Access unavailable');return token;}
const request=(path,method,body,signal,protectedRequest=false)=>fetch(path,{method,credentials:'same-origin',cache:'no-store',redirect:'error',signal,headers:{'X-GRS-Pilot':'1',...(protectedRequest?{'X-GRS-CSRF':csrf()}:{}),...(body===undefined?{}:{'Content-Type':'application/json'})},...(body===undefined?{}:{body:JSON.stringify(body)})});
function transport(scope,auth){
 const base='/api/pilot/grievances/'+scope.institutionId+'/'+scope.kind+'/cases',context='/api/pilot/memberships/context/'+scope.institutionId+'/'+scope.kind;
 return async(req,{signal}={})=>{
  const path=req?.path,method=req?.method,tail=typeof path==='string'&&path.startsWith(base)?path.slice(base.length):null;
  const allowed=method==='GET'&&(path===context||tail!==null&&/^(?:\?limit=25(?:&before=[a-f0-9]{24})?|\/[a-f0-9]{24}(?:\/audit)?)$/.test(tail))||method==='POST'&&tail!==null&&/^(?:|\/[a-f0-9]{24}\/transition)$/.test(tail);
  if(!allowed||signal?.aborted||csrf()!==auth)throw Error('Access unavailable');
  const result=await request(path,method,req.body,signal,true);if(signal?.aborted||csrf()!==auth)throw Error('Access unavailable');return result;
 };
}
export function App(){
 const [scope,setScope]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(true),[auth,setAuth]=useState(null);
 useEffect(()=>{const controller=new AbortController();(async()=>{try{const r=await request('/api/pilot/member-session/session','GET',undefined,controller.signal),v=await r.json();if(!r.ok||!id(v.institutionId)||!id(v.identityId)||!['staff-account','student-account'].includes(v.purpose)||v.access!=='active'||!['Student','Triage','Resolver','Supervisor','Auditor'].includes(v.role)||!Number.isFinite(Date.parse(v.expiresAt)))throw Error();if(!controller.signal.aborted){setAuth(csrf());setScope({institutionId:v.institutionId,kind:v.purpose==='student-account'?'student':'staff'});}}catch{if(!controller.signal.aborted)setError('An active, approved school membership and private sign-in are required.');}finally{if(!controller.signal.aborted)setBusy(false);}})();return ()=>controller.abort();},[]);
 return <div className="preview-shell"><main className="preview-main"><header className="preview-header"><div><p className="grs-eyebrow">GRS · Protected casework</p><h1>School grievance workspace</h1><p>Track concerns, resolution and accountability.</p></div><nav><a href="/member-sign-in">Return to account</a></nav></header>{busy&&<p role="status">Checking your school session…</p>}{error&&<p className="grs-error" role="alert">{error}</p>}{scope&&auth&&<CanonicalGrievances institutionId={scope.institutionId} kind={scope.kind} transport={transport(scope,auth)}/>}</main></div>;
}
const root=createRoot(document.getElementById('root'));root.render(<App/>);window.addEventListener('pagehide',()=>root.unmount());window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
