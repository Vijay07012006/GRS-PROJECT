import {useCallback,useEffect,useRef,useState} from 'react';
import {useNavigate} from 'react-router-dom';
import Workspace from './Workspace';
import InstitutionPanel from './InstitutionPanel';
import {canShowTransitionReceipt} from './presentation';
import {apiFetch,getIdentity,signOut} from '../lib/session';

const errorMessages={FORBIDDEN:'This action is no longer permitted for your verified membership.',NOT_FOUND:'The case is no longer available in your scope.',CONFLICT:'The case changed since you opened it. Refresh and review the latest state.',INVALID_ASSIGNEE:'Choose an active verified officer in this institution.',INVALID_INPUT:'Please review the required fields.',INVALID_TRANSITION:'The case state changed or this action is not available.',WORKFLOW_UNAVAILABLE:'The workflow database is unavailable. No change is confirmed.',WORKFLOW_DISABLED:'The isolated workflow pilot is not enabled.'};
async function request(path,options){
 const response=await apiFetch(path,options);
 const data=await response.json().catch(()=>null);
 if(!response.ok){const problem=new Error(errorMessages[data?.error]||(response.status===401?'Your session has expired. Sign in again.':'The request could not be confirmed.'));problem.status=response.status;throw problem;}
 if(!data||typeof data!=='object')throw Error('The API returned an invalid response.');
 return data;
}
const json=body=>({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
export default function WorkflowPage(){
 const navigate=useNavigate(),identity=getIdentity();
 const [contexts,setContexts]=useState([]),[scope,setScope]=useState(''),[rows,setRows]=useState([]),[detail,setDetail]=useState(null),[resolvers,setResolvers]=useState([]),[nextCursor,setNextCursor]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(true),[busy,setBusy]=useState(false);
 const current=contexts.find(c=>c.institutionId===scope),role=current?.role;
 const abort=useRef(null),detailAbort=useRef(null);
 const base=scope?'/api/v2/institutions/'+encodeURIComponent(scope):'';
 const clear=useCallback(()=>{abort.current?.abort();detailAbort.current?.abort();setRows([]);setDetail(null);setResolvers([]);setNextCursor(null);},[]);
 const loadContexts=useCallback(async(signal)=>{
  setLoading(true);setError('');
  try{const data=await request('/api/v2/context',{signal});if(signal?.aborted)return;const values=Array.isArray(data.items)?data.items:[];setContexts(values);setScope(old=>values.some(c=>c.institutionId===old)?old:values[0]?.institutionId||'');}
  catch(e){if(!signal?.aborted){clear();setContexts([]);setScope('');setError(e.message);}}finally{if(!signal?.aborted)setLoading(false);}
 },[clear]);
 useEffect(()=>{const c=new AbortController();loadContexts(c.signal);return()=>c.abort();},[loadContexts]);
 const load=useCallback(async(cursor=null)=>{
  if(!base||!role)return;
  abort.current?.abort();const c=new AbortController();abort.current=c;
  setRows([]);setNextCursor(null);setLoading(true);setError('');
  try{
   const verified=await request(base+'/context',{signal:c.signal});
   if(verified.role!==role){clear();await loadContexts();return;}
   if(role==='InstitutionAdmin')return;
   const endpoint=base+(role==='Auditor'?'/audit':'/cases')+'?limit=20'+(cursor?'&before='+encodeURIComponent(cursor):'');
   const [data,staff]=await Promise.all([request(endpoint,{signal:c.signal}),['Triage','Supervisor'].includes(role)?request(base+'/resolvers',{signal:c.signal}):Promise.resolve({items:[]})]);
   if(c.signal.aborted)return;setRows(Array.isArray(data.items)?data.items:[]);setNextCursor(data.nextCursor||null);setResolvers(Array.isArray(staff.items)?staff.items:[]);
  }catch(e){if(!c.signal.aborted){setRows([]);setDetail(null);setResolvers([]);setError(e.message);}}
  finally{if(!c.signal.aborted)setLoading(false);}
 },[base,role,clear,loadContexts]);
 useEffect(()=>{if(role)load();return()=>{abort.current?.abort();detailAbort.current?.abort();};},[role,load]);
 const select=async id=>{
  detailAbort.current?.abort();const c=new AbortController();detailAbort.current=c;setDetail(null);setError('');
  try{const data=await request(base+(role==='Auditor'?'/audit/':'/cases/')+encodeURIComponent(id),{signal:c.signal});if(!c.signal.aborted)setDetail(data);}
  catch(e){if(!c.signal.aborted)setError(e.message);}
 };
 const mutate=async(run,showDetail=true)=>{
  setBusy(true);setError('');
  try{const receipt=await run();setDetail(showDetail&&canShowTransitionReceipt(role,receipt)?receipt:null);await load();return true;}
  catch(e){setError(e.message);if(e.status===403||e.status===404||e.status===401)setDetail(null);return false;}
  finally{setBusy(false);}
 };
 return <Workspace adminPanel={role==='InstitutionAdmin'&&!loading&&!error?<InstitutionPanel key={scope} scope={scope}/>:null} identity={identity} contexts={contexts.map(c=>({id:c.institutionId,name:c.name}))} scope={scope} role={role} rows={rows} detail={detail} resolvers={resolvers} error={error} loading={loading} busy={busy} nextCursor={nextCursor}
  onScope={value=>{clear();setScope(value);setError('');setLoading(true);}} onRefresh={()=>{setDetail(null);if(role)load();else loadContexts();}} onNext={()=>{setDetail(null);load(nextCursor);}} onSelect={select}
  onCreate={body=>mutate(()=>request(base+'/cases',json(body)))} onTransition={(id,expectedRevision,action,input)=>mutate(()=>request(base+'/cases/'+encodeURIComponent(id)+'/transitions',json({action,expectedRevision,input})))}
  onSignOut={async()=>{setBusy(true);try{await signOut(identity?.role,identity?.id);clear();navigate('/',{replace:true});}catch(e){setError(e.message);}finally{setBusy(false);}}}/>;
}
