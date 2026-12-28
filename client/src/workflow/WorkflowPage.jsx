import {lazy,Suspense,useCallback,useEffect,useRef,useState} from 'react';
import {useNavigate} from 'react-router-dom';
import Workspace from './Workspace';
import {canShowTransitionReceipt} from './presentation';
import {apiFetch,getIdentity,signOut} from '../lib/session';
import {effectiveTheme,readTheme,saveTheme} from './accountPreferences';
const InstitutionPanel=lazy(()=>import('./InstitutionPanel'));
const AccountSettings=lazy(()=>import('./AccountSettings'));

const errorMessages={FORBIDDEN:'This action is no longer permitted for your verified membership.',NOT_FOUND:'The case is no longer available in your scope.',CONFLICT:'The case changed since you opened it. Refresh and review the latest state.',INVALID_ASSIGNEE:'Choose an active verified officer in this institution.',EVIDENCE_LIMIT:'This case already has five evidence files.',INVALID_INPUT:'Please review the required fields.',INVALID_TRANSITION:'The case state changed or this action is not available.',WORKFLOW_UNAVAILABLE:'The workflow database is unavailable. No change is confirmed.',WORKFLOW_DISABLED:'The isolated workflow pilot is not enabled.'};
async function request(path,options){
 const response=await apiFetch(path,options);
 const data=await response.json().catch(()=>null);
 if(!response.ok){const problem=new Error(errorMessages[data?.error]||(response.status===401?'Your session has expired. Sign in again.':'The request could not be confirmed.'));problem.status=response.status;throw problem;}
 if(!data||typeof data!=='object')throw Error('The API returned an invalid response.');
 return data;
}
const emptyFilters=()=>({q:'',state:'',priority:'',department:''});
const json=body=>({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
export default function WorkflowPage(){
 const navigate=useNavigate(),identity=getIdentity();
 const [contexts,setContexts]=useState([]),[scope,setScope]=useState(''),[rows,setRows]=useState([]),[detail,setDetail]=useState(null),[resolvers,setResolvers]=useState([]),[nextCursor,setNextCursor]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(true),[busy,setBusy]=useState(false);
 const [filters,setFilters]=useState(emptyFilters),[departments,setDepartments]=useState([]),[departmentCursor,setDepartmentCursor]=useState(null),[departmentContext,setDepartmentContext]=useState(null);
 const current=contexts.find(c=>c.institutionId===scope),role=current?.role;
 const [settingsOpen,setSettingsOpen]=useState(false),[settingsBusy,setSettingsBusy]=useState(false);
 const [themePreference,setThemePreference]=useState(()=>{try{return readTheme(window.localStorage);}catch{return 'system';}});
 const [prefersDark,setPrefersDark]=useState(()=>window.matchMedia?.('(prefers-color-scheme: dark)').matches??false);
 useEffect(()=>{const query=window.matchMedia?.('(prefers-color-scheme: dark)');if(!query)return;const change=event=>setPrefersDark(event.matches);query.addEventListener('change',change);return()=>query.removeEventListener('change',change);},[]);
 const changeTheme=value=>{setThemePreference(value);try{saveTheme(window.localStorage,value);}catch{/* Device storage can be unavailable. */}};
 const [pageNumber,setPageNumber]=useState(1),cursorTrail=useRef([null]);
 const resetPages=useCallback(()=>{cursorTrail.current=[null];setPageNumber(1);},[]);
 const abort=useRef(null),detailAbort=useRef(null);
 const base=scope?'/api/v2/institutions/'+encodeURIComponent(scope):'';
 const clear=useCallback(()=>{abort.current?.abort();detailAbort.current?.abort();setRows([]);setDetail(null);setResolvers([]);setNextCursor(null);setDepartments([]);setDepartmentCursor(null);setDepartmentContext(null);resetPages();},[resetPages]);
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
   const query=new URLSearchParams({limit:'20'});if(cursor)query.set('before',cursor);for(const [k,v] of Object.entries(filters))if(v&&(role!=='Auditor'||k==='state'))query.set(k,v);
   const endpoint=base+(role==='Auditor'?'/audit':'/cases')+'?'+query.toString();
   const [data,staff,units]=await Promise.all([request(endpoint,{signal:c.signal}),['Triage','Supervisor'].includes(role)?request(base+'/resolvers',{signal:c.signal}):Promise.resolve({items:[]}),role!=='Auditor'?request(base+'/departments?limit=50',{signal:c.signal}):Promise.resolve({items:[]})]);
   if(c.signal.aborted)return;setRows(Array.isArray(data.items)?data.items:[]);setNextCursor(data.nextCursor||null);setResolvers(Array.isArray(staff.items)?staff.items:[]);setDepartments(old=>{const list=Array.isArray(units.items)?units.items:[];const selected=old.find(d=>d.id===filters.department);return selected&&!list.some(d=>d.id===selected.id)?[selected,...list]:list;});setDepartmentCursor(units.nextCursor||null);setDepartmentContext(verified.department||null);
  }catch(e){if(!c.signal.aborted){setRows([]);setDetail(null);setResolvers([]);setDepartments([]);setDepartmentCursor(null);setDepartmentContext(null);setError(e.message);}}
  finally{if(!c.signal.aborted)setLoading(false);}
 },[base,role,clear,loadContexts,filters]);
 useEffect(()=>{if(role)load();return()=>{abort.current?.abort();detailAbort.current?.abort();};},[role,load]);
 const select=async id=>{
  detailAbort.current?.abort();const c=new AbortController();detailAbort.current=c;setDetail(null);setError('');
  try{const data=await request(base+(role==='Auditor'?'/audit/':'/cases/')+encodeURIComponent(id),{signal:c.signal});if(!c.signal.aborted)setDetail(data);}
  catch(e){if(!c.signal.aborted)setError(e.message);}
 };
 const mutate=async(run,showDetail=true)=>{
  setBusy(true);setError('');
  try{const receipt=await run();setDetail(showDetail&&canShowTransitionReceipt(role,receipt)?receipt:null);resetPages();await load();return true;}
  catch(e){setError(e.message);if(e.status===403||e.status===404||e.status===401)setDetail(null);return false;}
  finally{setBusy(false);}
 };
 return <Workspace key={scope+':'+role} theme={effectiveTheme(themePreference,prefersDark)} settingsOpen={settingsOpen} onSettingsOpen={setSettingsOpen} settingsBusy={settingsBusy} accountPanel={settingsOpen?<Suspense fallback={<p role="status" className="grs-placeholder">Loading account settings…</p>}><AccountSettings identity={identity} role={role} themePreference={themePreference} onThemeChange={changeTheme} onBusyChange={setSettingsBusy}/></Suspense>:null} serverFilters={filters} departments={departments} departmentContext={departmentContext} departmentCursor={departmentCursor} onMoreDepartments={async()=>{const c=abort.current;if(!c||c.signal.aborted||!departmentCursor)return;try{const r=await request(base+'/departments?limit=50&before='+encodeURIComponent(departmentCursor),{signal:c.signal});if(!c.signal.aborted){setDepartments(old=>[...old,...r.items.filter(x=>!old.some(y=>y.id===x.id))]);setDepartmentCursor(r.nextCursor||null);}}catch(e){if(!c.signal.aborted)setError(e.message);}}} onApplyFilters={values=>{detailAbort.current?.abort();setDetail(null);resetPages();setFilters(values);}} adminPanel={role==='InstitutionAdmin'&&!loading&&!error?<Suspense fallback={<p role="status" className="grs-placeholder">Loading institution administration…</p>}><InstitutionPanel key={scope} scope={scope}/></Suspense>:null} identity={identity} contexts={contexts.map(c=>({id:c.institutionId,name:c.name}))} scope={scope} role={role} rows={rows} detail={detail} resolvers={resolvers} error={error} loading={loading} busy={busy} nextCursor={nextCursor}
  onScope={value=>{clear();setFilters(emptyFilters());resetPages();setScope(value);setError('');setLoading(true);}} pageNumber={pageNumber} onRefresh={()=>{detailAbort.current?.abort();setDetail(null);resetPages();if(role)load();else loadContexts();}} onNext={()=>{if(!nextCursor)return;detailAbort.current?.abort();setDetail(null);cursorTrail.current.push(nextCursor);setPageNumber(cursorTrail.current.length);load(nextCursor);}} onPrevious={()=>{if(cursorTrail.current.length<=1)return;detailAbort.current?.abort();setDetail(null);cursorTrail.current.pop();setPageNumber(cursorTrail.current.length);load(cursorTrail.current.at(-1));}} onSelect={select}
  onEvidenceUpload={(id,expectedRevision,body)=>mutate(()=>request(base+'/cases/'+encodeURIComponent(id)+'/evidence',json({...body,expectedRevision})))}
  onCreate={body=>mutate(()=>request(base+'/cases',json(body)))} onTransition={(id,expectedRevision,action,input)=>mutate(()=>request(base+'/cases/'+encodeURIComponent(id)+'/transitions',json({action,expectedRevision,input})))}
  onSignOut={async()=>{setBusy(true);try{await signOut(identity?.role,identity?.id);clear();navigate('/',{replace:true});}catch(e){setError(e.message);}finally{setBusy(false);}}}/>;
}
