import {useCallback,useEffect,useRef,useState} from 'react';
import {apiFetch} from '../lib/session';
import GovernancePanel from './GovernancePanel';
import SlaPolicyPanel from './SlaPolicyPanel';
import EmailDeliveryTest from './EmailDeliveryTest';

const labels={campus:'Campus',department:'Department'};
const errors={FORBIDDEN:'Your institution permission changed.',INVALID_INPUT:'Check the required fields and code format.',INVALID_PARENT:'Choose an active campus from this institution.',ACTIVE_DEPARTMENTS:'Archive active departments before archiving their campus.',ACTIVE_ENROLLMENTS:'Active student enrollments must be resolved before archiving this department.',CONFLICT:'The record or code already exists, or changed. Refresh and review.',NOT_FOUND:'This unit is no longer available in your institution.'};
async function request(path,options){
 const res=await apiFetch(path,options),data=await res.json().catch(()=>null);
 if(!res.ok||!data)throw Error(errors[data?.error]||(res.status===401?'Session expired. Sign in again.':'Request not confirmed. Refresh before retrying.'));
 return data;
}
function post(body){return {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};}
export default function InstitutionPanel({scope}){
 const base='/api/v2/institutions/'+encodeURIComponent(scope)+'/administration';
 const [page,setPage]=useState('units'),[pages,setPages]=useState({units:[],memberships:[],events:[]}),[cursors,setCursors]=useState({}),[error,setError]=useState(''),[notice,setNotice]=useState(''),[loading,setLoading]=useState(true),[busy,setBusy]=useState(false);
 const [kind,setKind]=useState('campus'),[code,setCode]=useState(''),[name,setName]=useState(''),[parent,setParent]=useState(''),[selected,setSelected]=useState(null),[rename,setRename]=useState(''),[archive,setArchive]=useState(false);
 const abort=useRef(null),writeAbort=useRef(null),refresh=useCallback(async(target='units',cursor=null)=>{
  abort.current?.abort();const c=new AbortController();abort.current=c;setLoading(true);setError('');
  try{const data=await request(base+'/'+target+'?limit=50'+(cursor?'&before='+encodeURIComponent(cursor):''),{signal:c.signal});if(c.signal.aborted)return;setPages(old=>({...old,[target]:cursor?[...old[target],...data.items]:data.items}));setCursors(old=>({...old,[target]:data.nextCursor||null}));}
  catch(e){if(!c.signal.aborted){setPages(old=>({...old,[target]:[]}));setCursors(old=>({...old,[target]:null}));setError(e.message);}}
  finally{if(!c.signal.aborted)setLoading(false);}
 },[base]);
 useEffect(()=>{refresh('units');return()=>{abort.current?.abort();writeAbort.current?.abort();};},[refresh]);
 const mutate=async(path,body)=>{
  if(busy)return false;writeAbort.current?.abort();const c=new AbortController();writeAbort.current=c;setBusy(true);setNotice('');setError('');
  try{await request(base+path,{...post(body),signal:c.signal});if(c.signal.aborted)return false;setNotice('Change saved by the server.');setSelected(null);setArchive(false);await refresh('units');return !c.signal.aborted;}
  catch(e){if(!c.signal.aborted){setError(e.message);setSelected(null);setArchive(false);}return false;}
  finally{if(!c.signal.aborted)setBusy(false);}
 };
 const switchPage=t=>{setPage(t);setSelected(null);setArchive(false);setNotice('');setError('');if(t==='sla'){abort.current?.abort();setLoading(false);}else refresh(t);};
 const units=pages.units,campuses=units.filter(u=>u.kind==='campus'&&u.active),rows=pages[page]||[];
 return <section className="grs-admin" aria-label="Institution administration">
  <div className="grs-section-header"><div><p className="grs-eyebrow">TENANT CONTROL PLANE</p><h2>Institution administration</h2><p>Maintain the institution structure and inspect scoped membership metadata. Grievance narratives stay private.</p></div>{page!=='sla'&&<button className="grs-secondary" disabled={busy||loading} onClick={()=>{setSelected(null);setArchive(false);refresh(page);}}>Refresh</button>}</div>
  <nav className="grs-admin-tabs" aria-label="Administration views">{[['units','Campus & departments'],['memberships','Staff memberships'],['events','Change history'],['sla','SLA policy']].map(([id,label])=><button key={id} type="button" className={page===id?'grs-primary':'grs-secondary'} aria-pressed={id===page} disabled={busy} onClick={()=>switchPage(id)}>{label}</button>)}</nav>
  {error&&<div role="alert" className="grs-error"><strong>Action not confirmed</strong><p>{error}</p></div>}{notice&&<p className="grs-banner" role="status">{notice}</p>}
  {loading?<p role="status" className="grs-placeholder">Loading institution data…</p>:null}
  {page==='units'&&<div className="grs-content grs-admin-grid">
   <div className="grs-card"><h3>Institution structure</h3><p className="grs-admin-hint">{units.length} loaded units · Codes are permanent and institution-scoped.</p>
    {!units.length&&!loading&&<p className="grs-placeholder">No campus or department records yet.</p>}
    <div className="grs-list">{units.map(u=><button key={u.id} className={'grs-row '+(selected?.id===u.id?'selected':'')} type="button" disabled={busy||loading||!u.active} onClick={()=>{setSelected(u);setRename(u.name);setArchive(false);}}><div><small>{labels[u.kind]} · {u.code} · Rev {u.revision}</small><strong>{u.name}</strong>{u.parentCampusId&&<span>{units.find(c=>c.id===u.parentCampusId)?.name||'Parent campus'}</span>}</div><span className={'grs-state '+(u.active?'is-success':'')}>{u.active?'Active':'Archived'}</span></button>)}</div>
    {cursors.units&&<button className="grs-secondary grs-next" disabled={loading||busy} onClick={()=>refresh('units',cursors.units)}>Load more units</button>}
   </div>
   <div className="grs-card">{selected?<><form className="grs-form" onSubmit={async e=>{e.preventDefault();await mutate('/units/'+encodeURIComponent(selected.id)+'/changes',{action:'rename',expectedRevision:selected.revision,name:rename.trim()});}}><h3>Edit {labels[selected.kind].toLowerCase()}</h3><p className="grs-admin-hint">{selected.code} · Rev {selected.revision}</p><label>Name<input required maxLength={100} value={rename} onChange={e=>setRename(e.target.value)}/></label><div className="grs-buttons"><button className="grs-primary" disabled={busy||loading||!rename.trim()||rename.trim()===selected.name}>Save name</button><button type="button" className="grs-secondary" disabled={busy} onClick={()=>{setSelected(null);setArchive(false);}}>Cancel</button></div></form><hr/><div className="grs-muted-box"><strong>Archive unit</strong><p>Archiving keeps the history and stable code. Active departments and verified student enrollments must be resolved before archival.</p>{archive?<div className="grs-buttons"><button type="button" className="grs-secondary" disabled={busy} onClick={()=>setArchive(false)}>Keep active</button><button type="button" className="grs-primary" disabled={busy||loading} onClick={()=>mutate('/units/'+encodeURIComponent(selected.id)+'/changes',{action:'archive',expectedRevision:selected.revision})}>Confirm archive</button></div>:<button type="button" className="grs-secondary" disabled={busy||loading} onClick={()=>setArchive(true)}>Archive…</button>}</div></>:<form className="grs-form" onSubmit={async e=>{e.preventDefault();if(await mutate('/units',{kind,code:code.trim().toUpperCase(),name:name.trim(),parentCampusId:kind==='campus'?null:parent})){setCode('');setName('');setParent('');}}}><h3>Add a new unit</h3><label>Unit type<select value={kind} onChange={e=>{setKind(e.target.value);setParent('');}}><option value="campus">Campus</option><option value="department">Department</option></select></label>{kind==='department'&&<label>Parent campus<select required value={parent} onChange={e=>setParent(e.target.value)}><option value="">Choose active campus</option>{campuses.map(c=><option key={c.id} value={c.id}>{c.name} ({c.code})</option>)}</select><small>Load more units to find additional campuses.</small></label>}<label>Permanent code<input required minLength={2} maxLength={32} pattern="[A-Z0-9][A-Z0-9-]{1,31}" value={code} onChange={e=>setCode(e.target.value.toUpperCase())} placeholder="NORTH-CAMPUS"/></label><label>Display name<input required maxLength={100} value={name} onChange={e=>setName(e.target.value)} placeholder="North Campus"/></label><button className="grs-primary" disabled={busy||loading||!name.trim()||!/^[A-Z0-9][A-Z0-9-]{1,31}$/.test(code)||kind==='department'&&!parent}>{busy?'Saving…':'Create unit'}</button></form>}</div>
  </div>}
  {page!=='units'&&page!=='sla'&&<div className="grs-card"><h3>{page==='memberships'?'Verified staff membership records':'Redacted administration events'}</h3><p className="grs-admin-hint">{page==='memberships'?'Read-only directory. No account emails, credentials, or role changes are exposed.':'Only event type, unit reference, revision and time are displayed.'}</p>{!rows.length&&!loading?<p className="grs-placeholder">No records available.</p>:<div className="grs-list">{rows.map(row=><div key={row.id} className="grs-row grs-admin-record"><div><small>{page==='memberships'?'Account · '+row.accountId.slice(-8).toUpperCase():'Unit · '+row.unitId.slice(-8).toUpperCase()}</small><strong>{page==='memberships'?row.role:row.kind}</strong><span>{page==='memberships'?(row.verifiedAt?'Membership verified':'Pending verification'):'Revision '+row.revision+' · '+new Date(row.at).toLocaleString()}</span></div>{page==='memberships'&&<span className={'grs-state '+(row.active?'is-success':'')}>{row.active?'Active':'Inactive'}</span>}</div>)}</div>}{cursors[page]&&<button className="grs-secondary grs-next" disabled={loading||busy} onClick={()=>refresh(page,cursors[page])}>Load more records</button>}</div>}
  {page==='sla'&&<SlaPolicyPanel key={scope} scope={scope}/>}
  {page==='memberships'&&<EmailDeliveryTest key={scope+':email-test'} scope={scope}/>}
  {page==='memberships'&&<GovernancePanel key={scope} scope={scope} memberships={pages.memberships} onRefreshMembers={()=>refresh('memberships')}/>}
 </section>;
}
