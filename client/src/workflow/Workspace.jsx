import EvidencePanel from './EvidencePanel';
import {lazy,Suspense,useEffect,useRef,useState} from 'react';
import {Link} from 'react-router-dom';
import {availableActions,categories,caseRef,dateLabel,dateTimeLabel,labelState,roleDescriptions,roleLabels,pageMetrics,queueTitles,slaLabels} from './presentation';
import './workflow.css';
const standaloneDemo=import.meta.env.MODE==='grs-static-demo';
const ReportingPanel=standaloneDemo?null:lazy(()=>import('./ReportingPanel'));

function StateBadge({state}){return <span className={'grs-state '+(state==='resolved'?'is-success':state==='rejected'?'is-danger':state==='awaiting_student'?'is-warning':'')}>{labelState(state)}</span>;}
function NewCase({onCreate,busy,departmentContext}){
 const [title,setTitle]=useState(''),[description,setDescription]=useState(''),[category,setCategory]=useState('technology');
 return <form className="grs-form" onSubmit={async e=>{e.preventDefault();if(await onCreate({title:title.trim(),description:description.trim(),category})){setTitle('');setDescription('');}}}>
  <div className="grs-card-header"><div><p className="grs-eyebrow">NEW REQUEST</p><h2>Submit a grievance</h2></div><span className="grs-badge">Private by default</span></div>
  {departmentContext&&<div className="grs-muted-box"><strong>Verified filing department</strong><p>{departmentContext.name} ({departmentContext.code})</p><small>Derived from your verified enrollment; not editable.</small></div>}
  <label>Subject<input required maxLength={160} value={title} onChange={e=>setTitle(e.target.value)} placeholder="Briefly describe the issue"/></label>
  <label>Category<select value={category} onChange={e=>setCategory(e.target.value)}>{categories.map(c=><option key={c} value={c}>{c[0].toUpperCase()+c.slice(1)}</option>)}</select></label>
  <label>Details<textarea required maxLength={5000} rows={5} value={description} onChange={e=>setDescription(e.target.value)} placeholder="Explain what happened, where and what you need."/><small>Do not include passwords, payment data or unnecessary personal details.</small></label>
  <button className="grs-primary" disabled={busy||!title.trim()||!description.trim()}>{busy?'Submitting…':'Submit case'}</button>
 </form>;
}
function TransitionForm({detail,role,resolvers,onTransition,busy}){
 const options=availableActions(role,detail.state,detail);
 const [chosen,setChosen]=useState(''),[priority,setPriority]=useState('normal'),[assignee,setAssignee]=useState(''),[note,setNote]=useState(''),[rating,setRating]=useState(5);
 const current=options.find(x=>x.id===chosen);
 if(!options.length)return <div className="grs-muted-box">No action is currently available for your role and this case state.</div>;
 return <form className="grs-form grs-action" onSubmit={async e=>{e.preventDefault();if(!current)return;const input={};if(current.fields.includes('priority'))input.priority=priority;if(current.fields.includes('assigneeId'))input.assigneeId=assignee;if(current.fields.includes('note'))input.note=note.trim();if(current.fields.includes('rating'))input.rating=Number(rating);if(await onTransition(detail.id,detail.revision,chosen,input)){setChosen('');setNote('');}}}>
  <h3>Next action</h3><label>Choose a permitted action<select required value={chosen} onChange={e=>setChosen(e.target.value)}><option value="">Select action</option>{options.map(o=><option key={o.id} value={o.id}>{o.label}</option>)}</select></label>
  {current?.fields.includes('priority')&&<label>Priority<select value={priority} onChange={e=>setPriority(e.target.value)}>{['low','normal','high','urgent'].map(p=><option key={p}>{p}</option>)}</select></label>}
  {current?.fields.includes('assigneeId')&&<label>Verified resolution officer<select required value={assignee} onChange={e=>setAssignee(e.target.value)}><option value="">Select officer</option>{resolvers.map(x=><option key={x.id} value={x.id}>{x.label}</option>)}</select></label>}
  {current?.fields.includes('rating')&&<label>Resolution rating<select value={rating} onChange={e=>setRating(Number(e.target.value))}>{[1,2,3,4,5].map(n=><option key={n} value={n}>{n} / 5</option>)}</select></label>}
  {current?.fields.includes('note')&&<label>{chosen==='submit_feedback'?'Optional feedback':'Case-visible note'}<textarea required={chosen!=='submit_feedback'} maxLength={2000} rows={3} value={note} onChange={e=>setNote(e.target.value)} placeholder="Record the reason or next step."/></label>}
  <button className="grs-primary" disabled={busy||!current||current.fields.includes('assigneeId')&&!assignee||current.fields.includes('note')&&chosen!=='submit_feedback'&&!note.trim()}>{busy?'Working…':'Confirm action'}</button>
 </form>;
}
function Timeline({events,audit}){
 return <ol className="grs-timeline" aria-label="Case events, newest first">{[...(events||[])].reverse().map((e,i)=><li key={e.revision??i}><span className="grs-timeline-dot"/><div><strong>{String(e.kind).replaceAll('_',' ')}</strong><p>{roleLabels[e.actorRole]||'Authorized actor'} · {dateLabel(e.at)} · revision {e.revision}</p>{!audit&&e.note&&<p className="grs-note">{e.note}</p>}</div></li>)}</ol>;
}
export default function Workspace({demo=false,publicOnly=false,identity,contexts,scope,onScope,role,rows=[],detail,error,loading,busy,resolvers=[],nextCursor,onNext,onPrevious,pageNumber=1,onRefresh,onSelect,onCreate,onTransition,onSignOut,onDemoReset,adminPanel,serverFilters,departments=[],departmentContext,departmentCursor,onMoreDepartments,onApplyFilters,onEvidenceUpload}){
 const [reportOpen,setReportOpen]=useState(false);
 const [search,setSearch]=useState(''),[status,setStatus]=useState('all'),[creating,setCreating]=useState(false),[priority,setPriority]=useState(''),[department,setDepartment]=useState('');
 const legalRole=Object.hasOwn(roleLabels,role)?role:null;
 const audit=role==='Auditor';
 const filtered=serverFilters?rows:rows.filter(row=>(status==='all'||row.state===status)&&(!search.trim()||((row.title||caseRef(row.id))+' '+caseRef(row.id)).toLowerCase().includes(search.trim().toLowerCase())));
 const metrics=pageMetrics(role,filtered),detailHeading=useRef(null),registerHeading=useRef(null),selectedByUser=useRef(false);
 useEffect(()=>{if(detail?.id&&selectedByUser.current){selectedByUser.current=false;detailHeading.current?.focus();detailHeading.current?.scrollIntoView({block:'nearest'});}},[detail?.id]);
 const openCase=id=>{selectedByUser.current=true;if(detail?.id===id){selectedByUser.current=false;detailHeading.current?.focus();detailHeading.current?.scrollIntoView({block:'nearest'});}else onSelect(id);};
 return <main className="grs-workspace"><a className="grs-skip" href="#grs-queue" onClick={e=>{e.preventDefault();const target=document.getElementById('grs-queue');target?.focus();target?.scrollIntoView({block:'start'});}}>Skip to case workspace</a>
  <aside className="grs-sidebar">
   <Link to="/" className="grs-brand"><span className="grs-mark">G</span><span>GRS <small>Case operations</small></span></Link>
   <p className="grs-sidebar-caption">WORKSPACE</p>
   <label className="grs-scope-label">{demo?'Explore a role':'Verified institution'}
    <select value={scope||''} onChange={e=>{setSearch('');setStatus('all');setPriority('');setDepartment('');setCreating(false);onScope(e.target.value);}} disabled={busy||loading}>
     {!contexts.length&&<option value="">No assigned institution</option>}
     {contexts.map(c=><option key={c.id} value={c.id}>{c.name}</option>)}
    </select></label>
   <div className="grs-nav-active"><span className="grs-nav-icon">▦</span>{audit?'Audit review':role==='InstitutionAdmin'?'Institution settings':'Case overview'}</div>
   <div className="grs-side-info"><span className="grs-side-dot"/><div><strong>{demo?'Fictional sandbox':'Authenticated pilot'}</strong><p>{demo?'No server or live records':'Membership checked by server'}</p></div></div>
   <div className="grs-side-bottom">{!publicOnly&&<Link to={demo?'/workflow':'/demo'}>{demo?'Open protected pilot ↗':'Explore public demo ↗'}</Link>}{!demo&&identity?.role==='Admin'&&<Link to="/accept-invitation">Accept invitation ↗</Link>}{demo?<button onClick={onDemoReset}>Reset fictional data</button>:<button onClick={onSignOut} disabled={busy}>Sign out</button>}</div>
  </aside>
  <section className="grs-main">
   <header className="grs-top"><div><p className="grs-eyebrow">{demo?'INTERACTIVE PORTFOLIO DEMO':'INSTITUTION OPERATIONS'}</p><h1 id="grs-queue" tabIndex={-1}>{audit?'Audit & accountability':role==='InstitutionAdmin'?'Institution settings':'Grievance operations'}</h1><p>{legalRole?roleLabels[role]:'No verified role'}{legalRole?' · '+roleDescriptions[role]:''}</p></div><span className="grs-top-badge">{demo?'SYNTHETIC DATA':'PRIVATE PILOT'}</span></header>
   {demo&&<div className="grs-banner">This experience uses fictional records and simulated transitions. It never accesses the live database or sends notifications.</div>}
   {!demo&&identity&&<div className="grs-identity">Signed in as <strong>{identity.name||'Authorized user'}</strong> · API permissions are evaluated on every request.</div>}
   {error&&<div role="alert" className="grs-error"><strong>Request not confirmed</strong><p>{error}</p><button onClick={onRefresh} disabled={busy}>Refresh / retry</button></div>}
   {!legalRole?<section className="grs-empty"><h2>{loading?'Verifying workspace membership':'No verified membership'}</h2><p>{loading?'Checking authorized institutions…':'Ask an authorized institution administrator to verify enrollment or membership. No case data is available.'}</p></section>:role==='InstitutionAdmin'?(adminPanel||<section className="grs-empty"><p className="grs-eyebrow">LEAST PRIVILEGE</p><h2>Institution settings</h2><p>Institution administrators have no default access to grievance text. Membership provisioning and administrative configuration are controlled separately; no self-grant or unrestricted export is exposed.</p></section>):<>
    {metrics.length>0&&<section aria-label="Current result page summaries" className="grs-summary-section"><div className="grs-summary-label"><strong>Queue overview</strong><span>Current result page · not institution-wide totals</span></div><div className="grs-metrics">{metrics.map(({label,value,hint})=><div className="grs-metric" key={label}><span>{label}</span><strong>{loading||error?'—':value}</strong><small>{hint}</small></div>)}</div></section>}
    {!standaloneDemo&&!demo&&<div className="grs-report-toggle"><button className="grs-secondary" aria-expanded={reportOpen} onClick={()=>setReportOpen(x=>!x)} disabled={loading||busy||Boolean(error)}>{reportOpen?'Hide scoped report':'View scoped report'}</button><span>Server totals across the selected filing window, not just the current page.</span></div>}
    {!standaloneDemo&&!demo&&reportOpen&&!loading&&!busy&&!error&&<Suspense fallback={<p role="status" className="grs-placeholder">Loading report panel…</p>}><ReportingPanel key={scope+':'+role} scope={scope} role={role}/></Suspense>}
    <div className="grs-section-header"><div><h2 ref={registerHeading} tabIndex={-1}>{queueTitles[role]||'Case register'}</h2><p>{audit?'No names, case narratives, or assignee IDs.':'Browse cases within your verified scope.'}</p></div><div className="grs-buttons"><button className="grs-secondary" onClick={onRefresh} disabled={busy||loading}>Refresh</button>{role==='Student'&&<button className="grs-primary" onClick={()=>setCreating(!creating)} disabled={busy}>{creating?'Close form':'+ New grievance'}</button>}</div></div>
    {creating&&role==='Student'&&<section className="grs-card grs-create"><NewCase onCreate={async body=>{const ok=await onCreate(body);if(ok)setCreating(false);return ok;}} busy={busy} departmentContext={departmentContext}/></section>}
    <div className="grs-content">
     <section className="grs-card grs-register">{serverFilters?<form className="grs-form grs-server-filters" onSubmit={e=>{e.preventDefault();onApplyFilters({q:audit?'':search.trim(),state:status==='all'?'':status,priority:audit?'':priority,department:audit?'':department});}}><div className="grs-filters">{!audit&&<label><span>Search all scoped cases</span><input value={search} maxLength={64} placeholder="Title prefix or full case ID" onChange={e=>setSearch(e.target.value)}/></label>}<label><span>Status</span><select value={status} onChange={e=>setStatus(e.target.value)}><option value="all">All statuses</option>{['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','resolved','reopened','rejected'].map(s=><option key={s} value={s}>{labelState(s)}</option>)}</select></label>{!audit&&<><label><span>Priority</span><select value={priority} onChange={e=>setPriority(e.target.value)}><option value="">All priorities</option>{['low','normal','high','urgent'].map(p=><option key={p}>{p}</option>)}</select></label><label><span>Filing department</span><select value={department} onChange={e=>setDepartment(e.target.value)}><option value="">All departments</option><option value="unlinked">Historical / unlinked</option>{departments.map(d=><option key={d.id} value={d.id}>{d.name}{!d.active?' (archived)':''}</option>)}</select></label></>}</div><div className="grs-buttons"><button className="grs-primary" disabled={busy||loading}>Apply filters</button><button type="button" className="grs-secondary" disabled={busy||loading} onClick={()=>{setSearch('');setStatus('all');setPriority('');setDepartment('');onApplyFilters({q:'',state:'',priority:'',department:''});}}>Clear</button>{!audit&&departmentCursor&&<button type="button" className="grs-secondary" onClick={onMoreDepartments} disabled={busy||loading}>More departments</button>}</div></form>:<div className="grs-filters"><label><span>Search loaded cases</span><input value={search} placeholder="Title or reference" onChange={e=>setSearch(e.target.value)}/></label><label><span>Status</span><select value={status} onChange={e=>setStatus(e.target.value)}><option value="all">All statuses</option>{[...new Set(rows.map(x=>x.state))].map(s=><option key={s} value={s}>{labelState(s)}</option>)}</select></label></div>}
      {loading?<p role="status" className="grs-placeholder">Loading verified data…</p>:error&&rows.length===0?<p className="grs-placeholder">Data unavailable. Refresh to retry.</p>:filtered.length===0?<p className="grs-placeholder">No matching records on this page. Try clearing filters or changing the selected institution.</p>:<div className="grs-list" aria-label="Cases">{filtered.map(row=><button className={'grs-row '+(detail?.id===row.id?'selected':'')} key={row.id} onClick={()=>openCase(row.id)} aria-pressed={detail?.id===row.id} disabled={busy}><div><small>{caseRef(row.id)} · {dateLabel(row.updatedAt||row.createdAt)}</small><strong>{audit?'Redacted case record':row.title}</strong><span>{audit?'Revision '+row.revision:(row.department?.name?row.department.name+' · ':'')+row.category+' · '+row.priority+' priority'+(row.slaState&&slaLabels[row.slaState]?' · '+slaLabels[row.slaState]:'')}</span></div><StateBadge state={row.state}/></button>)}</div>}
      {serverFilters&&<nav className="grs-pagination" aria-label="Case result pages"><button className="grs-secondary" disabled={!onPrevious||pageNumber<=1||loading||busy} onClick={onPrevious}>← Previous</button><span aria-live="polite">Page {pageNumber}</span><button className="grs-secondary" disabled={!nextCursor||loading||busy} onClick={onNext}>Next →</button></nav>}
     </section>
     <section className="grs-card grs-detail" aria-label="Selected case details">
      {detail?<><button className="grs-secondary grs-back-to-list" onClick={()=>{registerHeading.current?.focus();registerHeading.current?.scrollIntoView({block:'nearest'});}}>← Back to case list</button><div className="grs-card-header"><div><p className="grs-eyebrow">{caseRef(detail.id)} · REV {detail.revision}</p><h2 ref={detailHeading} tabIndex={-1}>{audit?'Audit evidence':detail.title}</h2></div>{detail.state&&<StateBadge state={detail.state}/>}</div>
      {!audit&&<>{!demo&&<div className="grs-case-meta"><span>{detail.department?`Filed under ${detail.department.name} (${detail.department.code})`:'Historical / unlinked department'}</span><small>Full reference: {detail.id}</small></div>}<p className="grs-description">{detail.description}</p></>}
      {!audit&&<div className="grs-sla"><div><small>Resolution target</small><strong>{detail.dueAt?dateTimeLabel(detail.dueAt):'Not available'}</strong></div><div><small>SLA status</small><strong className={detail.slaState==='overdue'||detail.slaState==='escalated'?'grs-sla-alert':''}>{slaLabels[detail.slaState]||'Not available'}</strong></div>{!demo&&<div><small>Filing policy</small><strong>{detail.slaPolicyVersion==null?'Legacy default':detail.slaPolicyVersion===0?'Default v0':'Version '+detail.slaPolicyVersion}</strong></div>}{!demo&&detail.slaTargetHours!=null&&<div><small>Policy target at current priority</small><strong>{detail.slaTargetHours} elapsed hours</strong></div>}</div>}
      {!audit&&detail.feedback&&<div className="grs-muted-box"><strong>Case feedback: {detail.feedback.rating}/5</strong>{detail.feedback.note&&<p>{detail.feedback.note}</p>}</div>}
      {!audit&&detail.notificationPreview&&<div className="grs-preview"><small>NOTIFICATION PREVIEW · NOT SENT</small><strong>{detail.notificationPreview.audience}</strong><p>{detail.notificationPreview.message}</p></div>}

      {!standaloneDemo&&!audit&&!demo&&onEvidenceUpload&&<EvidencePanel key={scope+':'+detail.id+':'+detail.revision+':'+role} scope={scope} detail={detail} role={role} busy={busy} onUpload={onEvidenceUpload}/>}
      {!audit&&<TransitionForm key={detail.id+':'+detail.revision+':'+role} detail={detail} role={role} resolvers={resolvers} onTransition={onTransition} busy={busy}/>}
      <h3>{audit?'Redacted event history':'Case timeline'}</h3><Timeline events={detail.events} audit={audit}/></>:<div className="grs-blank"><span className="grs-blank-icon">◎</span><h3>Select a case</h3><p>Open a record to view case details, permitted actions and its event history.</p></div>}
     </section>
    </div>
   </>}
   <footer className="grs-footer">GRS · Privacy-aware grievance workflows <span>{demo?'Demo only':'Authorized access only'}</span></footer>
  </section>
 </main>;
}
