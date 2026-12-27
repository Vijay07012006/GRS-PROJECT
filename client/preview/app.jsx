import {useEffect,useRef,useState} from 'react';
import CanonicalAccountSetup from '../src/workflow/canonical/CanonicalAccountSetup.jsx';
import CanonicalStudentEnrollment from '../src/workflow/canonical/CanonicalStudentEnrollment.jsx';
import CanonicalStaffInvitation from '../src/workflow/canonical/CanonicalStaffInvitation.jsx';
import CanonicalGrievances from '../src/workflow/canonical/CanonicalGrievances.jsx';
import CanonicalSecurityPanel,{CanonicalPasskeySignIn} from '../src/workflow/canonical/CanonicalSecurityPanel.jsx';
import {opaqueId} from '../src/workflow/canonical/staffInvitationProtocol.js';
import '../src/workflow/workflow.css';
import './shell.css';
import {roleCards,workspaceActionAllowed} from './workspace-roles.js';
export function SignIn({client}){const [busy,setBusy]=useState(false),[error,setError]=useState(''),active=useRef(null);useEffect(()=>()=>active.current?.abort(),[]);async function submit(e){e.preventDefault();if(active.current)return;const f=e.currentTarget,v=Object.fromEntries(new FormData(f));for(const n of ['password','authenticatorCode'])f.elements.namedItem(n).value='';v.email=v.email.trim().toLowerCase();const c=new AbortController();active.current=c;setBusy(true);setError('');try{if(!await client.login(v,c.signal)&&!c.signal.aborted)setError('Sign-in could not be confirmed. Check your private credentials and use a fresh code.');}finally{delete v.password;delete v.authenticatorCode;if(!c.signal.aborted){active.current=null;setBusy(false);}}}return <section className="grs-card"><h2>Sign in</h2><p>Use an approved synthetic account and fresh authenticator code.</p>{error&&<p role="alert" className="grs-error">{error}</p>}<form className="grs-form" onSubmit={submit}><label>Account email<input type="email" name="email" autoComplete="username" required maxLength={254}/></label><label>Password<input type="password" name="password" autoComplete="current-password" required maxLength={72}/></label><label>Authenticator code<input type="password" name="authenticatorCode" inputMode="numeric" autoComplete="one-time-code" required pattern="[0-9]{6}" maxLength={6}/></label><button className="grs-primary" disabled={busy}>{busy?'Signing in…':'Sign in'}</button></form></section>;}
export function Workspace({client,epoch}){
 const [selection,setSelection]=useState(null),[workflow,setWorkflow]=useState(''),[school,setSchool]=useState(''),[roles,setRoles]=useState(null),[roleBusy,setRoleBusy]=useState(false),[roleError,setRoleError]=useState('');
 const roleRequest=useRef(null),statusRef=useRef(null),departmentRef=useRef(null);
 useEffect(()=>()=>{roleRequest.current?.abort();roleRequest.current=null;},[]);
 useEffect(()=>{if(roles!==null||roleError)statusRef.current?.focus();},[roles,roleError]);
 function changeSchool(value){roleRequest.current?.abort();roleRequest.current=null;setSchool(value);setRoles(null);setRoleBusy(false);setRoleError('');setSelection(null);}
 async function checkRoles(){
  if(!opaqueId(school)||roleRequest.current)return;
  const c=new AbortController();roleRequest.current=c;setRoleBusy(true);setRoles(null);setRoleError('');setSelection(null);
  try{const result=await client.workspaceRoles(school,{signal:c.signal});if(!c.signal.aborted&&roleRequest.current===c)setRoles(result);}
  catch{if(!c.signal.aborted&&roleRequest.current===c)setRoleError('Your school access could not be confirmed. Check the approved reference and try again when ready.');}
  finally{if(roleRequest.current===c){roleRequest.current=null;setRoleBusy(false);}}
 }
 function quickOpen(mode){
  if(!roles||!workspaceActionAllowed(roles,mode)||!opaqueId(school))return;
  setWorkflow(mode);if(mode==='reviewer'){setSelection(null);return;}setSelection({institutionId:school,mode});
 }
 useEffect(()=>{if(workflow==='reviewer')departmentRef.current?.focus();},[workflow]);
 const names={'student-case':'Open my grievances','staff-case':'Open authorized casework','staff-issue':'Issue staff invitation','reviewer':'Review student eligibility'};
 return <>
  <section className="grs-card preview-workspace-card">
   <h2>School workspace</h2>
   <p>Open an approved school using its reference. Verify your current roles to see relevant shortcuts, or use the onboarding workflow if your membership is not yet active. The server independently authorizes every action.</p>
   <form className="grs-form" onSubmit={e=>{e.preventDefault();const v=Object.fromEntries(new FormData(e.currentTarget));if(opaqueId(v.institutionId)&&(!['student','reviewer'].includes(v.mode)||opaqueId(v.departmentId)))setSelection(v);}}>
    <label>Approved school reference<input name="institutionId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false} value={school} onChange={e=>changeSchool(e.target.value)}/></label>
    <button type="button" className="grs-secondary" disabled={roleBusy||!opaqueId(school)} onClick={checkRoles}>{roleBusy?'Checking school access...':'Check my school access'}</button>
    {roleBusy&&<p role="status">Verifying your memberships with the school service.</p>}
    {roleError&&<p role="alert" ref={statusRef} tabIndex={-1} className="grs-error">{roleError}</p>}
    {roles!==null&&<div className="preview-roles" ref={statusRef} tabIndex={-1}>
      <h3>Confirmed school roles</h3>
      {roles.length===0?<p role="status">No active role confirmed. If you were invited or need student enrollment, use the onboarding workflow below.</p>:<div className="preview-role-grid">{roles.map(role=><article className="preview-role-card" key={role}><span className="preview-role-badge">Verified</span><h4>{roleCards[role].title}</h4><p>{roleCards[role].description}</p><div className="preview-role-actions">{roleCards[role].actions.map(mode=><button key={mode} type="button" className="grs-secondary" onClick={()=>quickOpen(mode)}>{names[mode]}</button>)}</div></article>)}</div>}
      <p className="preview-role-note">Role evidence is current at the time of this check; opening a workflow does not grant authority.</p>
    </div>}
    <div className="preview-workflow-divider"><h3>Onboarding &amp; workflow selection</h3><p>Use references shared through the approved institution process. To switch people, sign out and use that person's own account.</p></div>
    <label>Workflow<select name="mode" required value={workflow} onChange={e=>setWorkflow(e.target.value)}><option value="">Select workflow</option><option value="student">Student enrollment</option><option value="reviewer">Student eligibility review</option><option value="staff-issue">Issue staff invitation</option><option value="staff-accept">Accept staff invitation</option><option value="student-case">My grievances</option><option value="staff-case">Staff case queue / audit</option></select></label>
    {['student','reviewer'].includes(workflow)&&<label>Approved department reference<input ref={departmentRef} name="departmentId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false}/></label>}
    <button className="grs-primary">Open selected workflow</button>
   </form>
  </section>
  {selection&&<section key={`${selection.institutionId}:${selection.departmentId??''}:${selection.mode}`} className="preview-operation">{['student','reviewer'].includes(selection.mode)?<CanonicalStudentEnrollment pilotEnabled intent={selection.mode} sessionEpoch={epoch} transport={client.protectedAction} scope={{institutionId:selection.institutionId,departmentId:selection.departmentId}}/>:selection.mode.startsWith('staff-')&&selection.mode!=='staff-case'?<CanonicalStaffInvitation fixtureEnabled statusEnabled institutionId={selection.institutionId} intent={selection.mode==='staff-issue'?'issue':'accept'} sessionEpoch={epoch} transport={client.staff}/>:<CanonicalGrievances institutionId={selection.institutionId} kind={selection.mode==='student-case'?'student':'staff'} transport={client.protectedAction}/>}</section>}
  <CanonicalSecurityPanel key={epoch} transport={client.security} sessionEpoch={epoch}/>
 </>;
}
export function App({transportFactory}){const [session,setSession]=useState({authenticated:false,epoch:0}),[checking,setChecking]=useState(true),[mode,setMode]=useState('signin'),[unknownLogout,setUnknownLogout]=useState(false),[busy,setBusy]=useState(false),active=useRef(null);const [client]=useState(()=>transportFactory({fetchImpl:window.fetch.bind(window),readCookie:()=>document.cookie,onSessionChange:setSession}));useEffect(()=>{const c=new AbortController();void client.restore(c.signal).finally(()=>{if(!c.signal.aborted)setChecking(false);});return()=>{c.abort();active.current?.abort();};},[client]);async function logout(){if(active.current)return;const c=new AbortController();active.current=c;setBusy(true);const ok=await client.logout(c.signal);if(!c.signal.aborted){setUnknownLogout(!ok);active.current=null;setBusy(false);setMode('signin');}}return <div className="grs-workspace preview-shell"><div className="grs-main preview-main"><header className="preview-header"><div><p className="grs-eyebrow">GRS · CONTROLLED PRIVATE PILOT</p><h1>School Resolution Workspace</h1><p>Synthetic school records only. Do not enter actual student information.</p></div><nav aria-label="Pilot controls"><a href="/owner">Owner setup (first-time only)</a><a href="/operator">Operator console</a>{session.authenticated&&<><a href="#canonical-security-heading">Account &amp; security</a><button type="button" className="grs-secondary" disabled={busy} onClick={logout}>Sign out</button></>}</nav></header>{checking?<p role="status">Checking current session…</p>:unknownLogout?<p role="alert" className="grs-error">Sign-out was not confirmed. Close this private browser session.</p>:session.authenticated?<Workspace key={session.epoch} client={client} epoch={session.epoch}/>:<><div className="preview-tabs"><button type="button" className="grs-secondary" aria-pressed={mode==='signin'} onClick={()=>setMode('signin')}>Sign in</button><button type="button" className="grs-secondary" aria-pressed={mode==='setup'} onClick={()=>setMode('setup')}>Approved account setup</button></div>{mode==='signin'?<div className="preview-auth-options"><SignIn client={client}/><CanonicalPasskeySignIn transport={client.security}/></div>:<CanonicalAccountSetup pilotEnabled setupEpoch={session.epoch} hasExistingCeremony={client.hasCeremony()} transport={client.account} onSignIn={()=>setMode('signin')}/>}</>}</div></div>;}

