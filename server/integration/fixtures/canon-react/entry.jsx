import {useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import CanonicalStaffInvitation from '../../../../client/src/workflow/canonical/CanonicalStaffInvitation.jsx';
import {opaqueId} from '../../../../client/src/workflow/canonical/staffInvitationProtocol.js';
import '../../../../client/src/workflow/workflow.css';
import {createCanonReactTransport} from './transport.mjs';
import './shell.css';

const roleLabels={Triage:'Triage coordinator',Resolver:'Resolution officer',Supervisor:'Supervisor',Auditor:'Auditor'};
function Login({client}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),controller=useRef(null);
 useEffect(()=>()=>controller.current?.abort(),[]);
 async function login(e){
  e.preventDefault();if(controller.current)return;
  const form=e.currentTarget,fields=Object.fromEntries(new FormData(form));
  for(const key of ['currentPassword','authenticatorCode'])form.elements.namedItem(key).value='';
  fields.email=fields.email.trim().toLowerCase();
  const active=new AbortController();controller.current=active;setBusy(true);setError('');
  try{if(!await client.login(fields,active.signal)&&!active.signal.aborted)setError('Sign-in could not be confirmed. Use current synthetic fixture credentials.');}
  finally{delete fields.currentPassword;delete fields.authenticatorCode;if(controller.current===active&&!active.signal.aborted){controller.current=null;setBusy(false);}}
 }
 return <section className="grs-card canon-react-card"><h2>Sign in to canonical fixture</h2>{error&&<p role="alert" className="grs-error">{error}</p>}<form className="grs-form" aria-label="Sign in to fixture" onSubmit={e=>void login(e)}>
  <label>Account email<input name="email" required type="email" maxLength={254} autoComplete="username" disabled={busy}/></label>
  <label>Current password<input name="currentPassword" required type="password" maxLength={72} autoComplete="current-password" disabled={busy}/></label>
  <label>Authenticator code<input name="authenticatorCode" required type="password" maxLength={6} pattern="[0-9]{6}" inputMode="numeric" autoComplete="one-time-code" disabled={busy}/></label>
  <button className="grs-primary" disabled={busy}>{busy?'Signing in…':'Sign in'}</button>
 </form></section>;
}
function Workspace({client,epoch}){
 const [selection,setSelection]=useState(null),[result,setResult]=useState(null),[checking,setChecking]=useState(false),pending=useRef(null);
 function changeOperation(){pending.current?.abort();pending.current=null;setChecking(false);setSelection(null);setResult(null);}
 useEffect(()=>()=>pending.current?.abort(),[]);
 async function context(){
  if(!selection||pending.current)return;
  const active=new AbortController();pending.current=active;setChecking(true);setResult(null);
  const value=await client.context(selection.institutionId,active.signal);
  if(!active.signal.aborted&&pending.current===active){setResult(value?{role:value.role}:{denied:true});setChecking(false);pending.current=null;}
 }
 return <section className="canon-react-operations">
  <div className="grs-card canon-react-card"><h2>Authenticated fixture workspace</h2><p>Choose the synthetic school reference and operation. This is a fixture selection, not proof of school authority. The actual server independently verifies every action.</p>
  {!selection?<form className="grs-form" aria-label="Select fixture operation" onSubmit={e=>{e.preventDefault();const values=Object.fromEntries(new FormData(e.currentTarget));if(opaqueId(values.institutionId)&&['issue','accept'].includes(values.intent))setSelection(values);}}>
   <label>School reference<input name="institutionId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false}/></label>
   <label>Fixture operation<select name="intent"><option value="issue">Issue staff invitation</option><option value="accept">Verify invited mailbox and accept</option></select></label>
   <button className="grs-primary">Open fixture operation</button>
  </form>:<div className="grs-buttons"><button className="grs-secondary" type="button" onClick={changeOperation}>Change fixture operation</button><button className="grs-secondary" type="button" disabled={checking} onClick={()=>void context()}>{checking?'Checking…':'Check current school access'}</button></div>}
  {result&&<p role="status" className="grs-placeholder">{result.denied?'School access not confirmed.':'Verified school role: '+roleLabels[result.role]}</p>}
  </div>
  {selection&&<CanonicalStaffInvitation fixtureEnabled={true} institutionId={selection.institutionId} institutionName="Selected synthetic school" intent={selection.intent} sessionEpoch={epoch} transport={client.invitation}/>}
 </section>;
}
function App(){
 const [session,setSession]=useState({authenticated:false,epoch:0}),[checking,setChecking]=useState(true),[logoutProblem,setLogoutProblem]=useState(false),[signingOut,setSigningOut]=useState(false);
 const [client]=useState(()=>createCanonReactTransport({origin:location.origin,fetchImpl:window.fetch.bind(window),onSessionChange:setSession}));
 const logoutController=useRef(null);
 useEffect(()=>{const c=new AbortController();void client.restore(c.signal).finally(()=>{if(!c.signal.aborted)setChecking(false);});return()=>{c.abort();logoutController.current?.abort();};},[client]);
 async function signOut(){
  if(logoutController.current)return;
  const c=new AbortController();logoutController.current=c;setSigningOut(true);
  const ok=await client.logout(c.signal);
  if(!c.signal.aborted){setLogoutProblem(!ok);setSigningOut(false);logoutController.current=null;}
 }
 return <main className="grs-workspace canon-react-shell"><div className="grs-main canon-react-main"><header className="canon-react-header"><div><p className="grs-eyebrow">PRIVATE • DISPOSABLE LOOPBACK ONLY</p><h1>Canonical staff onboarding</h1><p>Actual isolated server and synthetic Mongo records. No real email, school or public route.</p></div>{session.authenticated&&<button type="button" className="grs-secondary" disabled={signingOut} onClick={()=>void signOut()}>{signingOut?'Signing out…':'Sign out'}</button>}</header>
 {checking?<p role="status">Checking fixture session…</p>:logoutProblem?<p role="alert" className="grs-error">Server sign-out was not confirmed. Close this temporary browser context.</p>:session.authenticated?<Workspace key={session.epoch} client={client} epoch={session.epoch}/>:<Login key={session.epoch} client={client}/>}
 </div></main>;
}
createRoot(document.getElementById('root')).render(<App/>);
