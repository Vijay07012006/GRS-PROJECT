import {useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import CanonicalAccountSetup from '../../../../client/src/workflow/canonical/CanonicalAccountSetup.jsx';
import CanonicalStudentEnrollment from '../../../../client/src/workflow/canonical/CanonicalStudentEnrollment.jsx';
import '../../../../client/src/workflow/workflow.css';
import {createAccountFixtureTransport} from './transport.mjs';
import {createStudentFixtureTransport} from '../canon-student-react/transport.mjs';
import './shell.css';

function SignIn({client}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),active=useRef(null);
 useEffect(()=>()=>active.current?.abort(),[]);
 async function submit(e){
  e.preventDefault();if(active.current)return;
  const form=e.currentTarget,fields=Object.fromEntries(new FormData(form));for(const name of ['password','authenticatorCode'])form.elements.namedItem(name).value='';
  fields.email=fields.email.trim().toLowerCase();const c=new AbortController();active.current=c;setBusy(true);setError('');
  try{if(!await client.login(fields,c.signal)&&!c.signal.aborted)setError('Independent sign-in could not be confirmed.');}
  finally{delete fields.password;delete fields.authenticatorCode;if(!c.signal.aborted&&active.current===c){active.current=null;setBusy(false);}}
 }
 return <section className="grs-card account-fixture-card"><h2>Sign in independently</h2><p>Account setup does not issue a login session. Use your verified email, new password and a fresh authenticator code.</p>{error&&<p role="alert" className="grs-error">{error}</p>}
 <form className="grs-form" aria-label="Separate approved account sign-in" onSubmit={e=>void submit(e)}><label>Account email<input name="email" type="email" required maxLength={254} autoComplete="username" disabled={busy}/></label><label>Current password<input name="password" required type="password" autoComplete="current-password" maxLength={72} disabled={busy}/></label><label>Fresh authenticator code<input name="authenticatorCode" required type="password" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label><button className="grs-primary" disabled={busy}>{busy?'Signing in…':'Sign in'}</button></form>
 </section>;
}
function AccountWorkspace({client,epoch}){
 const [open,setOpen]=useState(false);
 return <div className="account-fixture-operations"><section className="grs-card account-fixture-card"><h2>Authenticated global account</h2><p>Sign-in confirmed. Your account alone does not establish a staff role or student enrollment. The authorized school independently verifies each workflow, scope and membership.</p><div className="grs-buttons"><button type="button" className="grs-secondary" onClick={()=>setOpen(v=>!v)}>{open?'Close student enrollment':'Open student enrollment workflow'}</button></div><small>Staff account holders must use the independently issued private staff invitation workflow. Choosing an operation does not grant authority.</small></section>
 {open&&<CanonicalStudentEnrollment pilotEnabled={true} intent="student" sessionEpoch={epoch} transport={client.membership}/>}
 </div>;
}
function App(){
 const [state,setState]=useState({authenticated:false,epoch:0}),[checking,setChecking]=useState(true),[mode,setMode]=useState('setup'),[signingOut,setSigningOut]=useState(false),[unknownLogout,setUnknownLogout]=useState(false),active=useRef(null);
 const [account]=useState(()=>createAccountFixtureTransport({origin:location.origin,fetchImpl:window.fetch.bind(window),readCookie:()=>document.cookie}));
 const [auth]=useState(()=>createStudentFixtureTransport({origin:location.origin,fetchImpl:window.fetch.bind(window),readCookie:()=>document.cookie,onSessionChange:setState}));
 useEffect(()=>{const c=new AbortController();void auth.restore(c.signal).finally(()=>{if(!c.signal.aborted)setChecking(false);});return()=>{c.abort();active.current?.abort();};},[auth]);
 async function signOut(){if(active.current)return;const c=new AbortController();active.current=c;setSigningOut(true);const ok=await auth.logout(c.signal);if(!c.signal.aborted){setUnknownLogout(!ok);setMode('signin');setSigningOut(false);active.current=null;}}
 return <main className="grs-workspace account-fixture-shell"><div className="grs-main account-fixture-main"><header className="account-fixture-header"><div><p className="grs-eyebrow">PRIVATE • OWNED DISPOSABLE LOOPBACK ONLY</p><h1>Canonical approved account setup</h1><p>Actual isolated account ceremony and synthetic database records. No real mailbox, school data or public route.</p></div>{state.authenticated&&<button className="grs-secondary" type="button" disabled={signingOut} onClick={()=>void signOut()}>{signingOut?'Signing out…':'Sign out'}</button>}</header>
 {checking?<p role="status">Checking current session…</p>:unknownLogout?<p role="alert" className="grs-error">Sign-out was not confirmed. Close this temporary browser context.</p>:state.authenticated?<AccountWorkspace key={state.epoch} client={auth} epoch={state.epoch}/>:mode==='signin'?<SignIn client={auth}/>:<CanonicalAccountSetup pilotEnabled={true} setupEpoch={0} transport={account.account} hasExistingCeremony={account.hasCeremony()} onSignIn={()=>setMode('signin')}/>}
 </div></main>;
}
createRoot(document.getElementById('root')).render(<App/>);
