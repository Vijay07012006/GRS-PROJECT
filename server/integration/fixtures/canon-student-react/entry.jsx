import {useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import CanonicalStudentEnrollment from '../../../../client/src/workflow/canonical/CanonicalStudentEnrollment.jsx';
import '../../../../client/src/workflow/workflow.css';
import {createStudentFixtureTransport} from './transport.mjs';
import './shell.css';

function Login({client}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),active=useRef(null);
 useEffect(()=>()=>active.current?.abort(),[]);
 async function login(e){
  e.preventDefault();if(active.current)return;
  const form=e.currentTarget,fields=Object.fromEntries(new FormData(form));
  for(const key of ['password','authenticatorCode'])form.elements.namedItem(key).value='';
  fields.email=fields.email.trim().toLowerCase();
  const controller=new AbortController();active.current=controller;setBusy(true);setError('');
  try{if(!await client.login(fields,controller.signal)&&!controller.signal.aborted)setError('Fixture sign-in could not be confirmed.');}
  finally{delete fields.password;delete fields.authenticatorCode;if(active.current===controller&&!controller.signal.aborted){active.current=null;setBusy(false);}}
 }
 return <section className="grs-card student-fixture-card"><h2>Sign in to student fixture</h2>{error&&<p role="alert" className="grs-error">{error}</p>}<form className="grs-form" aria-label="Sign in to canonical student fixture" onSubmit={e=>void login(e)}>
  <label>Account email<input name="email" type="email" maxLength={254} required autoComplete="username" disabled={busy}/></label>
  <label>Current password<input name="password" type="password" maxLength={72} required autoComplete="current-password" disabled={busy}/></label>
  <label>Authenticator code<input name="authenticatorCode" type="password" required maxLength={6} pattern="[0-9]{6}" inputMode="numeric" autoComplete="one-time-code" disabled={busy}/></label><button className="grs-primary" disabled={busy}>{busy?'Signing in…':'Sign in'}</button>
 </form></section>;
}
function Workspace({client,epoch}){
 const [intent,setIntent]=useState(null);
 return <div className="student-fixture-operations">
  <section className="grs-card student-fixture-card"><h2>Authenticated student fixture workspace</h2><p>Select a test workflow. Selection does not confer reviewer or student authority; the server verifies each scope and action.</p>
  {intent?<button className="grs-secondary" onClick={()=>setIntent(null)} type="button">Change fixture operation</button>:<form className="grs-form" aria-label="Select student fixture operation" onSubmit={e=>{e.preventDefault();const value=new FormData(e.currentTarget).get('intent');if(['student','reviewer'].includes(value))setIntent(value);}}>
   <label>Fixture operation<select name="intent"><option value="student">Student enrollment application</option><option value="reviewer">Independent eligibility review</option></select></label>
   <button className="grs-primary">Open fixture workflow</button>
  </form>}
  </section>
  {intent&&<CanonicalStudentEnrollment pilotEnabled={true} sessionEpoch={epoch} intent={intent} transport={client.membership}/>}
 </div>;
}
function App(){
 const [session,setSession]=useState({authenticated:false,epoch:0}),[checking,setChecking]=useState(true),[signingOut,setSigningOut]=useState(false),[unknownLogout,setUnknownLogout]=useState(false),active=useRef(null);
 const [client]=useState(()=>createStudentFixtureTransport({origin:location.origin,fetchImpl:window.fetch.bind(window),readCookie:()=>document.cookie,onSessionChange:setSession}));
 useEffect(()=>{const c=new AbortController();void client.restore(c.signal).finally(()=>{if(!c.signal.aborted)setChecking(false);});return()=>{c.abort();active.current?.abort();};},[client]);
 async function signOut(){if(active.current)return;const c=new AbortController();active.current=c;setSigningOut(true);const done=await client.logout(c.signal);if(!c.signal.aborted){setUnknownLogout(!done);setSigningOut(false);active.current=null;}}
 return <main className="grs-workspace student-fixture-shell"><div className="grs-main student-fixture-main"><header className="student-fixture-header"><div><p className="grs-eyebrow">PRIVATE • OWNED DISPOSABLE LOOPBACK ONLY</p><h1>Canonical student enrollment</h1><p>Actual isolated canonical API and synthetic database records. No provider, real school data or public route.</p></div>{session.authenticated&&<button type="button" className="grs-secondary" disabled={signingOut} onClick={()=>void signOut()}>{signingOut?'Signing out…':'Sign out'}</button>}</header>
 {checking?<p role="status">Checking fixture session…</p>:unknownLogout?<p role="alert" className="grs-error">Sign-out could not be confirmed. Close this temporary browser context.</p>:session.authenticated?<Workspace key={session.epoch} client={client} epoch={session.epoch}/>:<Login key={session.epoch} client={client}/>}
 </div></main>;
}
createRoot(document.getElementById('root')).render(<App/>);
