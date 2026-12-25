import {useState} from 'react';
import {Link,useLocation,useNavigate} from 'react-router-dom';
import EnrollmentQr from './EnrollmentQr';
import PasskeySignIn from './PasskeySignIn';
import {apiFetch} from '../lib/session';
import './auth-login.css';

export default function AuthLogin({student=false}){
 const navigate=useNavigate(),location=useLocation();
 const [email,setEmail]=useState(''),[password,setPassword]=useState(''),[showPassword,setShowPassword]=useState(false);
 const [mfa,setMfa]=useState(null),[code,setCode]=useState(''),[showSetup,setShowSetup]=useState(false),[showQr,setShowQr]=useState(false);
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const role=student?'Student':'Admin',label=student?'Student':'Staff',loginPath=student?'/api/student/login':'/api/admin/login',mfaPath=student?'/api/v2/student-mfa/confirm':'/api/v2/mfa/confirm';
 const json=body=>({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 function resetMfa(){setMfa(null);setCode('');setPassword('');setShowSetup(false);setShowQr(false);setShowPassword(false);setError('');}
 async function signIn(e){
  e.preventDefault();if(busy)return;setError('');if(!email.trim()||!password){setError('Enter your email and password.');return;}
  setBusy(true);
  try{
   const response=await apiFetch(loginPath,json({email:email.trim(),password})),data=await response.json().catch(()=>null);
   if(response.status===202&&data?.mfaRequired===true&&typeof data.challenge==='string'){setMfa(data);setCode('');setShowSetup(false);setShowQr(false);setPassword('');setShowPassword(false);return;}
   if(response.status===200&&(student?typeof data?.studentId==='string':data?.role===role)){setPassword('');navigate(data.workflowEnabled?'/workflow':student?'/student/dashboard':'/admin-dashboard',{replace:true});return;}
   setError(response.status===429?'Too many attempts. Wait before trying again.':data?.msg||'Sign-in could not be confirmed.');
  }catch{setError('Unable to connect. Please try again.');}finally{setBusy(false);}
 }
 async function confirm(e){
  e.preventDefault();if(busy||!mfa||!/^\d{6}$/.test(code))return;setError('');setBusy(true);const entered=code;setCode('');setShowSetup(false);setShowQr(false);
  try{
   const response=await apiFetch(mfaPath,json({challenge:mfa.challenge,code:entered})),data=await response.json().catch(()=>null);
   if(response.ok&&data?.role===role&&data.workflowEnabled===true){resetMfa();setEmail('');navigate('/workflow',{replace:true});return;}
   setError(response.status===429?'Too many attempts. Wait before trying again.':data?.msg||'Verification could not be confirmed. Restart sign-in if the challenge expired.');
  }catch{setError('Verification could not be confirmed. Please restart sign-in if needed.');}finally{setBusy(false);}
 }
 return <main className="auth-shell">
  <section className="auth-story" aria-labelledby="auth-purpose"><Link className="auth-brand" to="/"><span aria-hidden="true">G</span><div>GRS<small>Grievance redressal system</small></div></Link>
   <div><p className="auth-kicker">Institutional case operations</p><h1 id="auth-purpose">{student?'Your concerns deserve to be heard.':'Every resolution deserves accountability.'}</h1><p>{student?'Submit concerns, follow case progress and communicate securely with assigned staff.':'Manage the work you are authorized to handle. Review, assign and resolve concerns with a clear record of responsibility.'}</p><ul><li>Verified account and role access</li><li>Protected case workflows</li><li>Traceable decisions and responsibilities</li></ul></div>
   <footer><span>GRS OPERATIONS</span><span>Private workspace</span></footer>
  </section>
  <section className="auth-panel" aria-labelledby="auth-title"><div className="auth-inner">
   <Link className="auth-back" to="/">← Return to GRS</Link><p className="auth-kicker">{label} access / {mfa?'02 · Verification':'01 · Sign-in'}</p>
   <h2 id="auth-title">{mfa?mfa.enrollmentRequired?'Set up your authenticator':'Verify your sign-in':student?'Welcome, student.':'Welcome, staff.'}</h2>
   <p className="auth-intro">{mfa?'Your password was accepted. Complete the second factor to continue.':'Use your assigned email and password to access your verified workspace.'}</p>
   {!mfa&&location.state?.passwordChanged===true&&<p className="auth-success" role="status">Password changed. Please sign in again using your new password.</p>}
   {error&&<p className="auth-error" role="alert">{error}</p>}
   {mfa?<form className="auth-form" onSubmit={confirm}>
    {mfa.enrollmentRequired&&<div className="auth-setup">
     <strong>Connect your authenticator</strong>
     <p>Reveal the private QR code to scan it with an authenticator app, or enter the manual key if using the same device. Both add the same time-based account (6 digits, 30-second interval).</p>
     <button className="auth-qr-toggle" type="button" disabled={busy} aria-expanded={showQr} aria-controls="auth-enrollment-qr" onClick={()=>{setShowQr(v=>!v);setShowSetup(false);}}>{showQr?'Hide QR code':'Show QR code'}</button>
     <div id="auth-enrollment-qr" className="auth-qr-region" hidden={!showQr}>{showQr&&<EnrollmentQr email={email} setupKey={mfa.setupKey}/>}</div>
     <label htmlFor="auth-setup-key">Private authenticator setup key</label>
     <div className="auth-inputrow"><input id="auth-setup-key" type={showSetup?'text':'password'} readOnly value={showSetup?mfa.setupKey||'':''} placeholder="Setup key hidden" autoComplete="off" spellCheck={false}/><button type="button" className="auth-inline" disabled={busy} aria-expanded={showSetup} onClick={()=>{setShowSetup(v=>!v);setShowQr(false);}}>{showSetup?'Hide':'Show'} key</button></div>
     <p>Keep both the QR and setup key private. Never share or screenshot them. Hide them before showing your screen to anyone.</p>
    </div>}
    <label htmlFor="auth-code">6-digit authenticator code</label><input id="auth-code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} pattern="[0-9]{6}" required value={code} onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,''))} placeholder="000000"/>
    <p className="auth-hint">Challenge expires at {new Date(mfa.expiresAt).toLocaleTimeString()}. Use a fresh code; five failed attempts lock the challenge.</p>
    <button className="auth-submit" type="submit" disabled={busy||code.length!==6}>{busy?'Verifying…':'Verify and sign in'} <span aria-hidden="true">→</span></button>
    <button type="button" className="auth-inline auth-restart" disabled={busy} onClick={resetMfa}>Restart sign-in</button>
   </form>:<><form className="auth-form" onSubmit={signIn}>
    <label htmlFor="auth-email">Email address</label><input id="auth-email" disabled={busy} type="email" autoComplete="username" required maxLength={254} placeholder={student?'Enter your email':'Enter Email'} value={email} onChange={e=>setEmail(e.target.value)}/>
    <label htmlFor="auth-password">Password</label><div className="auth-inputrow"><input id="auth-password" disabled={busy} type={showPassword?'text':'password'} autoComplete="current-password" required maxLength={72} placeholder={student?'Enter your password':'Enter password'} value={password} onChange={e=>setPassword(e.target.value)}/><button className="auth-inline" type="button" disabled={busy} onClick={()=>setShowPassword(v=>!v)}>{showPassword?'Hide':'Show'}</button></div>
    <button type="submit" className="auth-submit" disabled={busy}>{busy?'Signing in…':student?'Sign In to Portal':'Admin Login'} <span aria-hidden="true">→</span></button>
   </form><PasskeySignIn email={email} role={role} disabled={busy} onBusy={setBusy} onSuccess={()=>{resetMfa();setEmail('');navigate('/workflow',{replace:true});}}/><nav className="auth-links" aria-label="Account options"><Link to={student?'/recover-student':'/recover-staff'}>{label} account recovery</Link><Link to={student?'/admin-login':'/login'}>{student?'Staff sign in':'Student sign in'}</Link></nav></>}
   <div className="auth-note"><strong>Security note</strong><p>Credentials and authenticator codes are private. This workspace grants access only to your verified identity.</p></div>
  </div></section>
 </main>;
}
