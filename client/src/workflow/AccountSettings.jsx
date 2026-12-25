import {useCallback,useEffect,useRef,useState} from 'react';
import {useNavigate} from 'react-router-dom';
import {apiFetch,clearIdentity} from '../lib/session';
import {dateTimeLabel,roleLabels} from './presentation';
import {passwordProblem,themeOptions} from './accountPreferences';
import PasskeyPanel from './PasskeyPanel';
import './account-settings.css';

const eventLabels={login:'Signed in',logout:'Signed out',verified:'Authenticator verified',enrolled:'Authenticator enrolled',mfa_enrolled:'Authenticator enrolled',mfa_verified:'Authenticator verified',challenge_issued:'Verification requested',challenge_locked:'Verification attempt limit reached',challenge_revoked:'Verification replaced',password_changed:'Password changed',password_reset:'Password reset',reset_completed:'Password recovery completed',recovery_completed:'Password recovery completed',recovery_issued:'Recovery requested',recovery_revoked:'Recovery revoked',passkey_registered:'Passkey registered',passkey_removed:'Passkey removed',passkey_login:'Signed in with passkey'};
const themeDescriptions={system:'Follow this device’s appearance.',light:'Bright, clean workspace.',dark:'Lower-glare workspace.'};
const getOptions={headers:{Accept:'application/json'}};
const postJson=body=>({method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},body:JSON.stringify(body)});
const validProfile=data=>data&&typeof data.name==='string'&&typeof data.email==='string'&&['Admin','Student'].includes(data.role)&&[data.mfaEnabled,data.mfaRequired,data.canChangePassword].every(v=>typeof v==='boolean')&&data.sessionPolicy==='all_sessions_revoked_on_password_change'&&Array.isArray(data.securityEvents);
const genericIssue='Account security information could not be confirmed. Try again.';

export default function AccountSettings({identity,role,themePreference,onThemeChange,onBusyChange}){
 const navigate=useNavigate();
 const [profile,setProfile]=useState(null),[loading,setLoading]=useState(true),[loadError,setLoadError]=useState(''),[attempt,setAttempt]=useState(0);
 const [currentPassword,setCurrentPassword]=useState(''),[newPassword,setNewPassword]=useState(''),[confirmation,setConfirmation]=useState(''),[code,setCode]=useState(''),[issue,setIssue]=useState(''),[busy,setBusy]=useState(false);
 const [passkeyBusy,setPasskeyBusy]=useState(false);
 const submitLock=useRef(false),isMounted=useRef(true),mutationAbort=useRef(null);
 const returnToLogin=useCallback((changed=false)=>{clearIdentity();navigate(identity?.role==='Admin'?'/admin-login':'/login',{replace:true,state:changed?{passwordChanged:true}:undefined});},[identity?.role,navigate]);
 useEffect(()=>{isMounted.current=true;return()=>{isMounted.current=false;mutationAbort.current?.abort();};},[]);
 useEffect(()=>{
  const c=new AbortController();
  async function load(){
   try{
    const response=await apiFetch('/api/v2/account/security',{...getOptions,signal:c.signal});
    if(c.signal.aborted)return;
    if(response.status===401){returnToLogin();return;}
    if(!response.ok)throw Error(genericIssue);
    const result=await response.json();if(!validProfile(result)||result.role!==identity?.role)throw Error(genericIssue);
    if(!c.signal.aborted){setProfile(result);setLoadError('');}
   }catch{if(!c.signal.aborted){setProfile(null);setLoadError(genericIssue);}}
   finally{if(!c.signal.aborted)setLoading(false);}
  }
  void load();return()=>c.abort();
 },[attempt,identity?.role,returnToLogin]);
 const clearForm=()=>{setCurrentPassword('');setNewPassword('');setConfirmation('');setCode('');};
 async function changePassword(e){
  e.preventDefault();if(!profile?.canChangePassword||submitLock.current||passkeyBusy)return;
  const localIssue=passwordProblem(currentPassword,newPassword,confirmation,code);if(localIssue){setIssue(localIssue);return;}
  const controller=new AbortController();mutationAbort.current=controller;submitLock.current=true;setBusy(true);onBusyChange?.(true);setIssue('');
  // Keep credentials and authenticator proof in this one request only; do not
  // persist in browser storage, URLs, telemetry, or server error messages.
  try{
   const response=await apiFetch('/api/v2/account/password',{...postJson({currentPassword,newPassword,code}),signal:controller.signal});
   const receipt=await response.json().catch(()=>null);
   clearForm();
   if(response.ok&&receipt?.status==='password_changed'&&receipt?.reauthenticate===true){returnToLogin(true);return;}
   if((response.status===409&&receipt?.error==='SESSION_CHANGED')||(response.status===401&&receipt?.error!=='ACCOUNT_VERIFICATION_FAILED')){returnToLogin();return;}
   setIssue(receipt?.error==='ACCOUNT_VERIFICATION_FAILED'?'Password or fresh authenticator code could not be verified. Try again with a new code.':receipt?.error==='INVALID_INPUT'?'Password change was rejected. Review the password requirements.':response.status===429?'Too many requests. Wait before trying again.':'Password change was not confirmed. Try signing in again before retrying.');
  }catch{if(isMounted.current){clearForm();setIssue('Password change could not be confirmed. Sign in again before retrying.');}}
  finally{submitLock.current=false;if(isMounted.current){setBusy(false);onBusyChange?.(false);}}
 }
 const securityEvents=(profile?.securityEvents||[]).filter(e=>Object.hasOwn(eventLabels,e?.kind)&&typeof e.at==='string'&&Number.isFinite(new Date(e.at).valueOf())).slice(0,20);
 return <div className="grs-security" aria-label="Account and security settings">
  <section className="grs-card grs-security-profile" aria-labelledby="grs-profile-title">
   <div className="grs-security-card-title"><div><p className="grs-eyebrow">YOUR ACCOUNT</p><h2 id="grs-profile-title">Profile details</h2><p>Identity and institutional permissions are managed by your organization.</p></div><span className="grs-security-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><circle cx="12" cy="8" r="3.5"/><path d="M5 20v-2a7 7 0 0 1 14 0v2"/></svg></span></div>
   {loading?<p className="grs-placeholder" role="status">Checking account security…</p>:loadError?<div className="grs-error" role="alert"><p>{loadError}</p><button type="button" onClick={()=>{setLoading(true);setLoadError('');setAttempt(v=>v+1);}}>Try again</button></div>:profile&&<dl className="grs-security-details"><div><dt>Name</dt><dd>{profile.name||'Authorized user'}</dd></div><div><dt>Sign-in email</dt><dd>{profile.email}</dd></div><div><dt>Current workspace role</dt><dd>{roleLabels[role]||'No verified workspace membership'}</dd></div><div><dt>Account type</dt><dd>{profile.role==='Admin'?'Staff':'Student'}</dd></div></dl>}
  </section>
  <section className="grs-card" aria-labelledby="grs-appearance-title">
   <div className="grs-security-card-title"><div><p className="grs-eyebrow">PREFERENCES</p><h2 id="grs-appearance-title">Appearance</h2><p>Choose the look of your verified workspace. This preference is stored only on this device.</p></div></div>
   <fieldset className="grs-theme-options"><legend className="grs-visually-hidden">Workspace color theme</legend>{themeOptions.map(value=><label key={value} className={'grs-theme-choice'+(themePreference===value?' is-selected':'')}><input type="radio" name="grs-theme" value={value} checked={themePreference===value} onChange={()=>onThemeChange(value)}/><span className={'grs-theme-swatch '+value} aria-hidden="true"><i/><i/><i/></span><strong>{value[0].toUpperCase()+value.slice(1)}</strong><small>{themeDescriptions[value]}</small></label>)}</fieldset>
  </section>
  <section className="grs-card" aria-labelledby="grs-mfa-title"><div className="grs-security-card-title"><div><p className="grs-eyebrow">IDENTITY PROTECTION</p><h2 id="grs-mfa-title">Authenticator</h2><p>Two-step verification protects access even if a password is compromised.</p></div><span className="grs-security-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="m12 3 8 3v5c0 5-3.4 8.3-8 10-4.6-1.7-8-5-8-10V6z"/><path d="m8.5 12.5 2.5 2.5 4.5-5"/></svg></span></div>
   {profile&&<div className="grs-security-status"><span className={'grs-security-pill'+(profile.mfaEnabled?' is-protected':'')}>{profile.mfaEnabled?'Enrolled':'Not enrolled'}</span><p>{profile.mfaRequired?'Your organization requires authenticator verification. You cannot disable the last required factor.':profile.mfaEnabled?'Authenticator protection remains enabled for this account.':'Authenticator enrollment is unavailable for this workspace.'}</p></div>}
   {!profile&&<p className="grs-placeholder">Authenticator status is pending verification.</p>}
   <p className="grs-security-tip">Lost access to your authenticator? Follow the institution’s verified account recovery process; no shortcut removes the required factor.</p>
  </section>
  {profile?.canChangePassword&&profile.mfaEnabled&&<PasskeyPanel identity={identity} onReauthenticate={returnToLogin} disabled={busy} onBusyChange={active=>{setPasskeyBusy(active);onBusyChange?.(active);}} onChanged={()=>setAttempt(v=>v+1)}/>}
  <section className="grs-card grs-security-password" aria-labelledby="grs-password-title"><div className="grs-security-card-title"><div><p className="grs-eyebrow">CREDENTIAL MANAGEMENT</p><h2 id="grs-password-title">Change password</h2><p>Use your current password and a fresh authenticator code. A successful change signs out every current session.</p></div></div>
   {profile?.canChangePassword?<form className="grs-form grs-password-form" onSubmit={changePassword}>
    <label htmlFor="grs-current-password">Current password<input id="grs-current-password" required type="password" autoComplete="current-password" value={currentPassword} onChange={e=>setCurrentPassword(e.target.value)} disabled={busy||passkeyBusy}/></label>
    <label htmlFor="grs-new-password">New password<input id="grs-new-password" required type="password" minLength={16} maxLength={72} autoComplete="new-password" value={newPassword} onChange={e=>setNewPassword(e.target.value)} disabled={busy||passkeyBusy}/><small>At least 16 characters and no more than 72 UTF-8 bytes. Use a unique passphrase or your password manager.</small></label>
    <label htmlFor="grs-confirm-password">Confirm new password<input id="grs-confirm-password" required type="password" minLength={16} maxLength={72} autoComplete="new-password" value={confirmation} onChange={e=>setConfirmation(e.target.value)} disabled={busy||passkeyBusy}/></label>
    <label htmlFor="grs-password-code">Fresh authenticator code<input id="grs-password-code" required type="text" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" value={code} onChange={e=>setCode(e.target.value)} disabled={busy||passkeyBusy}/><small>Wait for the next code if your current one was used to sign in.</small></label>
    {issue&&<div role="alert" className="grs-error"><p>{issue}</p></div>}
    <button className="grs-primary" disabled={busy||passkeyBusy}>{busy?'Verifying and changing password…':'Change password and sign out all sessions'}</button>
   </form>:<p className="grs-placeholder">Password changes require an enrolled, verified authenticator. {loading?'Checking eligibility…':'Contact your institution if this is unexpected.'}</p>}
  </section>
  <section className="grs-card" aria-labelledby="grs-security-activity-title"><div className="grs-security-card-title"><div><p className="grs-eyebrow">RECENT ACTIVITY</p><h2 id="grs-security-activity-title">Security activity</h2><p>Recent server-recorded events for your account only. No device tracking or secrets are displayed.</p></div></div>
   {securityEvents.length>0?<ul className="grs-security-events" aria-label="Recent security activity">{securityEvents.map((e,i)=><li key={e.kind+':'+e.at+':'+i}><strong>{eventLabels[e.kind]}</strong><time dateTime={e.at}>{dateTimeLabel(e.at)}</time></li>)}</ul>:<p className="grs-placeholder">{loading?'Loading recent activity…':loadError?'Activity is unavailable.':'No recorded security events to display.'}</p>}
  </section>
 </div>;
}
