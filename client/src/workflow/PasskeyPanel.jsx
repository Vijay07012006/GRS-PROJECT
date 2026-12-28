import {useEffect,useRef,useState} from 'react';
import {useNavigate} from 'react-router-dom';
import {apiFetch,clearIdentity} from '../lib/session';
import {passkeyBrowserError,passkeyCapable,registerPasskey} from '../lib/passkeys';
import './passkey-panel.css';

const root='/api/v2/account/passkeys';
const dateLabel=value=>value&&Number.isFinite(Date.parse(value))?new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(value)):'Not yet used';
function safeItems(data){
 if(!Array.isArray(data?.items)||data.items.length>8)throw Error('Invalid list');
 return data.items.map(row=>{
  if(typeof row?.id!=='string'||!row.id||row.id.length>1400||typeof row.label!=='string'||row.label.length>60)throw Error('Invalid passkey');
  return {id:row.id,label:row.label,createdAt:row.createdAt,lastUsedAt:row.lastUsedAt};
 });
}
function failure(response){
 if(response.status===429)return 'Too many attempts. Wait before trying again.';
 if(response.status===409)return 'The account or passkey changed, or the device limit was reached. Refresh before trying again.';
 if(response.status===404)return 'Passkeys are not enabled in this workspace.';
 if(response.status===401||response.status===403)return 'Verification was not confirmed. Check your current password and enter a fresh authenticator code.';
 return 'Passkey operation could not be confirmed.';
}
export default function PasskeyPanel({identity,onReauthenticate,disabled=false,onBusyChange,onChanged}){
 const navigate=useNavigate();
 const [items,setItems]=useState(null),[reload,setReload]=useState(0),[readError,setReadError]=useState(''),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const [mode,setMode]=useState(null),[label,setLabel]=useState(''),[password,setPassword]=useState(''),[code,setCode]=useState(''),[busy,setBusy]=useState(false);
 const action=useRef(null),focus=useRef(null),capable=passkeyCapable();
 useEffect(()=>{
  const controller=new AbortController();
  (async()=>{try{const r=await apiFetch(root,{signal:controller.signal});if(!r.ok)throw Error(r.status===404?'unsupported':'unavailable');const rows=safeItems(await r.json());if(!controller.signal.aborted){setItems(rows);setReadError('');}}catch(err){if(!controller.signal.aborted){setItems(null);setReadError(err.message==='unsupported'?'Passkeys are not enabled in this workspace.':'Passkey list is unavailable. Refresh Account & Security to try again.');}}})();
  return ()=>controller.abort();
 },[reload]);
 useEffect(()=>()=>action.current?.abort(),[]);
 useEffect(()=>{if(mode)focus.current?.focus();},[mode]);
 const refresh=()=>{setReadError('');setItems(null);setReload(n=>n+1);};
 const clearProof=()=>{setPassword('');setCode('');};
 const close=()=>{setMode(null);setLabel('');clearProof();setError('');};
 function begin(next){if(disabled||busy||action.current)return;setNotice('');setError('');clearProof();setLabel('');setMode(next);}
 const valid=typeof password==='string'&&password.length>0&&new TextEncoder().encode(password).length<=72&&/^\d{6}$/.test(code)&&(mode?.kind==='remove'||(label.trim().length>0&&label.trim().length<=60&&capable));
 async function perform(e){
  e.preventDefault();if(disabled||!valid||!mode||busy||action.current)return;
  const current=mode,controller=new AbortController();action.current=controller;setBusy(true);onBusyChange?.(true);setError('');setNotice('');
  const proof={currentPassword:password,code};clearProof();
  const post=(path,data)=>apiFetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data),signal:controller.signal});
  try{
   if(current.kind==='register'){
    const start=await post(root+'/register/options',{...proof,label:label.trim()});
    if(!start.ok){setError(failure(start));return;}
    // A fresh code was consumed by the server. Cancellation never reuses it.
    const response=await registerPasskey((await start.json())?.options,controller.signal);
    const complete=await post(root+'/register/verify',{response});
    if(!complete.ok){setError(failure(complete));return;}
    const result=await complete.json();
    if(!result?.item||typeof result.item.id!=='string')throw Error('Registration not confirmed');
    if(!controller.signal.aborted){close();setNotice('Passkey registered. You can use it with your assigned email at the next sign-in.');refresh();onChanged?.();}
   }else{
    const complete=await post(root+'/remove',{id:current.id,...proof});
    if(!complete.ok){setError(failure(complete));return;}
    const result=await complete.json();
    if(result?.removed!==true)throw Error('Removal not confirmed');
    if(!controller.signal.aborted){close();clearIdentity();if(onReauthenticate)onReauthenticate();else navigate(identity?.role==='Student'?'/login':'/admin-login',{replace:true});}
   }
  }catch(err){if(!controller.signal.aborted)setError(current.kind==='register'?passkeyBrowserError(err)+' Use a new authenticator code before retrying.':'Passkey removal could not be confirmed. Refresh your account before retrying.');}
  finally{if(action.current===controller){action.current=null;if(!controller.signal.aborted){setBusy(false);onBusyChange?.(false);}}}
 }
 return <section className="grs-passkey-panel" aria-labelledby="grs-passkey-heading">
  <div className="grs-passkey-header"><div><p className="grs-passkey-kicker">AUTHENTICATION</p><h3 id="grs-passkey-heading">Your passkeys</h3><p>Sign in with your device&apos;s screen lock, fingerprint, face unlock or a compatible security key. Your device keeps the credential private.</p></div><span className="grs-passkey-tag">WebAuthn</span></div>
  {!capable&&<p className="grs-passkey-info">A secure, passkey-capable browser is required to register a device. Existing passkeys can still be managed using your password and authenticator.</p>}
  {readError?<p className="grs-passkey-error" role="alert">{readError} <button type="button" className="grs-secondary" disabled={disabled||busy} onClick={refresh}>Retry</button></p>:items===null?<p role="status" className="grs-passkey-info">Loading passkeys…</p>:<>
   {items.length===0?<p className="grs-passkey-empty">No passkeys registered. Register a trusted authenticator to use passwordless sign-in.</p>:<ul className="grs-passkey-list">{items.map(item=><li key={item.id}><div><strong>{item.label}</strong><small>Added {dateLabel(item.createdAt)} · Last used {dateLabel(item.lastUsedAt)}</small></div><button type="button" className="grs-secondary" disabled={disabled||busy||mode!==null} onClick={()=>begin({kind:'remove',id:item.id,label:item.label})}>Remove</button></li>)}</ul>}
   {!mode&&items.length>=8&&<p className="grs-passkey-info">The account has eight passkeys. Remove an unused passkey before adding another.</p>}
   {!mode&&<button type="button" className="grs-primary" onClick={()=>begin({kind:'register'})} disabled={disabled||!capable||busy||items.length>=8}>Register a passkey</button>}
  </>}
  {notice&&<p className="grs-passkey-info" role="status">{notice}</p>}
  {mode&&<form className="grs-passkey-form" onSubmit={perform} aria-label={mode.kind==='register'?'Register a passkey':'Remove a passkey'}>
   <h4>{mode.kind==='register'?'Register a trusted authenticator':'Remove '+mode.label+'?'}</h4>
   <p>{mode.kind==='register'?'Verify your current password and a fresh six-digit authenticator code. Your browser will then prompt you to create a passkey.':'Removing this credential revokes all account sessions. You will need to sign in again with an available authentication method.'}</p>
   {mode.kind==='register'&&<label>Device label<input ref={focus} type="text" value={label} maxLength={60} required placeholder="e.g. My work laptop" onChange={e=>setLabel(e.target.value)} disabled={disabled||busy}/></label>}
   <label>Current password<input ref={mode.kind==='remove'?focus:null} type="password" autoComplete="current-password" value={password} required maxLength={72} onChange={e=>setPassword(e.target.value)} disabled={disabled||busy}/></label>
   <label>Fresh authenticator code<input type="text" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required value={code} onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,''))} disabled={disabled||busy}/></label>
   <p className="grs-passkey-info">Authenticator codes are one-time. If you just signed in or changed your security settings, wait for the next code before continuing.</p>
   {error&&<p className="grs-passkey-error" role="alert">{error}</p>}
   <div className="grs-passkey-actions"><button type="submit" className="grs-primary" disabled={disabled||busy||!valid}>{busy?'Verifying…':mode.kind==='register'?'Verify and register':'Remove passkey and sign out'}</button><button type="button" className="grs-secondary" onClick={close} disabled={disabled||busy}>Cancel</button></div>
  </form>}
  <p className="grs-passkey-info">Passkeys are specific to this website. Keep your authenticator available for account security changes and recovery.</p>
 </section>;
}
