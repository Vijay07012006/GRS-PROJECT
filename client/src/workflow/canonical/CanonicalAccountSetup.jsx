import {useEffect,useId,useRef,useState} from 'react';
import EnrollmentQr from '../../Components/EnrollmentQr.jsx';
import {accountPasswordValid,accountSetupError,parseAccountApproval,performAccountSetup} from './accountSetupProtocol.js';
import './canonical-invitation.css';
import './canonical-account-setup.css';

const copy=Object.freeze({
 entry:'Use the exact private, independently signed approval from your school. No public registration or self-selected role.',
 existing:'An existing setup session cannot be safely resumed because its approval or authenticator material is unavailable in this tab. Revoke that setup before requesting a new approved receipt.',
 awaiting_code:'The controlled mailbox request was accepted. This does not confirm delivery or create an account. Check your configured mailbox.',
 verified:'Mailbox ownership confirmed. Set up the local authenticator and choose a strong password. An account has not been created yet.',
 completing:'Confirming account setup. The private enrollment material has been cleared from this screen.',
 locked:'Mailbox verification locked. The setup cannot continue.',
 expired:'The setup window has expired according to the displayed deadline. The private authenticator material was cleared. Ask the school operator about a new signed approval.',
 uncertain:'The server outcome could not be confirmed. No automatic retry, new role or access is assumed.',
 revoked:'The server confirmed that the setup was revoked. Ask your school operator if another signed approval is needed.',
 created:'The server confirmed your global account was created. Account setup grants no staff role, student enrollment or school access. Sign in independently to continue the appropriate approved workflow.'
});
const sensitive=['approval','code','password','confirmation','authenticatorCode'];
function SetupFlow({transport,hasExistingCeremony,onSignIn}){
 const [phase,setPhase]=useState(()=>({state:hasExistingCeremony?'existing':'entry'})),[show,setShow]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const privateSetup=useRef(null),active=useRef(null),focus=useRef(null),heading=useId();
 function clearPrivate(){privateSetup.current=null;setShow(null);}
 useEffect(()=>()=>{privateSetup.current=null;active.current?.abort();active.current=null;},[]);
 useEffect(()=>{if(phase.state!=='entry')focus.current?.focus();},[phase]);
 useEffect(()=>{
  if(!['awaiting_code','verified'].includes(phase.state)||!phase.expiresAt)return;
  const timer=setTimeout(()=>{
   active.current?.abort();active.current=null;privateSetup.current=null;setShow(null);setBusy(false);setPhase({state:'expired'});
  },Math.max(0,Math.min(Date.parse(phase.expiresAt)-Date.now(),300000)));
  return()=>clearTimeout(timer);
 },[phase.state,phase.expiresAt]);
 async function submit(action,event){
  event?.preventDefault();if(active.current)return;
  const form=event?.currentTarget,values=form?Object.fromEntries(new FormData(form)):{},fields={};
  for(const name of sensitive){const input=form?.elements.namedItem(name);if(input)input.value='';}
  setError('');
  // A local input validation failure does not consume the ceremony, but
  // all newly typed proofs are cleared regardless.
  let approval;
  try{
   if(action==='prepare'){approval=parseAccountApproval(values.approval);fields.approval=approval;}
   if(action==='verify')fields.code=values.code;
   if(action==='complete'){
    if(!accountPasswordValid(values.password,values.confirmation)||!/^\d{6}$/.test(values.authenticatorCode??'')){setShow(null);setError('Use matching passwords of at least 16 characters and at most 72 UTF-8 bytes, and a six-digit authenticator code.');return;}
    fields.password=values.password;fields.authenticatorCode=values.authenticatorCode;
   }
  }catch(e){setError(accountSetupError(e?.code));return;}
  const controller=new AbortController();let previous=privateSetup.current;
  const expected=previous?{institutionId:previous.institutionId,purpose:previous.purpose}:undefined;
  active.current=controller;setBusy(true);setShow(null);
  // Complete clears the server cookie before attempting the action; never
  // keep the enrollment seed or pretend a failed completion is retryable.
  if(action==='complete'){
   privateSetup.current=null;previous=null;setPhase({state:'completing'});
  }
  if(action==='revoke'){clearPrivate();previous=null;}
  try{
   const receipt=await performAccountSetup(transport,action,fields,{signal:controller.signal,expected});
   if(controller.signal.aborted)return;
   if(action==='prepare'){
    const {email,institutionId,purpose}=approval.payload;
    privateSetup.current={email,institutionId,purpose,expiresAt:receipt.expiresAt,setupKey:null};
    setPhase({state:'awaiting_code',expiresAt:receipt.expiresAt});
   }else if(action==='verify'){
    if(receipt.state==='verified'&&previous){privateSetup.current={...previous,setupKey:receipt.setupKey};setPhase({state:'verified',expiresAt:previous.expiresAt});}
    else if(receipt.state==='awaiting_code'&&previous)setPhase({state:'awaiting_code',expiresAt:previous.expiresAt,attemptsRemaining:receipt.attemptsRemaining});
    else if(receipt.state==='locked'){clearPrivate();setPhase({state:'locked'});}
    else{clearPrivate();setPhase({state:'uncertain',mayRevoke:true});}
   }else if(action==='complete'){
    clearPrivate();setPhase({state:'created',purpose:receipt.purpose});
   }else{clearPrivate();setPhase({state:'revoked'});}
  }catch(e){
   if(!controller.signal.aborted){
    clearPrivate();setError(accountSetupError(e?.code));setPhase({state:'uncertain',mayRevoke:action==='prepare'||action==='verify'});
   }
  }finally{
   for(const name of sensitive){delete values[name];delete fields[name];}
   approval=null;
   if(active.current===controller){active.current=null;setBusy(false);}
  }
 }
 function reveal(kind){
  if(show?.kind===kind){setShow(null);return;}
  const current=privateSetup.current;
  if(!current?.setupKey)return;
  setShow(kind==='qr'?{kind,email:current.email,setupKey:current.setupKey}:{kind,setupKey:current.setupKey});
 }
 const isPrivate=phase.state==='verified';
 const canRevoke=['existing','awaiting_code','verified'].includes(phase.state)||phase.state==='uncertain'&&phase.mayRevoke;
 return <section className="grs-canonical grs-account-setup" aria-labelledby={heading} aria-busy={busy}>
  <header><p className="grs-eyebrow">PRIVATE CANONICAL ACCOUNT PILOT</p><h2 id={heading}>Set up your approved account</h2><p>Verified account identity is separate from school roles. No real school data or public registration.</p></header>
  {error&&<p role="alert" className="grs-error">{error}</p>}
  <div className="grs-canonical-receipt" role="status" aria-live="polite" tabIndex={-1} ref={focus}><strong>{copy[phase.state]}</strong>
   {phase.expiresAt&&<p>Setup deadline: <time dateTime={phase.expiresAt}>{new Date(phase.expiresAt).toLocaleString()}</time>. The server enforces the actual validity.</p>}
   {Number.isSafeInteger(phase.attemptsRemaining)&&<p>Attempts remaining: {phase.attemptsRemaining}</p>}
   {phase.state==='created'&&<p>Approved account purpose: {phase.purpose==='staff-account'?'Staff account':'Student account'}. This is not a role or enrollment.</p>}
  </div>
  {phase.state==='entry'&&<form className="grs-form" aria-label="Submit signed account approval" onSubmit={e=>void submit('prepare',e)}>
   <label>Signed school account approval (private)<input name="approval" type="password" autoComplete="off" spellCheck={false} required maxLength={4096} disabled={busy}/></label>
   <small>Paste the exact signed JSON provided privately by the school authority. Do not edit it or share it in chat. Email and account purpose are fixed by that receipt; the server verifies it.</small>
   <button className="grs-primary" disabled={busy}>{busy?'Confirming…':'Request mailbox verification code'}</button>
  </form>}
  {phase.state==='awaiting_code'&&<form className="grs-form" aria-label="Verify setup mailbox" onSubmit={e=>void submit('verify',e)}>
   <label>Mailbox verification code<input name="code" type="password" required pattern="[0-9]{6}" inputMode="numeric" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
   <button className="grs-primary" disabled={busy}>{busy?'Verifying…':'Verify mailbox code'}</button>
  </form>}
  {isPrivate&&<div className="grs-account-private">
   <h3>Connect your authenticator</h3><p>Keep the QR and manual key private. They are both the same local time-based enrollment. Reveal only on your own device, then hide them.</p>
   <div className="grs-buttons"><button className="grs-secondary" type="button" aria-expanded={show?.kind==='qr'} onClick={()=>reveal('qr')} disabled={busy}>{show?.kind==='qr'?'Hide QR code':'Show QR code'}</button><button className="grs-secondary" type="button" aria-expanded={show?.kind==='key'} onClick={()=>reveal('key')} disabled={busy}>{show?.kind==='key'?'Hide setup key':'Show setup key'}</button></div>
   {show?.kind==='qr'&&<div className="grs-account-qr"><EnrollmentQr email={show.email} setupKey={show.setupKey}/></div>}
   {show?.kind==='key'&&<label className="grs-form">Private authenticator setup key<input readOnly type="text" autoComplete="off" spellCheck={false} value={show.setupKey}/></label>}
   <form className="grs-form" aria-label="Complete approved account setup" onSubmit={e=>void submit('complete',e)}>
    <label>New account password<input name="password" type="password" required minLength={16} maxLength={72} autoComplete="new-password" disabled={busy}/></label>
    <label>Confirm new account password<input name="confirmation" type="password" required minLength={16} maxLength={72} autoComplete="new-password" disabled={busy}/></label>
    <small>At least 16 characters and at most 72 UTF-8 bytes. Use a unique private passphrase.</small>
    <label>Authenticator code<input name="authenticatorCode" type="password" required inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
    <p>Completion closes the setup session even when the server cannot confirm the request. Check the password and current authenticator code first.</p><button className="grs-primary" disabled={busy}>{busy?'Creating…':'Create approved account'}</button>
   </form>
  </div>}
  {canRevoke&&<button className="grs-secondary grs-account-revoke" type="button" disabled={busy} onClick={()=>void submit('revoke')}>Revoke private setup</button>}
  {(phase.state==='created'||phase.state==='uncertain'&&!phase.mayRevoke)&&typeof onSignIn==='function'&&<button type="button" className="grs-primary" disabled={busy} onClick={onSignIn}>Go to separate sign-in</button>}
 </section>;
}
// No public routing or default transport. A reviewed private pilot shell
// supplies a current setup capability and explicitly opts into this component.
export default function CanonicalAccountSetup({pilotEnabled=false,transport,hasExistingCeremony=false,setupEpoch,onSignIn}){
 if(pilotEnabled!==true||typeof transport!=='function'||!Number.isSafeInteger(setupEpoch)||setupEpoch<0)return <p role="status" className="grs-placeholder">Canonical account setup is unavailable in this workspace.</p>;
 return <SetupFlow key={setupEpoch} transport={transport} hasExistingCeremony={hasExistingCeremony===true} onSignIn={onSignIn}/>;
}
