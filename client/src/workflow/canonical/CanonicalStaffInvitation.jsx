import {useEffect,useId,useRef,useState} from 'react';
import {invitationErrorMessage,opaqueId,performInvitationAction,staffInviteRoles} from './staffInvitationProtocol';
import './canonical-invitation.css';

const labels=Object.freeze({Triage:'Triage coordinator',Resolver:'Resolution officer',Supervisor:'Supervisor',Auditor:'Auditor'});
const proofNames=['currentPassword','authenticatorCode','code'];
function ProofFields({busy}){
 return <>
  <label>Current account password<input type="password" name="currentPassword" required maxLength={72} autoComplete="current-password" disabled={busy}/></label>
  <label>Fresh authenticator code<input type="password" name="authenticatorCode" required pattern="[0-9]{6}" inputMode="numeric" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
  <small>Use a new authenticator code for each protected action. Your password and codes are not retained by this form.</small>
 </>;
}
function InvitationSummary({receipt,receiptRef}){
 if(!receipt)return null;
 return <div ref={receiptRef} tabIndex={-1} className="grs-canonical-receipt" role="status" aria-live="polite">
  <strong>{receipt.state==='awaiting_code'?'Invitation prepared. The simulated delivery was accepted, not proof of receipt.':receipt.state==='delivery_failed'?'Delivery was not confirmed. No further automatic attempt will be made.':receipt.state==='email_verified'?'Invited mailbox verified. Membership is not yet active.':receipt.state==='accepted'?'The server confirmed the invitation was accepted.':receipt.state==='revoked'?'The server confirmed the invitation was revoked.':'Invitation status unavailable.'}</strong>
  <dl><div><dt>Operational role</dt><dd>{labels[receipt.role]}</dd></div><div><dt>Invitation reference</dt><dd><code>{receipt.invitationId}</code></dd></div><div><dt>Expires</dt><dd><time dateTime={receipt.expiresAt}>{new Date(receipt.expiresAt).toLocaleString()}</time></dd></div></dl>
  {receipt.state==='accepted'&&<p>Refresh your verified school context before accessing operational features.</p>}
 </div>;
}
function StaffInvitationFlow({institutionId,institutionName,intent,transport}){
 const [receipt,setReceipt]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const active=useRef(null),receiptFocus=useRef(null),headingId=useId();
 useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
 useEffect(()=>{if(receipt)receiptFocus.current?.focus();},[receipt]);
 async function submit(event,action){
  event.preventDefault();if(active.current)return;
  const form=event.currentTarget,values=Object.fromEntries(new FormData(form));
  // Clear all credential fields from the DOM synchronously, even on validation
  // failures. Never copy them into state or retain them in a receipt.
  for(const name of proofNames){const input=form.elements.namedItem(name);if(input)input.value='';}
  const fields={institutionId,currentPassword:values.currentPassword,authenticatorCode:values.authenticatorCode};
  if(action==='issue')Object.assign(fields,{targetEmail:values.targetEmail.trim().toLowerCase(),role:values.role});
  if(action==='verify')Object.assign(fields,{invitationId:values.invitationId.trim(),code:values.code});
  if((action==='accept'||action==='revoke')&&receipt)Object.assign(fields,{invitationId:receipt.invitationId,expectedRevision:receipt.revision});
  const controller=new AbortController();active.current=controller;setError('');setBusy(true);
  try{const response=await performInvitationAction(transport,action,fields,controller.signal);if(!controller.signal.aborted)setReceipt(response);}
  catch(e){if(!controller.signal.aborted)setError(invitationErrorMessage(e?.code));}
  finally{for(const name of proofNames){delete values[name];delete fields[name];}if(active.current===controller){active.current=null;setBusy(false);}}
 }
 const owner=intent==='issue',canRevoke=owner&&receipt?.state==='awaiting_code',canAccept=!owner&&receipt?.state==='email_verified',terminal=['accepted','revoked','delivery_failed'].includes(receipt?.state);
 return <section className="grs-canonical" aria-labelledby={headingId} aria-busy={busy}>
  <header><p className="grs-eyebrow">DISPOSABLE IDENTITY FIXTURE ONLY</p><h2 id={headingId}>{owner?'Issue a school staff invitation':'Verify and accept an invitation'}</h2><p>{institutionName||'Selected school'} · No real mail or school records. All authority is independently verified by the server.</p></header>
  {error&&<p role="alert" className="grs-error">{error}</p>}
  <InvitationSummary receipt={receipt} receiptRef={receiptFocus}/>
  {!receipt&&owner&&<form key="issue" aria-label="Issue staff invitation" className="grs-form" onSubmit={e=>void submit(e,'issue')}>
   <label>Invited staff email<input type="email" name="targetEmail" required maxLength={254} autoComplete="off" disabled={busy} placeholder="staff@example.invalid"/></label>
   <small>Only existing synthetic identities may be invited by this fixture.</small>
   <label>Operational role<select name="role" defaultValue="Resolver" disabled={busy}>{staffInviteRoles.map(role=><option key={role} value={role}>{labels[role]}</option>)}</select></label>
   <ProofFields busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Confirming…':'Issue invitation'}</button>
  </form>}
  {!receipt&&!owner&&<form key="verify" aria-label="Verify invited mailbox" className="grs-form" onSubmit={e=>void submit(e,'verify')}>
   <label>Invitation reference<input name="invitationId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false} disabled={busy}/></label>
   <label>Email verification code<input type="password" name="code" required pattern="[0-9]{6}" inputMode="numeric" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
   <ProofFields busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Verifying…':'Verify invited mailbox'}</button>
  </form>}
  {canAccept&&<form key="accept" aria-label="Accept verified invitation" className="grs-form" onSubmit={e=>void submit(e,'accept')}><p>The invitation's school, role and revision are fixed by the server receipt. Prove your current account again to accept.</p><ProofFields busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Accepting…':'Accept verified invitation'}</button></form>}
  {canRevoke&&<form key="revoke" aria-label="Revoke issued invitation" className="grs-form" onSubmit={e=>void submit(e,'revoke')}><p>Revoke this exact issued invitation if it is still current. A changed invitation requires renewed server information; no silent retry.</p><ProofFields busy={busy}/><button className="grs-secondary" disabled={busy}>{busy?'Revoking…':'Revoke issued invitation'}</button></form>}
  {terminal&&<p className="grs-placeholder">This operation is closed. Start a new authorized workflow from the school operator's workspace if needed.</p>}
 </section>;
}
// Deliberately not mounted by App or the public demo. The caller must inject
// its reviewed same-origin fixture transport and a current verified scope.
export default function CanonicalStaffInvitation({fixtureEnabled=false,institutionId,institutionName,intent,sessionEpoch,transport}){
 if(fixtureEnabled!==true||!opaqueId(institutionId)||!['issue','accept'].includes(intent)||typeof transport!=='function'||!Number.isSafeInteger(sessionEpoch)||sessionEpoch<0)return <p className="grs-placeholder" role="status">Canonical onboarding is unavailable in this workspace.</p>;
 return <StaffInvitationFlow key={institutionId+':'+intent+':'+sessionEpoch} institutionId={institutionId} institutionName={institutionName} intent={intent} transport={transport}/>;
}
