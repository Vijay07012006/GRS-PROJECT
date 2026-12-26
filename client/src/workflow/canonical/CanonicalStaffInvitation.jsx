import {useEffect,useId,useRef,useState} from 'react';
import {invitationErrorMessage,opaqueId,performInvitationAction,staffInviteRoles} from './staffInvitationProtocol';
import './canonical-invitation.css';

const labels=Object.freeze({Triage:'Triage coordinator',Resolver:'Resolution officer',Supervisor:'Supervisor',Auditor:'Auditor'});
const proofNames=['currentPassword','authenticatorCode','code'];
function ProofFields({busy,owner,explicit}){
 const account=explicit?(owner?'school owner':'invited staff'):'account';
 return <>
  <label>Current {account} password<input type="password" name="currentPassword" required maxLength={72} autoComplete="current-password" disabled={busy}/></label>
  <label>{explicit&&owner?'Fresh owner authenticator code':explicit?'Fresh invited staff authenticator code':'Fresh authenticator code'}<input type="password" name="authenticatorCode" required pattern="[0-9]{6}" inputMode="numeric" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
  <small>Use a new authenticator code for each protected action. Your password and codes are not retained by this form.</small>
 </>;
}
const stateLabels=Object.freeze({
 prepared:'Invitation reserved. Delivery has not been confirmed.',
 awaiting_code:'Invitation prepared. The simulated delivery was accepted, not proof of receipt.',
 delivery_failed:'Delivery was not confirmed. No further automatic attempt will be made.',
 email_verified:'Invited mailbox verified. Membership is not yet active.',
 accepted:'The server confirmed the invitation was accepted.',
 revoked:'The server confirmed the invitation was revoked.',
 locked:'The server closed this mailbox challenge after unsuccessful verification.'
});
const hasStatus=receipt=>typeof receipt?.mailboxCodeUsable==='boolean'&&typeof receipt?.invitationExpired==='boolean';
function InvitationSummary({receipt,receiptRef,statusEnabled,owner}){
 if(!receipt)return null;
 const observed=hasStatus(receipt);
 return <div ref={receiptRef} tabIndex={-1} className="grs-canonical-receipt" role="status" aria-live="polite">
  <strong>{stateLabels[receipt.state]||'Invitation status unavailable.'}</strong>
  <dl><div><dt>Operational role</dt><dd>{labels[receipt.role]}</dd></div><div><dt>Invitation reference</dt><dd><code>{receipt.invitationId}</code></dd></div><div><dt>{statusEnabled?'Invitation deadline':'Expires'}</dt><dd><time dateTime={receipt.expiresAt}>{new Date(receipt.expiresAt).toLocaleString()}</time></dd></div>{statusEnabled&&<><div><dt>Server revision</dt><dd>{receipt.revision}</dd></div>{observed&&receipt.mailboxExpiresAt&&<div><dt>Mailbox code deadline</dt><dd><time dateTime={receipt.mailboxExpiresAt}>{new Date(receipt.mailboxExpiresAt).toLocaleString()}</time></dd></div>}</>}</dl>
  {statusEnabled&&<p>The invitation lasts up to 24 hours; its separate mailbox code lasts only 10 minutes after issuance. Save the invitation reference privately to reopen this status after signing out.</p>}
  {observed&&receipt.invitationExpired&&<p>The server confirms the invitation deadline has expired.</p>}
  {observed&&receipt.state==='awaiting_code'&&!receipt.mailboxCodeUsable&&<p className="grs-canonical-warning">The server confirms this mailbox code is no longer usable. {owner?'Revoke this invitation, then explicitly issue a new one.':'Ask the school owner to revoke it and issue a new invitation. Do not keep trying the old code.'}</p>}
  {statusEnabled&&!observed&&receipt.state==='awaiting_code'&&<p>Refresh the invitation status to confirm its current mailbox deadline before continuing.</p>}
  {receipt.state==='accepted'&&<p>Refresh your verified school context before accessing operational features.</p>}
 </div>;
}
function StaffInvitationFlow({institutionId,institutionName,intent,transport,statusEnabled}){
 const [receipt,setReceipt]=useState(null),[reference,setReference]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const active=useRef(null),receiptFocus=useRef(null),headingId=useId();
 useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
 useEffect(()=>{if(receipt)receiptFocus.current?.focus();},[receipt]);
 async function submit(event,action){
  event.preventDefault();if(active.current)return;
  const form=event.currentTarget,values=Object.fromEntries(new FormData(form));
  // Clear credentials synchronously, including on failed validation.
  for(const name of proofNames){const input=form.elements.namedItem(name);if(input)input.value='';}
  const fields=action==='status'?{institutionId,invitationId:String(values.reference??reference).trim()}:{institutionId,currentPassword:values.currentPassword,authenticatorCode:values.authenticatorCode};
  if(action==='issue')Object.assign(fields,{targetEmail:values.targetEmail.trim().toLowerCase(),role:values.role});
  if(action==='verify')Object.assign(fields,{invitationId:receipt?.invitationId||values.invitationId.trim(),code:values.code});
  if((action==='accept'||action==='revoke')&&receipt)Object.assign(fields,{invitationId:receipt.invitationId,expectedRevision:receipt.revision});
  const controller=new AbortController();active.current=controller;setError('');setBusy(true);
  if(action==='status'){setReference(fields.invitationId);setReceipt(null);}
  try{const response=await performInvitationAction(transport,action,fields,controller.signal);if(!controller.signal.aborted){setReceipt(response);if(statusEnabled)setReference(response.invitationId);}}
  catch(e){if(!controller.signal.aborted)setError(invitationErrorMessage(e?.code));}
  finally{for(const name of proofNames){delete values[name];delete fields[name];}if(active.current===controller){active.current=null;setBusy(false);}}
 }
 const owner=intent==='issue',observed=hasStatus(receipt);
 const canRevoke=owner&&(statusEnabled?['prepared','awaiting_code','email_verified'].includes(receipt?.state):receipt?.state==='awaiting_code');
 const canAccept=!owner&&receipt?.state==='email_verified'&&(!observed||!receipt.invitationExpired);
 const canVerify=!owner&&(!receipt||statusEnabled&&receipt.state==='awaiting_code'&&observed&&receipt.mailboxCodeUsable&&!receipt.invitationExpired);
 const terminal=['accepted','revoked','delivery_failed','locked'].includes(receipt?.state);
 return <section className="grs-canonical" aria-labelledby={headingId} aria-busy={busy}>
  <header><p className="grs-eyebrow">DISPOSABLE IDENTITY FIXTURE ONLY</p><h2 id={headingId}>{owner?'Issue a school staff invitation':'Verify and accept an invitation'}</h2><p>{institutionName||'Selected school'} · No real mail or school records. All authority is independently verified by the server.</p>{statusEnabled&&<p><strong>{owner?'Signed in as the school owner?':'Signed in as the invited staff account?'}</strong> {owner?'Use the owner’s password and authenticator for issue/revoke, not the invitee’s credentials.':'Use your own invited staff password and authenticator. The owner’s credentials cannot verify or accept your invitation.'}</p>}</header>
  {error&&<p role="alert" className="grs-error">{error}</p>}
  {statusEnabled&&<form key="status" aria-label="Look up existing invitation" className="grs-form" onSubmit={e=>void submit(e,'status')}>
   <label>Existing invitation reference<input name="reference" value={reference} onChange={e=>{setReference(e.target.value);if(receipt&&receipt.invitationId!==e.target.value) setReceipt(null);}} required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false} disabled={busy}/></label>
   <small>Load or refresh this exact invitation using your current signed-in account. No password, code, resend or role grant is needed just to read status.</small>
   <button className="grs-secondary" disabled={busy}>{busy?'Checking…':receipt?'Refresh invitation status':'Look up invitation status'}</button>
  </form>}
  <InvitationSummary receipt={receipt} receiptRef={receiptFocus} statusEnabled={statusEnabled} owner={owner}/>
  {!receipt&&owner&&<form key="issue" aria-label="Issue staff invitation" className="grs-form" onSubmit={e=>void submit(e,'issue')}>
   <label>Invited staff email<input type="email" name="targetEmail" required maxLength={254} autoComplete="off" disabled={busy} placeholder="staff@example.invalid"/></label>
   <small>Only existing synthetic identities may be invited by this fixture.{statusEnabled?' If this recipient already has an outstanding invitation, look it up by its reference and explicitly revoke it first.':''}</small>
   <label>Operational role<select name="role" defaultValue="Resolver" disabled={busy}>{staffInviteRoles.map(role=><option key={role} value={role}>{labels[role]}</option>)}</select></label>
   <ProofFields busy={busy} owner={owner} explicit={statusEnabled}/><button className="grs-primary" disabled={busy}>{busy?'Confirming…':'Issue invitation'}</button>
  </form>}
  {canVerify&&<form key="verify" aria-label="Verify invited mailbox" className="grs-form" onSubmit={e=>void submit(e,'verify')}>
   {!receipt&&<label>Invitation reference<input name="invitationId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false} disabled={busy}/></label>}
   <label>Email verification code<input type="password" name="code" required pattern="[0-9]{6}" inputMode="numeric" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label>
   <ProofFields busy={busy} owner={owner} explicit={statusEnabled}/><button className="grs-primary" disabled={busy}>{busy?'Verifying…':'Verify invited mailbox'}</button>
  </form>}
  {canAccept&&<form key="accept" aria-label="Accept verified invitation" className="grs-form" onSubmit={e=>void submit(e,'accept')}><p>The invitation's school, role and revision are fixed by the server receipt. Prove your current account again to accept.</p><ProofFields busy={busy} owner={owner} explicit={statusEnabled}/><button className="grs-primary" disabled={busy}>{busy?'Accepting…':'Accept verified invitation'}</button></form>}
  {canRevoke&&<form key="revoke" aria-label="Revoke issued invitation" className="grs-form" onSubmit={e=>void submit(e,'revoke')}><p>Revoke this exact issued invitation if it is still current. A changed invitation requires renewed server information; no silent retry.</p><ProofFields busy={busy} owner={owner} explicit={statusEnabled}/><button className="grs-secondary" disabled={busy}>{busy?'Revoking…':'Revoke issued invitation'}</button></form>}
  {terminal&&<p className="grs-placeholder">This operation is closed. Start a new authorized workflow from the school operator's workspace if needed.</p>}
  {statusEnabled&&terminal&&owner&&<button type="button" className="grs-primary" disabled={busy} onClick={()=>{setReceipt(null);setReference('');setError('');}}>Issue another invitation</button>}
 </section>;
}
// Old disposable fixture defaults to its original POST-only flow. Only a
// reviewed canonical same-origin preview transport opts into status lookup.
export default function CanonicalStaffInvitation({fixtureEnabled=false,statusEnabled=false,institutionId,institutionName,intent,sessionEpoch,transport}){
 if(fixtureEnabled!==true||!opaqueId(institutionId)||!['issue','accept'].includes(intent)||typeof transport!=='function'||!Number.isSafeInteger(sessionEpoch)||sessionEpoch<0)return <p className="grs-placeholder" role="status">Canonical onboarding is unavailable in this workspace.</p>;
 return <StaffInvitationFlow key={institutionId+':'+intent+':'+sessionEpoch} institutionId={institutionId} institutionName={institutionName} intent={intent} transport={transport} statusEnabled={statusEnabled===true}/>;
}
