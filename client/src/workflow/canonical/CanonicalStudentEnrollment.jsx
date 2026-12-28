import {useEffect,useId,useRef,useState} from 'react';
import {opaqueId} from './staffInvitationProtocol.js';
import {consistentEnrollmentReceipt,enrollmentErrorMessage,parseEnrollmentEligibility,performEnrollmentAction} from './studentEnrollmentProtocol.js';
import './canonical-invitation.css';
import './canonical-student-enrollment.css';

const descriptions=Object.freeze({
 prepared:'Your application is recorded. Delivery has not been confirmed.',
 awaiting_code:'The controlled delivery request was accepted. Check your private mailbox; acceptance is not delivery or enrollment.',
 delivery_failed:'Delivery could not be confirmed. Contact the authorized school operator before another attempt.',
 email_verified:'Mailbox ownership confirmed. The independent school eligibility review is still required.',
 locked:'Verification is locked. Follow the school’s verified recovery process.',
 review_approved:'The server confirms independent eligibility approval. The applicant must still activate with fresh proof and the same signed receipt.',
 review_denied:'The server confirms eligibility was denied. No enrollment or role was granted.',
 enrollment_activated:'The server confirms enrollment activation. Only a fresh role-context check confirms current access.'
});
const secretNames=['currentPassword','authenticatorCode','code','eligibility'];
function AccountProof({busy}){
 return <>
  <label>Current account password<input name="currentPassword" type="password" autoComplete="current-password" required maxLength={72} disabled={busy}/></label>
  <label>Fresh authenticator code<input name="authenticatorCode" type="password" inputMode="numeric" autoComplete="one-time-code" required pattern="[0-9]{6}" maxLength={6} disabled={busy}/></label>
  <small>Use a fresh code for each action. Your account proof is cleared immediately on submit.</small>
 </>;
}
function EligibilityProof({busy}){
 return <><label>Signed school eligibility receipt (private)<input name="eligibility" type="password" required autoComplete="off" spellCheck={false} maxLength={8192} disabled={busy}/></label><small>Paste the exact signed JSON provided privately by the independent school records authority. Do not edit it or share it in chat. The server, not this form, validates the signature and decision.</small></>;
}
function EnrollmentReceipt({receipt,focusRef}){
 if(!receipt)return null;
 const terminal=['delivery_failed','locked','review_denied'].includes(receipt.state);
 const stage=receipt.state==='enrollment_activated'?4:receipt.state==='review_approved'?3:receipt.state==='review_denied'?2:receipt.state==='email_verified'?2:['awaiting_code','delivery_failed','locked'].includes(receipt.state)?1:0;
 return <section className="grs-canonical-receipt grs-student-receipt" role="status" aria-live="polite" tabIndex={-1} ref={focusRef}>
  <strong>{descriptions[receipt.state]}</strong>
  <ol className="grs-enrollment-steps" aria-label="Confirmed enrollment progress">
   {['Application','Mailbox proof','School eligibility','Activation'].map((label,index)=><li key={label} className={index+1<=stage?'is-confirmed':''} aria-current={!terminal&&index===stage?'step':undefined}><span aria-hidden="true">{index+1<=stage?'✓':index+1}</span>{label}</li>)}
  </ol>
  <dl><div><dt>Private pending reference</dt><dd><code>{receipt.pendingId}</code></dd></div><div><dt>Server revision</dt><dd>{receipt.revision}</dd></div></dl>
  <p>Save the pending reference privately if you need to resume. Never use it as a password or proof of access.</p>
 </section>;
}
function EnrollmentFlow({institutionId,departmentId,institutionName,departmentName,intent,transport}){
 const [receipt,setReceipt]=useState(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[roleContext,setRoleContext]=useState(null);
 const active=useRef(null),receiptFocus=useRef(null),roleFocus=useRef(null),headingId=useId();
 useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
 useEffect(()=>{if(receipt)receiptFocus.current?.focus();},[receipt]);
 useEffect(()=>{if(roleContext)roleFocus.current?.focus();},[roleContext]);
 const reviewer=intent==='reviewer';
 async function perform(action,event){
  event?.preventDefault();if(active.current)return;
  const form=event?.currentTarget,values=form?Object.fromEntries(new FormData(form)):{};
  for(const name of secretNames){const input=form?.elements.namedItem(name);if(input)input.value='';}
  const fields={institutionId,departmentId};
  if(action==='status')fields.pendingId=receipt?.pendingId??String(values.pendingId??'').trim();
  if(action==='verify'||action==='review'||action==='activate')fields.pendingId=receipt?.pendingId;
  if(['begin','verify','review','activate'].includes(action))Object.assign(fields,{currentPassword:values.currentPassword,authenticatorCode:values.authenticatorCode});
  if(action==='verify')fields.code=values.code;
  if(action==='review'||action==='activate')fields.expectedRevision=receipt?.revision;
  const controller=new AbortController();active.current=controller;setBusy(true);setError('');setRoleContext(null);
  try{
   if(action==='review'||action==='activate')fields.eligibility=parseEnrollmentEligibility(values.eligibility);
   const result=await performEnrollmentAction(transport,action,fields,controller.signal);
   if(controller.signal.aborted)return;
   if(action==='context'){
    if(receipt?.enrollmentId&&result.enrollmentId!==receipt.enrollmentId)throw Object.assign(new Error(),{code:'REQUEST_UNAVAILABLE'});
    setRoleContext(result);
   }else{
    if(!consistentEnrollmentReceipt(receipt,result))throw Object.assign(new Error(),{code:'REQUEST_UNAVAILABLE'});
    // A read-only status excludes enrollmentId; preserve the previously
    // confirmed activation reference only for this exact pending record.
    const next=result.state==='enrollment_activated'&&receipt?.enrollmentId&&!result.enrollmentId?{...result,enrollmentId:receipt.enrollmentId}:result;
    setReceipt(next);
   }
  }catch(e){if(!controller.signal.aborted)setError(enrollmentErrorMessage(e?.code));}
  finally{for(const name of secretNames){delete values[name];delete fields[name];}if(active.current===controller){active.current=null;setBusy(false);}}
 }
 const canVerify=!reviewer&&receipt?.state==='awaiting_code',canReview=reviewer&&receipt?.state==='email_verified',canActivate=!reviewer&&receipt?.state==='review_approved',canContext=!reviewer&&receipt?.state==='enrollment_activated';
 const canStart=!reviewer&&!receipt;
 return <section className="grs-canonical grs-student-enrollment" aria-labelledby={headingId} aria-busy={busy}>
  <header><p className="grs-eyebrow">PRIVATE CANONICAL PILOT</p><h2 id={headingId}>{reviewer?'Review student eligibility':'Apply for student enrollment'}</h2><p>{institutionName||'Selected school'} · {departmentName||'Selected department'}. The server verifies every action independently. No real school data or public registration.</p></header>
  {error&&<p role="alert" className="grs-error">{error}</p>}
  <EnrollmentReceipt receipt={receipt} focusRef={receiptFocus}/>
  {!receipt&&<>
   {canStart&&<form className="grs-form grs-enrollment-action" aria-label="Start enrollment mailbox proof" onSubmit={e=>void perform('begin',e)}><h3>Start mailbox proof</h3><p>The server uses the signed-in account’s verified address; no email or role override is accepted. Review and activation are separate.</p><AccountProof busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Confirming…':'Request mailbox code'}</button></form>}
   <form className="grs-form grs-enrollment-action" aria-label={reviewer?'Find pending eligibility application':'Resume pending enrollment'} onSubmit={e=>void perform('status',e)}><h3>{reviewer?'Open a pending application':'Resume an application'}</h3><label>Pending reference<input name="pendingId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false} disabled={busy}/></label><small>Use a reference issued privately for this exact school and department. The server restricts status to the current recipient or authorized owner.</small><button className="grs-secondary" disabled={busy}>{busy?'Checking…':'Check application status'}</button></form>
  </>}
  {canVerify&&<form key="verify" className="grs-form grs-enrollment-action" aria-label="Verify student mailbox" onSubmit={e=>void perform('verify',e)}><h3>Verify mailbox ownership</h3><label>Mailbox verification code<input name="code" type="password" required inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" disabled={busy}/></label><AccountProof busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Verifying…':'Verify mailbox code'}</button></form>}
  {canReview&&<form key="review" className="grs-form grs-enrollment-action" aria-label="Submit independent eligibility review" onSubmit={e=>void perform('review',e)}><h3>Submit independent eligibility decision</h3><p>The signed receipt contains the independently determined decision; there is no editable approval, role or revision.</p><EligibilityProof busy={busy}/><AccountProof busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Submitting…':'Submit signed review'}</button></form>}
  {canActivate&&<form key="activate" className="grs-form grs-enrollment-action" aria-label="Activate approved student enrollment" onSubmit={e=>void perform('activate',e)}><h3>Activate approved enrollment</h3><p>Submit the same signed approval from the independent review and fresh account proof. The current approved revision is fixed.</p><EligibilityProof busy={busy}/><AccountProof busy={busy}/><button className="grs-primary" disabled={busy}>{busy?'Activating…':'Activate approved enrollment'}</button></form>}
  {receipt&&<div className="grs-buttons"><button type="button" className="grs-secondary" disabled={busy} onClick={()=>void perform('status')}>Refresh application status</button>{canContext&&<button type="button" className="grs-primary" disabled={busy} onClick={()=>void perform('context')}>Check current school access</button>}</div>}
  {roleContext&&<p ref={roleFocus} tabIndex={-1} role="status" className="grs-muted-box"><strong>Current verified role: Student.</strong> The server confirmed an active enrollment in the selected school and department.</p>}
 </section>;
}
function ScopeSelection({intent,sessionEpoch,transport,providedScope}){
 const [scope,setScope]=useState(providedScope||null);
 const headingId=useId();
 if(scope)return <div className="grs-enrollment-scope">
  {!providedScope&&<div className="grs-buttons"><button className="grs-secondary" type="button" onClick={()=>setScope(null)}>Change approved school or department</button></div>}
  <EnrollmentFlow key={scope.institutionId+':'+scope.departmentId+':'+sessionEpoch+':'+intent} institutionId={scope.institutionId} departmentId={scope.departmentId} institutionName={scope.institutionName} departmentName={scope.departmentName} intent={intent} transport={transport}/>
 </div>;
 return <section className="grs-canonical" aria-labelledby={headingId}><header><h2 id={headingId}>Select the approved school scope</h2><p>Enter the opaque references provided privately by the school operator. This selection does not prove enrollment or reviewer authority.</p></header><form className="grs-form" aria-label="Select approved school scope" onSubmit={e=>{e.preventDefault();const v=Object.fromEntries(new FormData(e.currentTarget));if(opaqueId(v.institutionId)&&opaqueId(v.departmentId))setScope(v);}}>
  <label>Approved school reference<input name="institutionId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false}/></label>
  <label>Approved department reference<input name="departmentId" required pattern="[a-f0-9]{24}" maxLength={24} autoComplete="off" spellCheck={false}/></label>
  <button className="grs-primary">Continue to selected scope</button>
 </form></section>;
}
// Unmounted until a reviewed private pilot shell supplies the approved
// capability, current session epoch, action intent and exact transport.
export default function CanonicalStudentEnrollment({pilotEnabled=false,intent,sessionEpoch,transport,scope}){
 if(pilotEnabled!==true||!['student','reviewer'].includes(intent)||typeof transport!=='function'||!Number.isSafeInteger(sessionEpoch)||sessionEpoch<0||scope&&(!opaqueId(scope.institutionId)||!opaqueId(scope.departmentId)))return <p role="status" className="grs-placeholder">Canonical student enrollment is unavailable in this workspace.</p>;
 return <ScopeSelection key={sessionEpoch+':'+intent+':'+(scope?.institutionId??'')+':'+(scope?.departmentId??'')} intent={intent} sessionEpoch={sessionEpoch} transport={transport} providedScope={scope}/>;
}
