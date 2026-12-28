import {useEffect,useRef,useState} from 'react';
import {apiFetch} from '../lib/session';
import {authenticatePasskey,passkeyBrowserError,passkeyCapable} from '../lib/passkeys';
import './passkey-signin.css';

export default function PasskeySignIn({email,role,disabled,onBusy,onSuccess}){
 const [error,setError]=useState(''),[active,setActive]=useState(false);
 const running=useRef(null),capable=passkeyCapable();
 useEffect(()=>()=>running.current?.abort(),[]);
 const valid=typeof email==='string'&&email.trim().length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
 async function signIn(){
  if(!capable||disabled||running.current||!valid||!['Student','Admin'].includes(role))return;
  const controller=new AbortController();running.current=controller;setActive(true);onBusy?.(true);setError('');
  const account={role,email:email.trim()};
  const post=(path,body)=>apiFetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:controller.signal});
  try{
   const start=await post('/api/v2/passkeys/login/options',account);
   if(!start.ok){setError(start.status===429?'Too many attempts. Wait before trying again.':start.status===404?'Passkey sign-in is not enabled here.':'Passkey sign-in was not confirmed. Use your password and authenticator or try again.');return;}
   const options=(await start.json())?.options;
   const response=await authenticatePasskey(options,controller.signal);
   const finish=await post('/api/v2/passkeys/login/verify',{...account,response});
   const result=await finish.json().catch(()=>null);
   if(!controller.signal.aborted&&finish.ok&&result?.workflowEnabled===true&&result.role===role&&typeof (role==='Student'?result.studentId:result.id)==='string'){onSuccess?.();return;}
   if(!controller.signal.aborted)setError(finish.status===429?'Too many attempts. Wait before trying again.':'Passkey sign-in was not confirmed. Check the selected account or use your password and authenticator.');
  }catch(err){if(!controller.signal.aborted)setError(passkeyBrowserError(err));}
  finally{if(running.current===controller){running.current=null;if(!controller.signal.aborted){setActive(false);onBusy?.(false);}}}
 }
 if(!capable)return <p className="grs-passkey-signin-note">Passkeys require a supported browser and secure connection. Password and authenticator sign-in remain available.</p>;
 return <div className="grs-passkey-signin"><div className="grs-passkey-divider"><span/> <small>or continue with a passkey</small> <span/></div><button type="button" className="grs-passkey-signin-button" onClick={signIn} disabled={disabled||active||!valid}><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"><circle cx="8" cy="8" r="3"/><path d="M2.5 19v-2.5a5.5 5.5 0 0 1 9.2-4.1m3.2-.4a3.5 3.5 0 1 1 4.1 5.4L17 19v2h-2v-2h-2v-2.2l2.5-2.3"/></svg>{active?'Waiting for your passkey…':'Sign in with a passkey'}</button><p className="grs-passkey-signin-note">Enter your assigned email first, then use a passkey previously registered in Account &amp; Security.</p>{error&&<p className="auth-error" role="alert">{error}</p>}</div>;
}
