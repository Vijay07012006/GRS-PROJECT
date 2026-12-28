'use strict';
// Fixed UI for the single approved membership purpose, never a public
// directory or a free-form role/recipient administration surface.
const {MEMBERSHIP_PURPOSES}=require('../notifications/canonical-brevo-live');
const STAFF=MEMBERSHIP_PURPOSES[0],STUDENT=MEMBERSHIP_PURPOSES[1];
const actions=Object.freeze({
 staffIssue:{label:'Issue staff invitation',path:'staff/issue',fields:['targetEmail','role']},
 staffStatus:{label:'Check invitation status',path:'staff/status',fields:['invitationId'],read:true},
 staffVerify:{label:'Verify invitation email',path:'staff/verify',fields:['invitationId','code']},
 staffAccept:{label:'Accept invitation',path:'staff/accept',fields:['invitationId','expectedRevision']},
 staffRevoke:{label:'Revoke unused invitation',path:'staff/revoke-invite',fields:['invitationId','expectedRevision']},
 studentBegin:{label:'Begin enrollment',path:'student/begin',fields:['departmentId']},
 studentStatus:{label:'Check enrollment status',path:'student/status',fields:['departmentId','pendingId'],read:true},
 studentVerify:{label:'Verify enrollment email',path:'student/verify',fields:['departmentId','pendingId','code']},
 studentReview:{label:'Review student eligibility',path:'student/review',fields:['departmentId','pendingId','expectedRevision','eligibility']},
 studentActivate:{label:'Activate approved enrollment',path:'student/activate',fields:['departmentId','pendingId','expectedRevision','eligibility']},
 revokeStaff:{label:'Revoke staff membership',path:'revoke',kind:'staff',fields:['relationId','expectedRevision']},
 revokeStudent:{label:'Revoke enrollment',path:'revoke',kind:'student',fields:['relationId','expectedRevision']}
});
const fields={
 targetEmail:['Approved staff email','email','name@example.org'],role:['Staff role','select',''],
 invitationId:['Invitation reference','text','24-character invitation reference'],departmentId:['Department reference','text','24-character department reference'],
 pendingId:['Enrollment reference','text','24-character enrollment reference'],relationId:['Active membership reference','text','24-character membership reference'],
 expectedRevision:['Current revision','number','0'],code:['Email verification code','text','6-digit email code'],
 eligibility:['Signed eligibility receipt','textarea','Paste the authorized records officer’s JSON receipt']
};
function membershipAssets({member,purpose}){
 if(typeof member!=='boolean'||![STAFF,STUDENT].includes(purpose))throw Error('Membership page unavailable');
 const list=purpose===STAFF?(member?['staffStatus','staffVerify','staffAccept']:['staffIssue','staffStatus','staffRevoke','revokeStaff']):(member?['studentBegin','studentStatus','studentVerify','studentActivate']:['studentStatus','studentReview','revokeStudent']);
 const config=Object.fromEntries(list.map(k=>[k,actions[k]]));
 const used=[...new Set(list.flatMap(k=>actions[k].fields))];
 const input=k=>{const [label,type,placeholder]=fields[k],id='membership-'+k;let control;
  if(type==='select')control='<select id="'+id+'"><option value="">Choose a staff role</option>'+['Triage','Resolver','Supervisor','Auditor'].map(r=>'<option>'+r+'</option>').join('')+'</select>';
  else if(type==='textarea')control='<textarea id="'+id+'" rows="4" maxlength="6000" placeholder="'+placeholder+'"></textarea>';
  else control='<input id="'+id+'" type="'+type+'" placeholder="'+placeholder+'" '+(type==='number'?'min="0" step="1"':k==='code'?'inputmode="numeric" maxlength="6" autocomplete="one-time-code"':type==='email'?'maxlength="254" autocomplete="email"':'maxlength="24"')+'>';
  return '<div data-membership-field="'+k+'" hidden><label for="'+id+'">'+label+'</label>'+control+'</div>';
 };
 const panel='<section id="membership-panel" class="card" hidden><h2>'+ (purpose===STAFF?'Staff invitations':'Student enrollment')+'</h2><p>'+ (member?'Use your verified account and the reference supplied by your institution.':'Manage the approved recipient only. A role or enrollment requires independent verification.')+'</p><form id="membership-form"><label for="membership-action">Choose an action</label><select id="membership-action">'+list.map(k=>'<option value="'+k+'">'+actions[k].label+'</option>').join('')+'</select>'+used.map(input).join('')+'<div id="membership-fresh"><label for="membership-password">Current password</label><input id="membership-password" type="password" autocomplete="current-password" maxlength="72"><label for="membership-totp">Current authenticator code</label><input id="membership-totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}"></div><button type="submit">Continue</button></form><p id="membership-result" role="status" aria-live="polite" class="ref"></p><p>Use a new authenticator code for each protected change. Check status before retrying an uncertain request.</p></section>';
 const js=String.raw`(()=>{
const config=`+JSON.stringify(config)+String.raw`,cookieName=`+JSON.stringify(member?'__Host-grs_real_member_session_csrf':'__Host-grs_real_owner_csrf')+String.raw`,by=id=>document.getElementById(id),panel=by('membership-panel'),workspace=by('workspace'),form=by('membership-form'),choice=by('membership-action'),result=by('membership-result');let pending=false,controller=null,epoch=0;
function clearSecrets(){by('membership-password').value='';by('membership-totp').value='';for(const k of ['code','eligibility']){const el=by('membership-'+k);if(el)el.value=''}}
function clearAll(){clearSecrets();for(const el of panel.querySelectorAll('[data-membership-field] input,[data-membership-field] select'))el.value='';result.textContent=''}
function sync(){const a=config[choice.value];if(!a)return;for(const wrap of panel.querySelectorAll('[data-membership-field]')){const enabled=a.fields.includes(wrap.dataset.membershipField),field=wrap.querySelector('input,select,textarea');wrap.hidden=!enabled;field.disabled=!enabled;field.required=enabled}const fresh=by('membership-fresh');fresh.hidden=!!a.read;for(const el of fresh.querySelectorAll('input')){el.disabled=!!a.read;el.required=!a.read}clearSecrets()}
function csrf(){const prefix=cookieName+'=',matches=document.cookie.split(';').map(x=>x.trim()).filter(x=>x.startsWith(prefix));if(matches.length!==1)throw Error();const value=matches[0].slice(prefix.length);if(!/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value))throw Error();return value}
function visible(){if(workspace.hidden){epoch++;controller?.abort();clearAll();panel.hidden=true}else panel.hidden=false}
const observer=new MutationObserver(visible);observer.observe(workspace,{attributes:true,attributeFilter:['hidden']});visible();sync();choice.addEventListener('change',sync);
form.addEventListener('submit',async e=>{e.preventDefault();if(pending||workspace.hidden)return;let generation=++epoch;pending=true;controller=new AbortController();const button=form.querySelector('button');button.disabled=true;try{
 const a=config[choice.value],institutionId=by('institution').textContent;if(!a||!/^[a-f0-9]{24}$/.test(institutionId))throw Error();
 const body={institutionId};for(const k of a.fields){const v=by('membership-'+k).value.trim();if(k==='expectedRevision'){if(!/^\d+$/.test(v)||!Number.isSafeInteger(Number(v)))throw Error();body[k]=Number(v)}else if(k==='eligibility'){body[k]=JSON.parse(v)}else if(k==='targetEmail'){body[k]=v.toLowerCase()}else{if(k.endsWith('Id')&&!/^[a-f0-9]{24}$/.test(v))throw Error();body[k]=v}}
 if(a.kind)body.kind=a.kind;let path='/api/pilot/memberships/'+a.path;let options={method:'GET',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'X-GRS-Pilot':'1'},signal:controller.signal};
 if(a.read){path+='/'+[institutionId,...a.fields.map(k=>body[k])].map(encodeURIComponent).join('/')}else{body.currentPassword=by('membership-password').value;body.authenticatorCode=by('membership-totp').value;options={...options,method:'POST',headers:{...options.headers,'Content-Type':'application/json','X-GRS-CSRF':csrf()},body:JSON.stringify(body)}}
 clearSecrets();result.textContent='Checking…';const r=await fetch(path,options);if(!r.ok)throw Error();const data=await r.json();if(generation!==epoch||workspace.hidden)return;
 const summary=[];for(const k of ['state','status','role','invitationId','pendingId','membershipId','enrollmentId','relationId','revision']){const v=data[k];if(typeof v==='string'||Number.isSafeInteger(v))summary.push(k+': '+v)}
 for(const [from,to] of [['invitationId','invitationId'],['pendingId','pendingId'],['membershipId','relationId'],['enrollmentId','relationId'],['revision','expectedRevision']]){const el=by('membership-'+to);if(el&&data[from]!==undefined)el.value=String(data[from])}
 result.textContent=summary.join(' · ')||'Request completed. Check your account context.';if(['accepted','enrollment_activated'].includes(data.state))result.textContent+=' Reload to see your active role.';
 }catch{if(generation===epoch&&!workspace.hidden)result.textContent='Request not confirmed. Check reference, approved account and fresh code; check status before retrying.'}finally{clearSecrets();pending=false;controller=null;button.disabled=false}});
window.addEventListener('pagehide',()=>{epoch++;controller?.abort();observer.disconnect();clearAll();panel.hidden=true});
})();`;
 const css='#membership-panel select,#membership-panel textarea{display:block;width:100%;box-sizing:border-box;font:inherit;color:inherit;background:var(--surface,#fff);border:1px solid #8798aa;padding:.75rem;border-radius:.6rem;margin:.4rem 0 1rem}#membership-panel textarea{resize:vertical;min-height:6rem}#membership-panel .ref{overflow-wrap:anywhere;white-space:normal}#membership-panel [hidden]{display:none!important}';
 return Object.freeze({panel,js,css});
}
module.exports={membershipAssets};
