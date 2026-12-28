// Private canonical pilot only. No default transport, authority or public mount.
import {opaqueId} from './staffInvitationProtocol.js';
const base='/api/pilot/grievances', exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const roles=['Student','Triage','Resolver','Supervisor','Auditor'];
export const categories=['academic','facilities','administration','technology','other'];
export const priorities=['low','normal','high','urgent'];
const states=['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','resolved','reopened','rejected'];
const sla=['unknown','closed','escalated','overdue','on_track'];
const rev=v=>Number.isSafeInteger(v)&&v>=0&&v<500;
const numeric=v=>Number.isSafeInteger(v)&&v>=0;
const time=v=>typeof v==='string'&&Number.isFinite(Date.parse(v));
const str=(v,n,empty=false)=>typeof v==='string'&&v.length<=n&&(empty||v.trim().length>0)&&![...v].some(c=>{const n=c.charCodeAt(0);return n<32&&![9,10,13].includes(n)||n===127;});
const err=(code='REQUEST_UNAVAILABLE')=>Object.assign(new Error('Could not confirm the request.'),{code});
const invalid=()=>{throw err('INVALID_INPUT')};const refuse=()=>{throw err()};
const rule=(roles,from,to,fields)=>({roles,from,to,fields});
const rules={
 triage:rule(['Triage','Supervisor'],['submitted','reopened'],'triaged',['priority']),assign:rule(['Triage','Supervisor'],['triaged'],'assigned',['assigneeId']),reassign:rule(['Supervisor'],['assigned','in_progress','awaiting_student'],'assigned',['assigneeId','note']),start:rule(['Resolver'],['assigned'],'in_progress',[]),request_information:rule(['Resolver'],['in_progress'],'awaiting_student',['note']),provide_information:rule(['Student'],['awaiting_student'],'in_progress',['note']),propose_resolution:rule(['Resolver'],['in_progress'],'resolution_proposed',['note']),approve_resolution:rule(['Supervisor'],['resolution_proposed'],'resolved',['note']),return_for_work:rule(['Supervisor'],['resolution_proposed'],'in_progress',['note']),reject:rule(['Supervisor'],['triaged','resolution_proposed'],'rejected',['note']),reopen:rule(['Student'],['resolved','rejected'],'reopened',['note']),escalate:rule(['Supervisor'],['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','reopened'],null,['note']),submit_feedback:rule(['Student'],['resolved'],'resolved',['rating','note'])};
const studentMessages=['request_information','provide_information','approve_resolution','reject','reopen'];
const scopeOK=s=>exact(s,['institutionId','kind'])&&opaqueId(s.institutionId)&&['student','staff'].includes(s.kind);
export const label=v=>String(v).replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
export function grievanceActions(role,entry){return entry&&rev(entry.revision)&&entry.revision<499?Object.entries(rules).filter(([name,r])=>r.roles.includes(role)&&r.from.includes(entry.state)&&(name!=='escalate'||entry.slaState==='overdue')&&(name!=='submit_feedback'||entry.feedback===null)).map(([name,r])=>({name,fields:[...r.fields]})):[];}
export function grievanceRequest(scope,operation,fields={}){
 if(!scopeOK(scope))invalid();const p=base+'/'+scope.institutionId+'/'+scope.kind+'/cases';
 if(operation==='context'&&exact(fields,[]))return {method:'GET',path:'/api/pilot/memberships/context/'+scope.institutionId+'/'+scope.kind};
 if(operation==='list'&&exact(fields,['before'])&&(fields.before===null||opaqueId(fields.before)))return {method:'GET',path:p+'?limit=25'+(fields.before?'&before='+fields.before:'')};
 if(operation==='submit'&&scope.kind==='student'&&exact(fields,['title','category','description'])&&str(fields.title,160)&&str(fields.description,5000)&&categories.includes(fields.category))return {method:'POST',path:p,body:{...fields}};
 if(['detail','audit'].includes(operation)&&exact(fields,['caseId'])&&opaqueId(fields.caseId))return {method:'GET',path:p+'/'+fields.caseId+(operation==='audit'?'/audit':'')};
 if(operation==='transition'&&exact(fields,['caseId','action','expectedRevision','input'])&&opaqueId(fields.caseId)&&rev(fields.expectedRevision)&&Object.hasOwn(rules,fields.action)){
  const {input,action}=fields,k=rules[action].fields;if(!exact(input,k)||k.includes('priority')&&!priorities.includes(input.priority)||k.includes('assigneeId')&&!opaqueId(input.assigneeId)||k.includes('note')&&!str(input.note,2000,action==='submit_feedback')||k.includes('rating')&&(!Number.isInteger(input.rating)||input.rating<1||input.rating>5))invalid();
  return {method:'POST',path:p+'/'+fields.caseId+'/transition',body:{action,expectedRevision:fields.expectedRevision,input:{...input}}};
 }
 invalid();
}
export function grievanceContext(scope,value){const student=scope.kind==='student',keys=['institutionId','identityId','role','revision',...(student?['departmentId','enrollmentId']:['membershipId'])];if(!scopeOK(scope)||!exact(value,keys)||value.institutionId!==scope.institutionId||!opaqueId(value.identityId)||!numeric(value.revision)||!keys.filter(k=>k.endsWith('Id')).every(k=>opaqueId(value[k]))||(student?value.role!=='Student':!roles.slice(1).includes(value.role)))refuse();return Object.freeze({...value});}
function eventDTO(e,role,audit=false){const initial=e?.kind==='submitted',r=rules[e?.kind];if(!e||(!initial&&!r)||!roles.includes(e.actorRole)||!states.includes(e.to)||!rev(e.revision)||!time(e.at)||(!initial&&!states.includes(e.from))||(initial&&(![undefined,null].includes(e.from)||e.revision!==0||e.actorRole!=='Student'||e.to!=='submitted'))||(!initial&&(!r.roles.includes(e.actorRole)||!r.from.includes(e.from)||e.to!==(r.to??e.from))))refuse();
 const k=['kind','actorRole','to','revision','at'];if(Object.hasOwn(e,'from'))k.push('from');
 if(Object.hasOwn(e,'note')){if(audit||role==='Student'||!str(e.note,2000))refuse();k.push('note');}
 if(Object.hasOwn(e,'studentMessage')){if(audit||role!=='Student'||!studentMessages.includes(e.kind)||!str(e.studentMessage,2000))refuse();k.push('studentMessage');}if(!exact(e,k))refuse();return Object.freeze({...e});}
function history(events,revision,role,audit=false){if(!Array.isArray(events)||events.length!==revision+1||events.some((e,i)=>e.revision!==i||(i>0&&e.from!==events[i-1].to)))refuse();return Object.freeze(events.map(e=>eventDTO(e,role,audit)));}
function caseDTO(x,context,detail){const role=context.role,k=['id','title','category','state','priority','revision','departmentId','dueAt','slaState','slaTargetHours','createdAt','updatedAt'];if(['Supervisor','Triage'].includes(role))k.push('assigneeId');if(detail){k.push('description','events');if(['Student','Supervisor'].includes(role))k.push('feedback');}
 if(!exact(x,k)||!opaqueId(x.id)||!opaqueId(x.departmentId)||role==='Student'&&x.departmentId!==context.departmentId||!str(x.title,160)||!categories.includes(x.category)||!states.includes(x.state)||!priorities.includes(x.priority)||!rev(x.revision)||!time(x.dueAt)||!time(x.createdAt)||!time(x.updatedAt)||!sla.includes(x.slaState)||!Number.isInteger(x.slaTargetHours)||x.slaTargetHours<1||x.slaTargetHours>720||k.includes('assigneeId')&&x.assigneeId!==null&&!opaqueId(x.assigneeId))refuse();
 if(!detail)return Object.freeze({...x});if(!str(x.description,5000))refuse();const events=history(x.events,x.revision,role);if(events.at(-1).to!==x.state)refuse();
 if(k.includes('feedback')&&x.feedback!==null&&(!exact(x.feedback,['rating','note','submittedAt'])||!Number.isInteger(x.feedback.rating)||x.feedback.rating<1||x.feedback.rating>5||!str(x.feedback.note,2000,true)||!time(x.feedback.submittedAt)))refuse();return Object.freeze({...x,events,...(x.feedback?{feedback:Object.freeze({...x.feedback})}:{})});}
export function grievanceReceipt(scope,context,operation,fields,value){if(operation==='context')return grievanceContext(scope,value);if(!context||context.institutionId!==scope.institutionId||!roles.includes(context.role))refuse();
 if(operation==='list'){if(context.role==='Auditor'||!exact(value,['items','nextCursor'])||!Array.isArray(value.items)||value.items.length>25||value.nextCursor!==null&&(!opaqueId(value.nextCursor)||value.items.at(-1)?.id!==value.nextCursor)||new Set(value.items.map(x=>x?.id)).size!==value.items.length)refuse();return {items:Object.freeze(value.items.map(x=>caseDTO(x,context,false))),nextCursor:value.nextCursor};}
 if(operation==='audit'){if(!['Auditor','Supervisor'].includes(context.role)||!exact(value,['id','revision','events'])||value.id!==fields.caseId||!rev(value.revision))refuse();return {id:value.id,revision:value.revision,events:history(value.events,value.revision,context.role,true)};}
 if(context.role==='Auditor')refuse();if(operation==='transition'&&exact(value,['id','state','revision'])){if(context.role!=='Triage'||value.id!==fields.caseId||value.state!=='assigned'||fields.action!=='assign'||value.revision!==fields.expectedRevision+1)refuse();return {...value};}
 const result=caseDTO(value,context,true);if(fields.caseId&&result.id!==fields.caseId||operation==='transition'&&(result.revision!==fields.expectedRevision+1||result.events.at(-1).kind!==fields.action)||operation==='submit'&&(result.revision!==0||result.state!=='submitted'))refuse();return result;}
export async function performGrievance(transport,scope,context,operation,fields,signal){if(typeof transport!=='function'||signal?.aborted)refuse();const request=grievanceRequest(scope,operation,fields);let response,value;try{response=await transport(request,{signal});value=await response.json();}catch{refuse();}if(signal?.aborted)refuse();if(response?.ok!==true)throw err(exact(value,['error'])&&['AUTH_UNAVAILABLE','REQUEST_REFUSED','THROTTLED'].includes(value.error)?value.error:'REQUEST_UNAVAILABLE');return grievanceReceipt(scope,context,operation,fields,value);}
