export const roleLabels={Student:'Student',Triage:'Triage coordinator',Resolver:'Resolution officer',Supervisor:'Supervisor',InstitutionAdmin:'Institution administrator',Auditor:'Auditor'};
export const roleDescriptions={Student:'Submit and track your own cases.',Triage:'Review intake, prioritize and assign cases.',Resolver:'Investigate your assigned cases and propose resolutions.',Supervisor:'Oversee resolution, reassignment and escalation.',InstitutionAdmin:'Manage institutional configuration; case content is not accessible.',Auditor:'Review redacted case history, with no mutation access.'};
export const states={submitted:'Submitted',triaged:'Triaged',assigned:'Assigned',in_progress:'In progress',awaiting_student:'Waiting for student',resolution_proposed:'Resolution proposed',resolved:'Resolved',reopened:'Reopened',rejected:'Rejected'};
export const categories=['academic','facilities','administration','technology','other'];
const actions=[
 ['triage','Prioritize case',['Triage','Supervisor'],['submitted','reopened'],['priority']],
 ['assign','Assign officer',['Triage','Supervisor'],['triaged'],['assigneeId']],
 ['reassign','Reassign officer',['Supervisor'],['assigned','in_progress','awaiting_student'],['assigneeId','note']],
 ['start','Start investigation',['Resolver'],['assigned'],[]],
 ['request_information','Request information',['Resolver'],['in_progress'],['note']],
 ['provide_information','Provide information',['Student'],['awaiting_student'],['note']],
 ['propose_resolution','Propose resolution',['Resolver'],['in_progress'],['note']],
 ['approve_resolution','Approve resolution',['Supervisor'],['resolution_proposed'],['note']],
 ['return_for_work','Return for work',['Supervisor'],['resolution_proposed'],['note']],
 ['reject','Reject case',['Supervisor'],['triaged','resolution_proposed'],['note']],
 ['reopen','Request reopening',['Student'],['resolved','rejected'],['note']],
 ['escalate','Escalate overdue case',['Supervisor'],['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','reopened'],['note']],
 ['submit_feedback','Submit case feedback',['Student'],['resolved'],['rating','note']]
];
export function availableActions(role,state,detail={}){return actions.filter(([action, , roles,from])=>roles.includes(role)&&from.includes(state)&&(action!=='escalate'||detail.slaState==='overdue')&&(action!=='submit_feedback'||!detail.feedback)).map(([id,label,,,fields])=>({id,label,fields}));}
export const labelState=state=>Object.hasOwn(states,state)?states[state]:'Unknown';
export function caseRef(id){return typeof id==='string'?'GRS-'+id.slice(-6).toUpperCase():'GRS';}
export const dateLabel=value=>{const date=new Date(value);return Number.isFinite(date.valueOf())?new Intl.DateTimeFormat('en-IN',{day:'2-digit',month:'short',year:'numeric'}).format(date):'Not available';};
export const dateTimeLabel=value=>{const date=new Date(value);return Number.isFinite(date.valueOf())?new Intl.DateTimeFormat('en-IN',{dateStyle:'medium',timeStyle:'short'}).format(date):'Not available';};
export function summarize(items){return {loaded:items.length,risks:items.filter(x=>['overdue','escalated'].includes(x.slaState)).length,attention:items.filter(x=>['submitted','triaged','reopened','awaiting_student'].includes(x.state)).length,active:items.filter(x=>['assigned','in_progress','resolution_proposed'].includes(x.state)).length,resolved:items.filter(x=>x.state==='resolved').length};}

export const slaLabels={on_track:'On track',overdue:'Overdue',escalated:'Escalated',closed:'Closed',unknown:'Not available'};

// A mutation receipt is not permission to keep displaying a case after scope changes.
export function canShowTransitionReceipt(role,receipt){return typeof receipt?.title==='string'&&(role!=='Triage'||['submitted','triaged','reopened'].includes(receipt.state));}

// UI summaries only describe the currently loaded authorized response page.
// Auditors never receive SLA, priority, assignee or narrative-derived metrics.
export const queueTitles={Student:'My grievances',Triage:'Intake queue',Resolver:'Assigned cases',Supervisor:'Resolution oversight',Auditor:'Redacted audit register'};
export function pageMetrics(role,items){
 const loaded=items.length,count=states=>items.filter(x=>states.includes(x.state)).length;
 const metric=(label,value,hint)=>({label,value,hint});
 const total=metric('Loaded records',loaded,'Current result page only');
 if(role==='Auditor')return [total,metric('Active records',count(['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','reopened']),'Redacted states only'),metric('Resolved',count(['resolved']),'Current result page'),metric('Rejected',count(['rejected']),'Current result page')];
 if(role==='Student')return [total,metric('Your response needed',count(['awaiting_student']),'Waiting for your information'),metric('Open cases',count(['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','reopened']),'Current result page'),metric('Resolved',count(['resolved']),'Current result page')];
 if(role==='Triage')return [total,metric('New / reopened',count(['submitted','reopened']),'Awaiting triage'),metric('Ready to assign',count(['triaged']),'Prioritized intake'),metric('Overdue / escalated',items.filter(x=>['overdue','escalated'].includes(x.slaState)).length,'SLA risk on this page')];
 if(role==='Resolver')return [total,metric('Awaiting investigation',count(['assigned']),'Assigned to you'),metric('In progress',count(['in_progress','awaiting_student']),'Investigation or waiting'),metric('Pending review',count(['resolution_proposed']),'Awaiting supervisor')];
 if(role==='Supervisor')return [total,metric('Awaiting approval',count(['resolution_proposed']),'Independent review'),metric('Overdue / escalated',items.filter(x=>['overdue','escalated'].includes(x.slaState)).length,'SLA risk on this page'),metric('Resolved',count(['resolved']),'Current result page')];
 return [];
}
