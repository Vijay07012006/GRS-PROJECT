const hours=Object.freeze({low:120,normal:72,high:24,urgent:8});
const validDate=value=>{if(!(value instanceof Date)&&typeof value!=='string')return null;const d=new Date(value);return Number.isFinite(d.valueOf())?d:null;};
const terminal=state=>['resolved','rejected'].includes(state);
function validHours(input){
 const keys=['low','normal','high','urgent'];return Boolean(input&&typeof input==='object'&&!Array.isArray(input)&&Object.keys(input).length===4&&keys.every(k=>Object.hasOwn(input,k)&&Number.isSafeInteger(input[k])&&input[k]>=1&&input[k]<=720)&&input.low>=input.normal&&input.normal>=input.high&&input.high>=input.urgent);
}
function snapshotHours(row){
 if(row.slaPolicyVersion===undefined&&row.slaHours===undefined)return hours;
 if(!Number.isSafeInteger(row.slaPolicyVersion)||row.slaPolicyVersion<0||!validHours(row.slaHours))throw Error('Invalid stored SLA snapshot');return row.slaHours;
}
function deadline(start,priority,policyHours=hours){
 const t=validDate(start);
 if(!t||!Object.hasOwn(hours,priority)||!validHours(policyHours))throw Error('Invalid SLA policy');
 return new Date(t.valueOf()+policyHours[priority]*60*60*1000);
}
function slaState(row,clock=new Date()){
 const due=validDate(row.dueAt),now=validDate(clock);
 if(!due||!now)return 'unknown';
 if(terminal(row.state))return 'closed';
 if(validDate(row.escalatedAt))return 'escalated';
 return now>=due?'overdue':'on_track';
}
function notificationPreview(event){
 const descriptions={
  submitted:['Triage coordinator','A new grievance is awaiting intake review.'],
  triage:['Student','Your grievance has been categorized and prioritized.'],
  assign:['Resolution officer','A grievance has been assigned for investigation.'],
  reassign:['Resolution officer','A grievance has been reassigned.'],
  request_information:['Student','More information is requested on your grievance.'],
  provide_information:['Resolution officer','Additional information is available on the case.'],
  propose_resolution:['Supervisor','A proposed resolution awaits independent review.'],
  approve_resolution:['Student','A resolution has been approved.'],
  return_for_work:['Resolution officer','The case has been returned for further work.'],
  reject:['Student','A decision has been recorded. Review the case in the portal.'],
  reopen:['Triage coordinator','A reopened grievance requires review.'],
  escalate:['Supervisor','An overdue grievance has been flagged for review.'],
  submit_feedback:['Supervisor','Case feedback is available for review.']
 };
 const entry=event&&Object.hasOwn(descriptions,event.kind)?descriptions[event.kind]:null;
 return entry?{audience:entry[0],message:entry[1],delivery:'preview_only_not_sent'}:null;
}
module.exports={hours,validHours,snapshotHours,deadline,slaState,terminal,validDate,notificationPreview};
