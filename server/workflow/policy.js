// Pure policy for the next, institution-scoped workflow. No legacy Admin
// account receives a new-case permission without a verified membership.
const {deadline,slaState,validDate,snapshotHours}=require('./sla');
const roles=Object.freeze(['Student','Triage','Resolver','Supervisor','InstitutionAdmin','Auditor']);
const id=value=>typeof value==='string'&&/^[a-f0-9]{24}$/.test(value);
const intake=Object.freeze(['submitted','triaged','reopened']);
const states=Object.freeze(['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','resolved','reopened','rejected']);
const priorities=Object.freeze(['low','normal','high','urgent']);
const MAX_CASE_EVENTS=500;
class PolicyError extends Error{constructor(code){super(code);this.name='PolicyError';this.code=code;}}
function assertActor(actor){
 if(!actor||!roles.includes(actor.role)||!id(actor.id)||!id(actor.institutionId)||actor.verified!==true)throw new PolicyError('FORBIDDEN');
}
function caseFilter(actor,caseId){
 assertActor(actor);
 if(caseId!==undefined&&!id(caseId))throw new PolicyError('INVALID_ID');
 const base={institutionId:actor.institutionId,...(caseId?{_id:caseId}:{})};
 switch(actor.role){
  case 'Student':return {...base,studentId:actor.id};
  case 'Triage':return {...base,state:{$in:[...intake]}};
  case 'Resolver':return {...base,assigneeId:actor.id};
  case 'Supervisor':return base;
  default:throw new PolicyError('FORBIDDEN');
 }
}
function canReadCase(actor,row){
 try{
  assertActor(actor);
  if(!row||row.institutionId!==actor.institutionId||!id(row._id))return false;
  switch(actor.role){
   case 'Student':return row.studentId===actor.id;
   case 'Triage':return intake.includes(row.state);
   case 'Resolver':return row.assigneeId===actor.id;
   case 'Supervisor':return true;
   default:return false;
  }
 }catch{return false;}
}
const transitions=Object.freeze({
 triage:{role:['Triage','Supervisor'],from:['submitted','reopened'],to:'triaged',fields:['priority']},
 assign:{role:['Triage','Supervisor'],from:['triaged'],to:'assigned',fields:['assigneeId']},
 reassign:{role:['Supervisor'],from:['assigned','in_progress','awaiting_student'],to:'assigned',fields:['assigneeId','note']},
 start:{role:['Resolver'],from:['assigned'],to:'in_progress',fields:[]},
 request_information:{role:['Resolver'],from:['in_progress'],to:'awaiting_student',fields:['note']},
 provide_information:{role:['Student'],from:['awaiting_student'],to:'in_progress',fields:['note']},
 propose_resolution:{role:['Resolver'],from:['in_progress'],to:'resolution_proposed',fields:['note']},
 approve_resolution:{role:['Supervisor'],from:['resolution_proposed'],to:'resolved',fields:['note']},
 return_for_work:{role:['Supervisor'],from:['resolution_proposed'],to:'in_progress',fields:['note']},
 reject:{role:['Supervisor'],from:['triaged','resolution_proposed'],to:'rejected',fields:['note']},
 reopen:{role:['Student'],from:['resolved','rejected'],to:'reopened',fields:['note']},
 escalate:{role:['Supervisor'],from:['submitted','triaged','assigned','in_progress','awaiting_student','resolution_proposed','reopened'],to:null,fields:['note']},
 submit_feedback:{role:['Student'],from:['resolved'],to:'resolved',fields:['rating','note']}
});
function normalizeNote(value){
 if(typeof value!=='string'||!value.trim()||value.length>2000)throw new PolicyError('INVALID_INPUT');
 return value.trim();
}
function planTransition(actor,row,action,input,target,clock=new Date()){
 if(!canReadCase(actor,row))throw new PolicyError('FORBIDDEN');
 if(typeof action!=='string'||!Object.hasOwn(transitions,action))throw new PolicyError('INVALID_ACTION');
 const rule=transitions[action];
 if(!rule.role.includes(actor.role))throw new PolicyError('FORBIDDEN');
 if(!rule.from.includes(row.state))throw new PolicyError('INVALID_TRANSITION');
 if(!Number.isSafeInteger(row.revision)||row.revision<0||row.revision>=MAX_CASE_EVENTS-1)throw new PolicyError('INVALID_REVISION');
 if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!rule.fields.includes(k))||rule.fields.some(k=>!Object.hasOwn(input,k)))throw new PolicyError('INVALID_INPUT');
 const timestamp=validDate(clock);if(!timestamp)throw new PolicyError('INVALID_INPUT');
 const to=rule.to||row.state;
 const patch={state:to};
 const event={kind:action,actorId:actor.id,actorRole:actor.role,from:row.state,to,revision:row.revision+1};
 if(action==='approve_resolution'){
  const proposal=Array.isArray(row.events)?row.events.findLast(e=>e.kind==='propose_resolution'):null;
  const proposer=proposal?.actorId?String(proposal.actorId):null;
  if(!id(proposer))throw new PolicyError('INVALID_TRANSITION');
  if(proposer===actor.id)throw new PolicyError('FORBIDDEN');
 }
 if(action==='escalate'){
  if(slaState(row,timestamp)!=='overdue')throw new PolicyError('INVALID_TRANSITION');
  patch.escalatedAt=timestamp;
 }
 if(action==='submit_feedback'){
  if(row.feedback)throw new PolicyError('CONFLICT');
  if(!Number.isSafeInteger(input.rating)||input.rating<1||input.rating>5||typeof input.note!=='string'||input.note.length>2000)throw new PolicyError('INVALID_INPUT');
  patch.feedback={rating:input.rating,note:input.note.trim(),submittedAt:timestamp};
 }
 if(rule.fields.includes('priority')){
  if(!priorities.includes(input.priority))throw new PolicyError('INVALID_INPUT');
  patch.priority=input.priority;
  const started=validDate(row.slaStartedAt);
  if(started){const old=validDate(row.dueAt),candidate=deadline(started,input.priority,snapshotHours(row));patch.dueAt=old&&old<candidate?old:candidate;}

 }
 if(rule.fields.includes('assigneeId')){
  if(!id(input.assigneeId)||!target||target.id!==input.assigneeId||target.role!=='Resolver'||target.institutionId!==actor.institutionId||target.verified!==true)throw new PolicyError('INVALID_ASSIGNEE');
  patch.assigneeId=target.id;event.assigneeId=target.id;
 }
 if(rule.fields.includes('note')&&action!=='submit_feedback')event.note=normalizeNote(input.note);
 if(action==='reopen'){
  patch.assigneeId=null;patch.feedback=null;patch.escalatedAt=null;patch.slaStartedAt=timestamp;patch.dueAt=deadline(timestamp,priorities.includes(row.priority)?row.priority:'normal',snapshotHours(row));
 }
 // Include the visibility scope, prior state and expected revision in the same
 // atomic database update; never authorize a stale read then mutate by id alone.
 const filter={...caseFilter(actor,row._id),state:row.state,revision:row.revision};
 return {filter,patch,event};
}
function auditFilter(actor,caseId){
 assertActor(actor);
 if(actor.role!=='Auditor'&&actor.role!=='Supervisor')throw new PolicyError('FORBIDDEN');
 if(caseId!==undefined&&!id(caseId))throw new PolicyError('INVALID_ID');
 return {institutionId:actor.institutionId,...(caseId?{_id:caseId}:{})};
}
const redactedEvent=event=>({kind:event.kind,actorRole:event.actorRole,from:event.from,to:event.to,revision:event.revision,at:event.at});
module.exports={roles,states,priorities,MAX_CASE_EVENTS,PolicyError,caseFilter,canReadCase,planTransition,auditFilter,redactedEvent};
