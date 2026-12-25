import {availableActions,roleLabels} from './presentation.js';
const now='2026-12-25T08:00:00Z';
const map={triage:'triaged',assign:'assigned',reassign:'assigned',start:'in_progress',request_information:'awaiting_student',provide_information:'in_progress',propose_resolution:'resolution_proposed',approve_resolution:'resolved',return_for_work:'in_progress',reject:'rejected',reopen:'reopened',submit_feedback:'resolved',escalate:null};
const officer='demo-officer-01';
const slaHours={low:120,normal:72,high:24,urgent:8};
const deadline=(priority,start=now)=>new Date(Date.parse(start)+slaHours[priority]*3600000).toISOString();
export const demoOptions=[{id:officer,label:'Resolution officer · Demo R01'}];
const seed=(id,title,description,category,state,priority,owner,assigneeId=null)=>({id,title,description,category,state,priority,owner,assigneeId,createdAt:now,updatedAt:now,revision:0,dueAt:state==='submitted'?'2026-12-24T08:00:00Z':'2026-12-28T08:00:00Z',slaState:['resolved','rejected'].includes(state)?'closed':state==='submitted'?'overdue':'on_track',escalatedAt:null,feedback:null,events:[{kind:'fixture_created',actorRole:'Student',to:state,revision:0,at:now,note:'Fictional starting scenario.'}]});
export const makeDemoCases=()=>[
 seed('demo-case-0101','Wi-Fi connectivity in study area','The fictional campus study area has intermittent connectivity. A student asks for a status update.','technology','submitted','normal','demo-student'),
 seed('demo-case-0102','Classroom projector issue','A fictional classroom projector repeatedly loses signal.','facilities','triaged','high','other-student'),
 seed('demo-case-0103','Incorrect course schedule','A fictional portal displays a conflicting laboratory schedule.','academic','assigned','normal','demo-student',officer),
 seed('demo-case-0104','Library hours clarification','A fictional student requested clarification about weekend library availability.','administration','resolution_proposed','low','other-student',officer),
 seed('demo-case-0105','Accessibility request','A fictional student requested an accessible room. The example case is marked resolved.','facilities','resolved','normal','demo-student',officer)
];
export function visibleDemoRows(rows,role){
 if(role==='Student')return rows.filter(r=>r.owner==='demo-student');
 if(role==='Triage')return rows.filter(r=>['submitted','triaged','reopened'].includes(r.state));
 if(role==='Resolver')return rows.filter(r=>r.assigneeId===officer);
 if(role==='Supervisor')return rows;
 if(role==='Auditor')return rows.map(({id,state,revision,updatedAt})=>({id,state,revision,updatedAt}));
 return [];
}
export function demoDetail(rows,role,id){
 if(!visibleDemoRows(rows,role).some(r=>r.id===id))return null;
 const row=rows.find(x=>x.id===id);
 if(role==='Auditor')return {id:row.id,state:row.state,revision:row.revision,events:row.events.map(({kind,actorRole,from,to,revision,at})=>({kind,actorRole,from,to,revision,at}))};
 const {owner:_,...safe}=row;void _;if(!['Student','Supervisor'].includes(role))delete safe.feedback;return safe;
}
export function demoAction(rows,role,id,revision,action,input){
 const row=rows.find(r=>r.id===id);
 if(!row||!visibleDemoRows(rows,role).some(r=>r.id===id)||row.revision!==revision||!Object.hasOwn(roleLabels,role))throw Error('Select an available fictional case again.');
 const allowed=availableActions(role,row.state,row).find(x=>x.id===action);
 if(!allowed||!allowed.fields.every(k=>Object.hasOwn(input,k)))throw Error('Action not available for this role.');
 if(allowed.fields.includes('assigneeId')&&input.assigneeId!==officer)throw Error('Select the fictional officer.');
 if(allowed.fields.includes('note')&&action!=='submit_feedback'&&!input.note.trim())throw Error('Add a case note.');
 const state=map[action]||row.state;
 const patch=action==='escalate'?{escalatedAt:now,slaState:'escalated'}:action==='submit_feedback'?{feedback:{rating:input.rating,note:input.note,submittedAt:now}}:action==='reopen'?{assigneeId:null,feedback:null,escalatedAt:null,slaState:'on_track',dueAt:deadline(row.priority)}:['resolved','rejected'].includes(state)?{slaState:'closed'}:{};
 if(action==='submit_feedback'&&(!Number.isInteger(input.rating)||input.rating<1||input.rating>5))throw Error('Select a rating from 1 to 5.');
 if(action==='triage'&&Object.hasOwn(slaHours,input.priority)){const dueAt=new Date(Math.min(Date.parse(row.dueAt),Date.parse(deadline(input.priority,row.createdAt)))).toISOString();patch.dueAt=dueAt;patch.slaState=row.escalatedAt?'escalated':Date.parse(dueAt)<=Date.parse(now)?'overdue':'on_track';}
 const updated={...row,state,revision:revision+1,updatedAt:now,events:[...row.events,{kind:action,actorRole:role,from:row.state,to:state,revision:revision+1,at:now,...(input.note&&action!=='submit_feedback'?{note:input.note}:{})}],...(input.priority?{priority:input.priority}:{}),...(input.assigneeId?{assigneeId:input.assigneeId}:{}),...patch,notificationPreview:{audience:'Fictional case participant',message:'A case update would be available in the portal.',delivery:'preview_only_not_sent'}};

 return rows.map(r=>r.id===id?updated:r);
}
export function addDemoCase(rows,body){
 const number=String(rows.length+101).padStart(4,'0');return [...rows,{...seed('demo-case-'+number,body.title,body.description,body.category,'submitted','normal','demo-student'),dueAt:deadline('normal'),slaState:'on_track'}];
}
