import {pageMetrics,states as stateLabels} from '../presentation.js';
import {priorities} from './grievanceProtocol.js';
const allowedRoles=['Student','Triage','Resolver','Supervisor'];
export const queueDefaults=Object.freeze({search:'',state:'all',priority:'all',order:'server'});
export const queueStates=Object.freeze(Object.keys(stateLabels));
const orderPriority={urgent:0,high:1,normal:2,low:3};
export function queueView(role,items,filters=queueDefaults){
 if(!allowedRoles.includes(role)||!Array.isArray(items)||items.length>25||typeof filters?.search!=='string'||filters.search.length>120||!['all',...queueStates].includes(filters.state)||!['all',...priorities].includes(filters.priority)||!['server','deadline','priority'].includes(filters.order))throw Error('Queue unavailable');
 const q=filters.search.trim().toLowerCase(),filtered=Boolean(q||filters.state!=='all'||filters.priority!=='all');
 const visible=items.filter(item=>(!q||item.title.toLowerCase().includes(q))&&(filters.state==='all'||item.state===filters.state)&&(filters.priority==='all'||item.priority===filters.priority));
 if(filters.order==='deadline')visible.sort((a,b)=>Date.parse(a.dueAt)-Date.parse(b.dueAt));
 if(filters.order==='priority')visible.sort((a,b)=>orderPriority[a.priority]-orderPriority[b.priority]);
 return {visible,filtered,metrics:pageMetrics(role,items)};
}
export function moveQueuePage(history,action,before){
 if(!Array.isArray(history)||history[0]!==null||!['reset','next','previous'].includes(action))throw Error('Queue unavailable');
 if(action==='reset')return [null];
 if(action==='next'){if(typeof before!=='string'||!/^[a-f0-9]{24}$/.test(before)||history.includes(before))throw Error('Queue unavailable');return [...history,before];}
 if(history.length<2||before!==history.at(-2))throw Error('Queue unavailable');
 return history.slice(0,-1);
}
