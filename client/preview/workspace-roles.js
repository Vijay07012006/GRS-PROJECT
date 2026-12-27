// Role dashboard receipts are advisory UI evidence, never authorization.
import {opaqueId} from '../src/workflow/canonical/staffInvitationProtocol.js';
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const revision=v=>Number.isSafeInteger(v)&&v>=0;
const staff=['Triage','Resolver','Supervisor','Auditor'];
const refuse=()=>{throw Error('Workspace access unavailable');};
export function roleReceipt(kind,school,identity,value){
 if(!opaqueId(school)||!opaqueId(identity)||value?.institutionId!==school||value?.identityId!==identity)refuse();
 if(kind==='owner'){
  if(!exact(value,['institutionId','identityId','role','grantRevision','authorityRevision'])||value.role!=='InstitutionAdmin'||!revision(value.grantRevision)||!revision(value.authorityRevision))refuse();
 }else if(kind==='staff'){
  if(!exact(value,['institutionId','identityId','role','membershipId','revision'])||!staff.includes(value.role)||!opaqueId(value.membershipId)||!revision(value.revision))refuse();
 }else if(kind==='student'){
  if(!exact(value,['institutionId','identityId','role','departmentId','enrollmentId','revision'])||value.role!=='Student'||!opaqueId(value.departmentId)||!opaqueId(value.enrollmentId)||!revision(value.revision))refuse();
 }else refuse();
 return value.role;
}
export const roleCards=Object.freeze({
 InstitutionAdmin:Object.freeze({title:'Institution administrator',description:'Manage verified staff invitations and student eligibility. This role does not grant unrestricted access to grievance content.',actions:Object.freeze(['staff-issue','reviewer'])}),
 Triage:Object.freeze({title:'Triage coordinator',description:'Review the intake queue, classify and route eligible grievances.',actions:Object.freeze(['staff-case'])}),
 Resolver:Object.freeze({title:'Resolution officer',description:'Work on assigned cases, request information and propose a resolution.',actions:Object.freeze(['staff-case'])}),
 Supervisor:Object.freeze({title:'Supervisor',description:'Review escalations, assignments, resolution proposals and appeals within your authorized scope.',actions:Object.freeze(['staff-case'])}),
 Auditor:Object.freeze({title:'Auditor',description:'Review redacted audit evidence only. No case or membership changes.',actions:Object.freeze(['staff-case'])}),
 Student:Object.freeze({title:'Student',description:'Submit and follow your own grievances; respond to requests and reopen eligible cases.',actions:Object.freeze(['student-case'])})
});
export function workspaceActionAllowed(roles,mode){
 return Array.isArray(roles)&&roles.some(role=>Object.hasOwn(roleCards,role)&&roleCards[role].actions.includes(mode));
}
