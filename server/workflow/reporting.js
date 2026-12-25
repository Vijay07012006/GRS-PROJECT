const mongoose=require('mongoose');
const {caseFilter,auditFilter,states,PolicyError}=require('./policy');
const MAX_RECORDS=5000;
const reportDays=Object.freeze(['7','30','90']);
function reportQuery(query,clock=new Date()){
 if(!query||typeof query!=='object'||Array.isArray(query)||Object.keys(query).some(k=>k!=='days')||(query.days!==undefined&&!reportDays.includes(query.days)))throw new PolicyError('INVALID_INPUT');
 if(!(clock instanceof Date)||!Number.isFinite(clock.valueOf()))throw Error('Invalid report clock');
 const days=Number(query.days??'30');
 return {days,from:new Date(clock.valueOf()-days*86400000),asOf:clock};
}
function reportScope(actor){
 return actor.role==='Auditor'?auditFilter(actor):caseFilter(actor);
}
function reportPipeline(scope,range,redacted){
 // Mongoose aggregate does not cast identifiers. Cast only trusted, server
 // generated policy keys, and never pass the raw request query into MongoDB.
 const filter={};
 for(const key of ['institutionId','studentId','assigneeId'])if(Object.hasOwn(scope,key))filter[key]=new mongoose.Types.ObjectId(scope[key]);
 if(!filter.institutionId)throw Error('Missing report scope');
 if(scope.state)filter.state=scope.state;
 filter.createdAt={$gte:range.from,$lte:range.asOf};
 const grouping={_id:'$state',count:{$sum:1}};
 if(!redacted){
  const validDue={$eq:[{$type:'$dueAt'},'date']},active={$not:[{$in:['$state',['resolved','rejected']]}]};
  grouping.overdue={$sum:{$cond:[{$and:[active,validDue,{$ne:[{$type:'$escalatedAt'},'date']},{$lte:['$dueAt',range.asOf]}]},1,0]}};
  grouping.escalated={$sum:{$cond:[{$and:[active,validDue,{$eq:[{$type:'$escalatedAt'},'date']}]},1,0]}};
  grouping.unknown={$sum:{$cond:[{$and:[active,{$not:[validDue]}]},1,0]}};
 }
 return [{$match:filter},{$limit:MAX_RECORDS+1},{$group:grouping}];
}
function reportDTO(rows,range,redacted){
 const counts=Object.fromEntries(states.map(state=>[state,0]));let total=0,overdue=0,escalated=0,unknown=0;
 const finite=n=>Number.isSafeInteger(n)&&n>=0;
 for(const row of rows){
  // Closed DTO: no raw aggregation docs, IDs, narratives or per-person stats.
  if(!Object.hasOwn(counts,row._id)||!finite(row.count)||counts[row._id]!==0)throw Error('Invalid report aggregate');
  counts[row._id]=row.count;total+=row.count;
  if(!redacted){if(![row.overdue,row.escalated,row.unknown].every(finite)||row.overdue+row.escalated+row.unknown>row.count)throw Error('Invalid SLA aggregate');overdue+=row.overdue;escalated+=row.escalated;unknown+=row.unknown;}
 }
 if(total>MAX_RECORDS)throw new PolicyError('REPORT_TOO_LARGE');
 return {days:range.days,from:range.from,asOf:range.asOf,basis:'created_in_window_current_scope',total,states:states.map(state=>({state,count:counts[state]})),...(!redacted?{sla:{overdue,escalated,unknown}}:{})};
}
module.exports={MAX_RECORDS,reportQuery,reportScope,reportPipeline,reportDTO};
