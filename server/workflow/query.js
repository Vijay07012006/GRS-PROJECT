const {states,priorities,PolicyError}=require('./policy');
const id=v=>typeof v==='string'&&/^[a-f0-9]{24}$/.test(v);const fail=()=>{throw new PolicyError('INVALID_INPUT');};
const escape=v=>v.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
const normalizeTitle=v=>v.trim().toLowerCase();
function parseCaseQuery(query,{audit=false,directory=false}={}){
 const allowed=directory?['limit','before']:audit?['limit','before','state']:['limit','before','state','priority','department','q'];
 if(!query||typeof query!=='object'||Array.isArray(query)||Object.keys(query).some(k=>!allowed.includes(k)))fail();
 const limit=query.limit===undefined?20:typeof query.limit==='string'&&/^\d{1,2}$/.test(query.limit)?Number(query.limit):NaN;
 if(!Number.isSafeInteger(limit)||limit<1||limit>50||(query.before!==undefined&&!id(query.before)))fail();
 const filter={};
 if(query.state!==undefined){if(typeof query.state!=='string'||!states.includes(query.state))fail();filter.state=query.state;}
 if(query.priority!==undefined){if(typeof query.priority!=='string'||!priorities.includes(query.priority))fail();filter.priority=query.priority;}
 if(query.department!==undefined){if(query.department==='unlinked')filter.departmentId=null;else{if(!id(query.department))fail();filter.departmentId=query.department;}}
 if(query.q!==undefined){if(typeof query.q!=='string'||query.q.length>64||!query.q.trim()||/[\u0000-\u001f\u007f]/u.test(query.q))fail();const q=normalizeTitle(query.q);if(id(q))filter._id=q;else filter.titleSearch={$regex:'^'+escape(q)};}
 return {limit,before:query.before,filter};
}
// Never spread user-selected values over the role's authorization predicates.
// E.g. a Triage query for resolved remains empty, not expanded to resolved cases.
function intersect(scope,filter){return Object.keys(filter).length?{$and:[scope,filter]}:scope;}
module.exports={parseCaseQuery,intersect,normalizeTitle};
