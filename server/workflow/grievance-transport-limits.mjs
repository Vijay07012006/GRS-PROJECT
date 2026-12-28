// Exact grievance routes only. JSON can serialize a UTF-16 code unit as six
// ASCII bytes (e.g. an escaped surrogate). 160 title + 5000 description
// units, plus JSON syntax and category, fit within 32 KiB; 2000-note
// transitions also fit. Keep every other request route's previous cap.
export const GRIEVANCE_REQUEST_BYTES=32*1024;
// A detail/transition DTO contains at most 500 events, each with at most one
// 2000-unit visible note. Even six bytes/unit plus bounded event metadata,
// title, description and feedback fit within 7 MiB. Other responses and all
// error responses retain their smaller limits. This is a hard streaming cap,
// not a claim that arbitrarily large or unbounded data may cross the edge.
export const GRIEVANCE_DETAIL_RESPONSE_BYTES=7*1024*1024;
const ID='[a-f0-9]{24}';
const CASES='/api/pilot/grievances/'+ID+'/(?:student|staff)/cases';
const submit=new RegExp('^/api/pilot/grievances/'+ID+'/student/cases$');
const detail=new RegExp('^'+CASES+'/'+ID+'$');
const transition=new RegExp('^'+CASES+'/'+ID+'/transition$');
export const grievanceRequestLimit=(method,target)=>method==='POST'&&(submit.test(target)||transition.test(target))?GRIEVANCE_REQUEST_BYTES:null;
export const grievanceResponseLimit=(method,target)=>(method==='GET'&&detail.test(target)||method==='POST'&&transition.test(target))?GRIEVANCE_DETAIL_RESPONSE_BYTES:null;
