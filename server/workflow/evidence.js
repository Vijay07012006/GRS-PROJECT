const {createHash}=require('node:crypto');
const {PolicyError,canReadCase,MAX_CASE_EVENTS}=require('./policy');
const MAX_EVIDENCE=5,MAX_BYTES=16384;
const active=['submitted','triaged','assigned','in_progress','awaiting_student','reopened'];
const fail=code=>{throw new PolicyError(code);};
const validFilename=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,71}\.txt$(?![\s\S])/.test(v)&&!v.includes('..')&&!/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\./i.test(v);
function validateEvidence(body){
 if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).length!==3||!['expectedRevision','filename','text'].every(k=>Object.hasOwn(body,k))||!Number.isSafeInteger(body.expectedRevision)||body.expectedRevision<0||!validFilename(body.filename))fail('INVALID_INPUT');
 const value=body.text;
 if(typeof value!=='string'||!value.trim()||!value.isWellFormed()||/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\uFFFD]/u.test(value)||/\b(?:https?|ftp|file|data):/i.test(value))fail('INVALID_INPUT');
 const byteLength=Buffer.byteLength(value,'utf8');if(byteLength>MAX_BYTES)fail('INVALID_INPUT');
 return {expectedRevision:body.expectedRevision,filename:body.filename,text:value,byteLength,sha256:createHash('sha256').update(value,'utf8').digest('hex')};
}
function evidenceCount(row){
 const count=row.evidenceCount===undefined?0:row.evidenceCount;
 if(!Number.isSafeInteger(count)||count<0||count>MAX_EVIDENCE)throw Error('Invalid evidence count');
 return count;
}
function planEvidence(actor,row,payload){
 if(!canReadCase(actor,row)||!['Student','Resolver'].includes(actor.role))fail('FORBIDDEN');
 if(!active.includes(row.state)||(actor.role==='Resolver'&&!['assigned','in_progress','awaiting_student'].includes(row.state)))fail('INVALID_TRANSITION');
 if(row.revision!==payload.expectedRevision)fail('CONFLICT');
 if(!Array.isArray(row.events)||row.events.length!==row.revision+1||!Number.isSafeInteger(row.revision)||row.revision<0||row.revision>=MAX_CASE_EVENTS-1)fail('INVALID_REVISION');
 const count=evidenceCount(row);if(count>=MAX_EVIDENCE)fail('EVIDENCE_LIMIT');
 return {count,event:{kind:'evidence_added',actorId:actor.id,actorRole:actor.role,from:row.state,to:row.state,revision:row.revision+1},data:{institutionId:actor.institutionId,caseId:row._id,ordinal:count+1,uploaderId:actor.id,filename:payload.filename,byteLength:payload.byteLength,sha256:payload.sha256,text:payload.text}};
}
const metadata=row=>({id:String(row._id),ordinal:row.ordinal,filename:row.filename,byteLength:row.byteLength,createdAt:row.createdAt});
function verifyDownload(row){
 if(!validFilename(row.filename)||typeof row.text!=='string'||Buffer.byteLength(row.text)!==row.byteLength||createHash('sha256').update(row.text,'utf8').digest('hex')!==row.sha256)throw Error('Invalid evidence integrity');
 return {filename:row.filename,text:row.text};
}
module.exports={MAX_EVIDENCE,MAX_BYTES,validFilename,validateEvidence,evidenceCount,planEvidence,metadata,verifyDownload};
