import test from 'node:test';
import assert from 'node:assert/strict';
import {emptyGrievanceDraft,submissionRecovery} from '../src/workflow/canonical/grievance-draft.js';
test('invalid form input retains a correctable draft without falsely reporting a submission',()=>{
 assert.equal(submissionRecovery('INVALID_INPUT').blocked,false);
 assert.match(submissionRecovery('INVALID_INPUT').message,/draft is still here/);
 assert.deepEqual(emptyGrievanceDraft,{title:'',category:'',description:''});
});
test('unknown and denied outcomes require a queue refresh before deliberate retry',()=>{
 for(const code of [undefined,'REQUEST_UNAVAILABLE','AUTH_UNAVAILABLE','THROTTLED','REQUEST_REFUSED']){
  const result=submissionRecovery(code);assert.equal(result.blocked,true);assert.match(result.message,/Refresh the current cases/);
 }
 assert(!submissionRecovery('SECRET').message.includes('SECRET'));
});
