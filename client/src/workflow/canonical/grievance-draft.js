export const emptyGrievanceDraft=Object.freeze({title:'',category:'',description:''});
export function submissionRecovery(errorCode){
 if(errorCode==='INVALID_INPUT')return {blocked:false,message:'Check the grievance fields and try again. Your draft is still here.'};
 return {blocked:true,message:'Submission could not be confirmed. Your draft is retained. Refresh the current cases and check whether this grievance was already received before deciding to submit again.'};
}
