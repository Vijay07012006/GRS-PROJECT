const Admin=require('../model/Admin'),Student=require('../model/student');
const StaffMfaEvent=require('../model/StaffMfaEvent'),StudentSecurityEvent=require('../model/StudentSecurityEvent');
const {managedFilter}=require('./policy');
function createAccountSecurityRepository({AdminModel=Admin,StudentModel=Student}={}){
 const model=a=>a.role==='Student'?StudentModel:AdminModel;
 const filter=a=>({_id:a.id,...managedFilter,sessionVersion:a.sessionVersion,disabled:{$ne:true},...(a.role==='Student'?{verifiedEnrollmentAt:{$type:'date',$lte:new Date()}}:{})});
 return {
  read:(a,withProof)=>model(a).findOne(filter(a)).select('_id name loginKey email disabled sessionVersion collageId verifiedEnrollmentAt mfaEnabled mfaEnabledAt accountSecurityEvents'+(withProof?' password +mfaCipher mfaLastStep':'')).lean(),
  // Existing indexes support these self-scoped queries. Only safe kinds and
  // times are selected; MFA challenges, account IDs and network data stay private.
  activity:a=>a.role==='Student'?StudentSecurityEvent.find({accountId:a.id}).select('kind at -_id').sort({at:-1}).limit(10).maxTimeMS(2500).lean():StaffMfaEvent.find({accountId:a.id,kind:'verified'}).select('at -_id').sort({_id:-1}).limit(10).maxTimeMS(2500).lean().then(rows=>rows.map(r=>({kind:'login',at:r.at}))),
  change:(a,row,password,step,at)=>model(a).findOneAndUpdate({...filter(a),loginKey:row.loginKey,email:row.email,password:row.password,mfaEnabled:true,mfaCipher:row.mfaCipher,mfaLastStep:row.mfaLastStep,...(a.role==='Student'?{collageId:row.collageId,verifiedEnrollmentAt:row.verifiedEnrollmentAt}:{})},{$set:{password,mfaLastStep:step},$inc:{sessionVersion:1,workflowFence:1},$push:{accountSecurityEvents:{$each:[{kind:'password_changed',at}],$slice:-20}}},{returnDocument:'after',runValidators:true,writeConcern:{w:'majority'},maxTimeMS:5000}).select('_id').lean()
 };
}
module.exports={createAccountSecurityRepository};
