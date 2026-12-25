const mongoose=require('mongoose');const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({subjectId:{type:oid,required:true,immutable:true},institutionId:{type:oid,default:null,immutable:true},kind:{type:String,enum:['institution_created','staff_provisioned','initial_owner_granted','student_provisioned','student_enrollment_revoked'],required:true,immutable:true},actorType:{type:String,enum:['verified_operator'],required:true,immutable:true},at:{type:Date,required:true,immutable:true}},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({kind:1,subjectId:1,institutionId:1},{unique:true});
module.exports=mongoose.model('IdentityProvisionEvent',schema);
