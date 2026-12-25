const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({institutionId:{type:oid,required:true,immutable:true},actorId:{type:oid,required:true,immutable:true},targetAdminId:{type:oid,required:true,immutable:true},subjectId:{type:oid,required:true,immutable:true},kind:{type:String,enum:['invite_issued','invite_accepted','invite_revoked','invite_expired','membership_revoked'],required:true,immutable:true},role:{type:String,required:true,immutable:true},at:{type:Date,required:true,immutable:true}},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({institutionId:1,_id:-1});
schema.index({institutionId:1,subjectId:1,kind:1},{unique:true});
module.exports=mongoose.model('MembershipEvent',schema);
