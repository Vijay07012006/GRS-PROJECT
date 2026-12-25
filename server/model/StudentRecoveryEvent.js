const mongoose=require('mongoose');const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({institutionId:{type:oid,required:true,immutable:true},accountId:{type:oid,required:true,immutable:true},requestId:{type:oid,required:true,immutable:true},kind:{type:String,enum:['issued','consumed','revoked','expired'],required:true,immutable:true},actorType:{type:String,enum:['verified_operator','token_holder'],required:true,immutable:true},at:{type:Date,required:true,immutable:true}},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({requestId:1,kind:1},{unique:true});schema.index({institutionId:1,accountId:1,_id:-1});
module.exports=mongoose.model('StudentRecoveryEvent',schema);
