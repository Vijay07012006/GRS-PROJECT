const mongoose=require('mongoose');const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({accountId:{type:oid,required:true,immutable:true},kind:{type:String,enum:['login','logout'],required:true,immutable:true},at:{type:Date,required:true,immutable:true}},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({accountId:1,at:-1});module.exports=mongoose.model('StudentSecurityEvent',schema);
