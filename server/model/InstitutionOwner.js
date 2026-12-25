const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId;
// Operator-provisioned singleton. No HTTP route can create or update this grant.
const schema=new mongoose.Schema({institutionId:{type:oid,required:true,immutable:true},adminId:{type:oid,required:true,immutable:true},active:{type:Boolean,required:true,default:false},verifiedAt:{type:Date,required:true},fence:{type:Number,min:0,default:0}},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({institutionId:1},{unique:true});
module.exports=mongoose.model('InstitutionOwner',schema);
