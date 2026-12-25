const mongoose=require('mongoose');const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({accountId:{type:oid,required:true,immutable:true},tokenHash:{type:String,required:true,immutable:true,select:false,match:/^[a-f0-9]{64}$/},issuedSessionVersion:{type:Number,required:true,min:0,immutable:true},state:{type:String,enum:['pending','consumed','revoked','expired'],required:true,default:'pending'},expiresAt:{type:Date,required:true,immutable:true},closedAt:{type:Date,default:null}},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({tokenHash:1},{unique:true});schema.index({accountId:1},{unique:true,partialFilterExpression:{state:'pending'}});schema.index({accountId:1,_id:-1});
module.exports=mongoose.model('StaffRecovery',schema);
