const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId;
const {staffRoles}=require('../institution/membership-policy');
const schema=new mongoose.Schema({
 institutionId:{type:oid,required:true,immutable:true},targetAdminId:{type:oid,required:true,immutable:true},issuerAdminId:{type:oid,required:true,immutable:true},
 role:{type:String,enum:staffRoles,required:true,immutable:true},tokenHash:{type:String,required:true,immutable:true,select:false,match:/^[a-f0-9]{64}$/},
 state:{type:String,enum:['pending','accepted','revoked','expired'],required:true,default:'pending'},expiresAt:{type:Date,required:true,immutable:true},closedAt:{type:Date,default:null}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({tokenHash:1},{unique:true});
schema.index({institutionId:1,targetAdminId:1},{unique:true,partialFilterExpression:{state:'pending'}});
schema.index({institutionId:1,_id:-1});
module.exports=mongoose.model('StaffInvitation',schema);
