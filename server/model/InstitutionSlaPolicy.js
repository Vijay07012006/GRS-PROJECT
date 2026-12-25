const mongoose=require('mongoose');const oid=mongoose.Schema.Types.ObjectId;const {validHours}=require('../workflow/sla');
const limits=new mongoose.Schema(Object.fromEntries(['low','normal','high','urgent'].map(k=>[k,{type:Number,required:true,min:1,max:720,validate:Number.isSafeInteger}])),{_id:false,strict:'throw'});
// An append-only policy version is itself the authoritative administrative
// audit record. No application update/delete path for prior versions exists.
const schema=new mongoose.Schema({institutionId:{type:oid,required:true,immutable:true},version:{type:Number,required:true,min:1,validate:Number.isSafeInteger,immutable:true},hours:{type:limits,required:true,immutable:true,validate:v=>validHours(v.toObject())},actorId:{type:oid,required:true,immutable:true},publishedAt:{type:Date,required:true,immutable:true}},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({institutionId:1,version:-1},{unique:true});module.exports=mongoose.model('InstitutionSlaPolicy',schema);
