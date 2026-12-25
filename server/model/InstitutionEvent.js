const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({
 institutionId:{type:oid,required:true,immutable:true},
 unitId:{type:oid,required:true,immutable:true},
 actorId:{type:oid,required:true,immutable:true},
 kind:{type:String,enum:['created','renamed','archived'],required:true,immutable:true},
 revision:{type:Number,required:true,min:0,immutable:true},
 at:{type:Date,required:true,immutable:true}
},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({institutionId:1,unitId:1,revision:1},{unique:true});
schema.index({institutionId:1,_id:-1});
module.exports=mongoose.model('InstitutionEvent',schema);
