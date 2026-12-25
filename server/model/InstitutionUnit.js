const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({
 institutionId:{type:oid,ref:'Collage',required:true,immutable:true},
 kind:{type:String,enum:['campus','department'],required:true,immutable:true},
 code:{type:String,required:true,immutable:true,match:/^[A-Z0-9][A-Z0-9-]{1,31}$/},
 name:{type:String,required:true,maxlength:100},
 parentCampusId:{type:oid,ref:'InstitutionUnit',default:null,immutable:true},
 active:{type:Boolean,required:true,default:true},
 revision:{type:Number,required:true,min:0,default:0},
 childFence:{type:Number,default:0,min:0}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({institutionId:1,kind:1,code:1},{unique:true});
schema.index({institutionId:1,_id:-1});
schema.index({institutionId:1,parentCampusId:1,active:1});
module.exports=mongoose.model('InstitutionUnit',schema);
