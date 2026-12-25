const mongoose=require('mongoose');
const {roles}=require('../workflow/policy');
const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({
 institutionId:{type:oid,ref:'Collage',required:true,immutable:true},
 adminId:{type:oid,ref:'Admin',required:true,immutable:true},
 role:{type:String,enum:roles.filter(x=>x!=='Student'),required:true},
 active:{type:Boolean,default:false},
 verifiedAt:{type:Date,default:null},
 workflowFence:{type:Number,default:0,min:0}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({institutionId:1,adminId:1},{unique:true});
schema.index({institutionId:1,role:1,active:1,adminId:1});
module.exports=mongoose.model('WorkflowMembership',schema);
