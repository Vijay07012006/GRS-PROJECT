const mongoose=require('mongoose');
const {MAX_BYTES,MAX_EVIDENCE,validFilename}=require('../workflow/evidence');
const oid=mongoose.Schema.Types.ObjectId;
const schema=new mongoose.Schema({
 institutionId:{type:oid,ref:'Collage',required:true,immutable:true},
 caseId:{type:oid,ref:'WorkflowCase',required:true,immutable:true},
 ordinal:{type:Number,min:1,max:MAX_EVIDENCE,validate:Number.isSafeInteger,required:true,immutable:true},
 uploaderId:{type:oid,required:true,immutable:true,select:false},
 filename:{type:String,required:true,immutable:true,validate:validFilename},
 byteLength:{type:Number,min:1,max:MAX_BYTES,validate:Number.isSafeInteger,required:true,immutable:true},
 sha256:{type:String,match:/^[a-f0-9]{64}$/,required:true,immutable:true,select:false},
 text:{type:String,required:true,immutable:true,select:false,validate:v=>Buffer.byteLength(v,'utf8')<=MAX_BYTES}
},{timestamps:{createdAt:true,updatedAt:false},strict:'throw',autoCreate:false,autoIndex:false});
schema.index({institutionId:1,caseId:1,ordinal:1},{unique:true});
module.exports=mongoose.model('CaseEvidence',schema);
