const mongoose=require('mongoose');
const {roles,states,priorities,MAX_CASE_EVENTS}=require('../workflow/policy');
const oid=mongoose.Schema.Types.ObjectId;
const {validHours}=require('../workflow/sla');
const slaHoursSchema=new mongoose.Schema(Object.fromEntries(['low','normal','high','urgent'].map(k=>[k,{type:Number,required:true,min:1,max:720,validate:Number.isSafeInteger}])),{_id:false,strict:'throw'});
const event=new mongoose.Schema({
 kind:{type:String,required:true,maxlength:40},actorId:{type:oid,required:true},
 actorRole:{type:String,enum:roles,required:true},from:{type:String,enum:states,default:undefined},
 to:{type:String,enum:states,required:true},revision:{type:Number,min:0,required:true},
 at:{type:Date,required:true},note:{type:String,maxlength:2000},assigneeId:{type:oid}
},{_id:false,strict:'throw'});
const schema=new mongoose.Schema({
 institutionId:{type:oid,ref:'Collage',required:true,immutable:true},
 studentId:{type:oid,ref:'Student',required:true,immutable:true},
 departmentId:{type:oid,ref:'InstitutionUnit',immutable:true,default:undefined},
 departmentCode:{type:String,maxlength:32,immutable:true,default:undefined},
 departmentName:{type:String,maxlength:100,immutable:true,default:undefined},
 titleSearch:{type:String,maxlength:320,immutable:true,default:undefined},
 title:{type:String,required:true,maxlength:160,immutable:true},
 description:{type:String,required:true,maxlength:5000,immutable:true},
 category:{type:String,enum:['academic','facilities','administration','technology','other'],required:true,immutable:true},
 priority:{type:String,enum:priorities,default:'normal'},
 assigneeId:{type:oid,ref:'Admin',default:null},
 state:{type:String,enum:states,default:'submitted'},
 slaPolicyVersion:{type:Number,min:0,validate:Number.isSafeInteger,immutable:true,default:undefined},
 slaHours:{type:slaHoursSchema,immutable:true,default:undefined,validate:v=>v===undefined||validHours(v.toObject())},
 slaStartedAt:{type:Date,required:true},
 dueAt:{type:Date,required:true},
 escalatedAt:{type:Date,default:null},
 feedback:{type:new mongoose.Schema({rating:{type:Number,min:1,max:5,validate:Number.isSafeInteger,required:true},note:{type:String,maxlength:2000,default:''},submittedAt:{type:Date,required:true}},{_id:false,strict:'throw'}),default:null},
 evidenceCount:{type:Number,min:0,max:5,default:0,validate:Number.isSafeInteger},
 revision:{type:Number,default:0,min:0,max:MAX_CASE_EVENTS-1,validate:Number.isSafeInteger},
 events:{type:[event],required:true,validate:x=>Array.isArray(x)&&x.length>=1&&x.length<=MAX_CASE_EVENTS}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false});
schema.index({institutionId:1,_id:-1});
schema.index({institutionId:1,studentId:1,_id:-1});
schema.index({institutionId:1,assigneeId:1,_id:-1});
schema.index({institutionId:1,state:1,_id:-1});
schema.index({institutionId:1,state:1,dueAt:1});
schema.index({institutionId:1,departmentId:1,_id:-1});
schema.index({institutionId:1,priority:1,_id:-1});
schema.index({institutionId:1,titleSearch:1,_id:-1});
// Bounded reporting windows; role scope precedes date range.
schema.index({institutionId:1,createdAt:1});
schema.index({institutionId:1,studentId:1,createdAt:1});
schema.index({institutionId:1,assigneeId:1,createdAt:1});
schema.index({institutionId:1,state:1,createdAt:1});
module.exports=mongoose.model('WorkflowCase',schema);
