'use strict';
const mongoose=require('mongoose');
const {syntheticKey}=require('../identity/policy');
const {MAX_ATTEMPTS}=require('../identity/email-challenge');
const oid=mongoose.Schema.Types.ObjectId;
const safeMs={type:Number,required:true,min:0,validate:Number.isSafeInteger};
const challenge=new mongoose.Schema({
 challengeId:{type:String,required:true,immutable:true,match:/^[a-f0-9]{48}$/},
 issuedAt:{...safeMs,immutable:true},expiresAt:{...safeMs,immutable:true},
 attempts:{...safeMs,max:MAX_ATTEMPTS},
 consumedAt:{type:Number,default:null,validate:v=>v===null||(Number.isSafeInteger(v)&&v>=0)},
 digest:{type:String,match:/^[a-f0-9]{64}$/}
},{_id:false,strict:'throw'});
// Unmounted proof-only foundation. Deliberately accepts synthetic identities only.
const pending=new mongoose.Schema({
 institutionId:{type:oid,required:true,immutable:true},
 departmentId:{type:oid,required:true,immutable:true},
 email:{type:String,required:true,immutable:true,select:false,validate:syntheticKey},
 state:{type:String,enum:['prepared','awaiting_code','delivery_failed','email_verified','locked'],required:true},
 challenge:{type:challenge,required:true,select:false},
 emailVerifiedAt:{type:Date,default:null}
},{strict:'throw',autoCreate:false,autoIndex:false,timestamps:true,versionKey:false});
pending.index({institutionId:1,email:1},{unique:true});
pending.index({institutionId:1,state:1,_id:1});
module.exports=mongoose.model('PendingStudentEmail',pending);
