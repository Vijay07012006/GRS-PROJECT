'use strict';
const mongoose=require('mongoose');
const {syntheticKey}=require('../identity/policy');
const {MAX_ATTEMPTS}=require('../identity/email-challenge');
const {reviewReasons}=require('../identity/pending-student-review-policy');
const oid=mongoose.Schema.Types.ObjectId;
const safeMs={type:Number,required:true,min:0,validate:Number.isSafeInteger};
const challenge=new mongoose.Schema({
 challengeId:{type:String,required:true,immutable:true,match:/^[a-f0-9]{48}$/},
 issuedAt:{...safeMs,immutable:true},expiresAt:{...safeMs,immutable:true},
 attempts:{...safeMs,max:MAX_ATTEMPTS},
 consumedAt:{type:Number,default:null,validate:v=>v===null||(Number.isSafeInteger(v)&&v>=0)},
 digest:{type:String,match:/^[a-f0-9]{64}$/}
},{_id:false,strict:'throw'});
const reviewSchema=new mongoose.Schema({
 reviewerId:{type:oid,required:true},
 authorityGrantId:{type:oid,required:true},
 authorityGrantVerifiedAt:{type:Date},
 reviewerMembershipId:{type:oid},
 reviewerMembershipVerifiedAt:{type:Date},
 reviewerSessionVersion:{type:Number,min:0,validate:Number.isSafeInteger},
 actorRole:{type:String,enum:['InstitutionAdmin'],required:true},
 decision:{type:String,enum:['approve','deny'],required:true},
 reason:{type:String,enum:reviewReasons,required:true},
 reviewedRevision:{...safeMs,max:Number.MAX_SAFE_INTEGER-1},
 reviewedEmailVerifiedAt:{type:Date,required:true},
 decidedAt:{type:Date,required:true}
},{_id:false,strict:'throw'});
const activationReceipt=new mongoose.Schema({
 identityId:{type:oid,required:true},
 enrollmentId:{type:oid,required:true},
 approvedRevision:{...safeMs,max:Number.MAX_SAFE_INTEGER-1},
 activatedAt:{type:Date,required:true}
},{_id:false,strict:'throw'});
// Unmounted synthetic proof, review and activation foundation. Deliberately accepts synthetic identities only.
const pending=new mongoose.Schema({
 institutionId:{type:oid,required:true,immutable:true},
 departmentId:{type:oid,required:true,immutable:true},
 email:{type:String,required:true,immutable:true,select:false,validate:syntheticKey},
 state:{type:String,enum:['prepared','awaiting_code','delivery_failed','email_verified','locked','review_approved','review_denied','enrollment_activated'],required:true},
 challenge:{type:challenge,required:true,select:false},
 revision:{...safeMs,default:0,max:Number.MAX_SAFE_INTEGER},
 emailVerifiedAt:{type:Date,default:null},
 review:{type:reviewSchema,select:false,default:undefined},
 activationReceipt:{type:activationReceipt,select:false,default:undefined}
},{strict:'throw',autoCreate:false,autoIndex:false,timestamps:true,versionKey:false});
pending.index({institutionId:1,email:1},{unique:true});
pending.index({institutionId:1,state:1,_id:1});
module.exports=mongoose.model('PendingStudentEmail',pending);
