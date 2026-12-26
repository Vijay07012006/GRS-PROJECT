'use strict';
const mongoose=require('mongoose');
const {syntheticKey}=require('../identity/policy');
const {staffRoles}=require('../institution/membership-policy');
const {MAX_ATTEMPTS}=require('../identity/email-challenge');
const oid=mongoose.Schema.Types.ObjectId,counter={type:Number,required:true,min:0,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger};
const fixedId={type:oid,required:true,immutable:true};
const challenge=new mongoose.Schema({challengeId:{type:String,required:true,immutable:true,match:/^[a-f0-9]{48}$/},issuedAt:{...counter,immutable:true},expiresAt:{...counter,immutable:true},attempts:{...counter,max:MAX_ATTEMPTS},consumedAt:{type:Number,default:null,validate:v=>v===null||(Number.isSafeInteger(v)&&v>=0)},digest:{type:String,match:/^[a-f0-9]{64}$/}},{_id:false,strict:'throw'});
const receipt=new mongoose.Schema({membershipId:{type:oid,required:true},identityId:{type:oid,required:true},acceptedAt:{type:Date,required:true},acceptedRevision:counter},{_id:false,strict:'throw'});
const schema=new mongoose.Schema({
 institutionId:fixedId,targetIdentityId:fixedId,targetEmail:{type:String,required:true,immutable:true,select:false,validate:syntheticKey},
 role:{type:String,required:true,immutable:true,enum:staffRoles},issuerIdentityId:fixedId,issuerGrantId:fixedId,issuerGrantRevision:{...counter,immutable:true},
 issuerMembershipId:fixedId,issuerMembershipRevision:{...counter,immutable:true},
 issuedAt:{type:Date,required:true,immutable:true},expiresAt:{type:Date,required:true,immutable:true},
 state:{type:String,required:true,enum:['prepared','awaiting_code','delivery_failed','locked','email_verified','accepted','revoked']},
 open:{type:Boolean,required:true,default:true},revision:{...counter,default:0},challenge:{type:challenge,required:true,select:false},
 emailVerifiedAt:{type:Date,default:null},emailProofChallengeId:{type:String,match:/^[a-f0-9]{48}$/,select:false},emailProofPurpose:{type:String,enum:['staff-invite-email-verification'],select:false},
 emailProofConsumedAt:{type:Date,default:null},verifiedIdentityId:{type:oid,select:false},verifiedEmailRevision:{type:Number,min:0,validate:Number.isSafeInteger,select:false},verifiedSessionVersion:{type:Number,min:0,validate:Number.isSafeInteger,select:false},
 consumedAt:{type:Date,default:null},closedAt:{type:Date,default:null},acceptanceReceipt:{type:receipt,select:false,default:undefined}
},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false,timestamps:true});
schema.index({institutionId:1,targetEmail:1},{unique:true,partialFilterExpression:{open:true}});
schema.index({institutionId:1,_id:1});
schema.index({targetIdentityId:1,open:1});
module.exports=mongoose.model('CanonicalStaffInvitation',schema);
