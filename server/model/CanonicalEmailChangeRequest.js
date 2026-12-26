'use strict';
const mongoose=require('mongoose');
const {syntheticKey}=require('../identity/policy');
const {MAX_ATTEMPTS}=require('../identity/email-challenge');
const counter={type:Number,required:true,min:0,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger};
const challenge=new mongoose.Schema({
 challengeId:{type:String,required:true,immutable:true,match:/^[a-f0-9]{48}$/},
 issuedAt:{...counter,immutable:true},expiresAt:{...counter,immutable:true},attempts:{...counter,max:MAX_ATTEMPTS},
 consumedAt:{type:Number,default:null,validate:v=>v===null||(Number.isSafeInteger(v)&&v>=0)},digest:{type:String,match:/^[a-f0-9]{64}$/}
},{_id:false,strict:'throw'});
const receipt=new mongoose.Schema({
 identityId:{type:mongoose.Schema.Types.ObjectId,required:true},previousEmailRevision:counter,newEmailRevision:counter,
 previousSessionVersion:counter,newSessionVersion:counter,requestRevision:counter,changedAt:{type:Date,required:true}
},{_id:false,strict:'throw'});
const schema=new mongoose.Schema({
 identityId:{type:mongoose.Schema.Types.ObjectId,required:true,immutable:true},
 oldEmail:{type:String,required:true,immutable:true,select:false,validate:syntheticKey},
 newEmail:{type:String,required:true,immutable:true,select:false,validate:syntheticKey},
 oldEmailRevision:{...counter,immutable:true},oldSessionVersion:{...counter,immutable:true},oldEmailVerifiedAt:{type:Date,required:true,immutable:true},
 requestedAt:{type:Date,required:true,immutable:true},expiresAt:{type:Date,required:true,immutable:true},
 oldProof:{type:challenge,required:true,select:false},newProof:{type:challenge,required:true,select:false},
 oldVerifiedAt:{type:Date,default:null},newVerifiedAt:{type:Date,default:null},
 state:{type:String,required:true,enum:['prepared','awaiting_codes','verified','changed','locked','delivery_failed','revoked','expired']},
 open:{type:Boolean,required:true,default:true},revision:{...counter,default:0},consumedAt:{type:Date,default:null},closedAt:{type:Date,default:null},
 changeReceipt:{type:receipt,select:false,default:undefined}
},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false,timestamps:true});
schema.index({identityId:1},{unique:true,partialFilterExpression:{open:true}});
schema.index({identityId:1,_id:1});
module.exports=mongoose.model('CanonicalEmailChangeRequest',schema);
