'use strict';
const mongoose=require('mongoose');
const {syntheticKey}=require('../identity/policy');
const counter={type:Number,required:true,default:0,min:0,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger};
// Unmounted stable identity. No school role, membership, password, MFA secret,
// passkey material or auth session resides in this account/profile record.
// Canonical verified email is unique globally and mutable only through a future
// independently reviewed, verified email-change transaction.
const schema=new mongoose.Schema({
 canonicalEmail:{type:String,required:true,select:false,validate:syntheticKey},
 emailVerifiedAt:{type:Date,required:true},
 emailRevision:counter,
 sessionVersion:counter,
 disabled:{type:Boolean,required:true,default:false},
 fence:counter
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({canonicalEmail:1},{unique:true});
module.exports=mongoose.model('CanonicalAccount',schema);
