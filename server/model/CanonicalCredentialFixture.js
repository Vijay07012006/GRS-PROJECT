'use strict';
const mongoose=require('mongoose');
const schema=new mongoose.Schema({
 identityId:{type:mongoose.Schema.Types.ObjectId,required:true,immutable:true},active:{type:Boolean,required:true,default:false},
 passwordHash:{type:String,required:true,select:false,maxlength:100},mfaCipher:{type:String,required:true,select:false,maxlength:256},
 lastStep:{type:Number,required:true,default:-1,min:-1,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger}
},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
// Generated synthetic test credential only; no login route or real provisioning.
schema.index({identityId:1},{unique:true});
module.exports=mongoose.model('CanonicalCredentialFixture',schema);
