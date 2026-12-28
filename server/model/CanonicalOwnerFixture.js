'use strict';
const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId,integer={type:Number,min:0,max:Number.MAX_SAFE_INTEGER,required:true,default:0,validate:Number.isSafeInteger};
const common={institutionId:{type:oid,required:true,immutable:true},identityId:{type:oid,required:true,immutable:true},active:{type:Boolean,required:true,default:false},verifiedAt:{type:Date,required:true},revision:integer,fence:integer};
const options={strict:'throw',autoCreate:false,autoIndex:false,versionKey:false,timestamps:true};
// Disposable fixtures only: two independent rows, not an operator/owner grant API.
const grant=new mongoose.Schema(common,options);grant.index({institutionId:1},{unique:true});
const authority=new mongoose.Schema({...common,role:{type:String,enum:['InstitutionAdmin'],required:true}},options);authority.index({institutionId:1,identityId:1},{unique:true});
module.exports={OwnerGrantFixture:mongoose.model('CanonicalOwnerGrantFixture',grant),OwnerAuthorityFixture:mongoose.model('CanonicalOwnerAuthorityFixture',authority)};
