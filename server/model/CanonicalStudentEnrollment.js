'use strict';
const mongoose=require('mongoose');
const oid=mongoose.Schema.Types.ObjectId,fixedId={type:oid,required:true,immutable:true},counter={type:Number,required:true,min:0,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger};
// Separate student access relationship; never creates a staff role or auth credential.
const schema=new mongoose.Schema({
 institutionId:fixedId,departmentId:fixedId,identityId:fixedId,sourcePendingId:fixedId,
 reviewerId:fixedId,reviewAuthorityGrantId:fixedId,reviewerMembershipId:fixedId,approvedRevision:{...counter,immutable:true},
 verifiedAt:{type:Date,required:true,immutable:true},active:{type:Boolean,required:true,default:false},
 revision:{...counter,default:0},fence:{...counter,default:0},revokedAt:{type:Date,default:null}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({institutionId:1,identityId:1},{unique:true});
schema.index({sourcePendingId:1},{unique:true});
schema.index({identityId:1,active:1,institutionId:1});
schema.index({institutionId:1,departmentId:1,active:1});
module.exports=mongoose.model('CanonicalStudentEnrollment',schema);
