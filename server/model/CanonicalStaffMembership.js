'use strict';
const mongoose=require('mongoose');
const {staffRoles}=require('../institution/membership-policy');
const oid=mongoose.Schema.Types.ObjectId;
const counter={type:Number,required:true,default:0,min:0,max:Number.MAX_SAFE_INTEGER,validate:Number.isSafeInteger};
// Separate school-scoped operational relationship. A verified email is not a role;
// a source invitation and issuer grant are required provenance, not proof by themselves.
// No InstitutionAdmin, Student or owner grants in this model.
const schema=new mongoose.Schema({
 institutionId:{type:oid,required:true,immutable:true},
 identityId:{type:oid,ref:'CanonicalAccount',required:true,immutable:true},
 role:{type:String,enum:staffRoles,required:true,immutable:true},
 sourceInvitationId:{type:oid,required:true,immutable:true},
 issuerGrantId:{type:oid,required:true,immutable:true},
 issuerGrantRevision:{...counter,immutable:true,default:undefined},
 issuerMembershipId:{type:oid,required:true,immutable:true},
 issuerMembershipRevision:{...counter,immutable:true,default:undefined},
 verifiedAt:{type:Date,required:true,immutable:true},
 active:{type:Boolean,required:true,default:false},
 revision:counter,
 fence:counter,
 revokedAt:{type:Date,default:null}
},{timestamps:true,strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({institutionId:1,identityId:1},{unique:true});
schema.index({sourceInvitationId:1},{unique:true});
schema.index({identityId:1,active:1,institutionId:1});
schema.index({institutionId:1,role:1,active:1,identityId:1});
module.exports=mongoose.model('CanonicalStaffMembership',schema);
