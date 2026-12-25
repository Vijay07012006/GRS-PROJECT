const mongoose=require('mongoose');
const schema=new mongoose.Schema({
 keyHash:{type:String,required:true,immutable:true,match:/^[a-f0-9]{64}$/},
 windowStart:{type:Date,required:true,immutable:true},
 hits:{type:Number,required:true,min:0,max:1000000,validate:Number.isSafeInteger},
 expiresAt:{type:Date,required:true,immutable:true}
},{strict:'throw',autoCreate:false,autoIndex:false,versionKey:false});
schema.index({keyHash:1,windowStart:1},{unique:true});
schema.index({expiresAt:1},{expireAfterSeconds:0});
module.exports=mongoose.model('RateLimitBucket',schema);
