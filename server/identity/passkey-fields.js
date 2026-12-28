// Existing synthetic accounts can add credentials without creating collections
// or indexes. All arrays have fixed application bounds and are hidden by default.
const mongoose=require('mongoose');
const challenge=new mongoose.Schema({
 digest:{type:String,required:true,match:/^[a-f0-9]{64}$/},
 version:{type:Number,required:true,min:0},
 origin:{type:String,required:true,maxLength:255},
 expiresAt:{type:Date,required:true},
 label:{type:String,maxLength:60}
},{_id:false,strict:'throw'});
const credential=new mongoose.Schema({
 id:{type:String,required:true,maxLength:1400},
 publicKey:{type:String,required:true,maxLength:2048},
 rpID:{type:String,required:true,maxLength:253},
 counter:{type:Number,required:true,min:0,max:4294967295},
 deviceType:{type:String,enum:['singleDevice','multiDevice'],required:true},
 backedUp:{type:Boolean,required:true},
 label:{type:String,required:true,maxLength:60},
 createdAt:{type:Date,required:true},
 lastUsedAt:{type:Date,default:null}
},{_id:false,strict:'throw'});
const passkeyFields=()=>({
 passkeyHandle:{type:String,select:false,default:undefined,maxLength:43},
 passkeys:{type:[credential],select:false,default:undefined,validate:v=>v.length<=8},
 passkeyRegistration:{type:challenge,select:false,default:undefined},
 passkeyLoginChallenges:{type:[challenge],select:false,default:undefined,validate:v=>v.length<=5}
});
module.exports={passkeyFields};
