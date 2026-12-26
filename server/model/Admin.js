const mongoose =require("mongoose")

const {passkeyFields}=require("../identity/passkey-fields");

const adminSchema =mongoose.Schema({
    ...passkeyFields(),
    // Synthetic hosted owner delivery test only; excluded from default projections.
    emailDeliveryTest:{type:new mongoose.Schema({
      institutionId:{type:mongoose.Schema.Types.ObjectId,required:true},
      sessionVersion:{type:Number,required:true,min:0},
      challengeId:{type:String,required:true,match:/^[a-f0-9]{48}$/},
      issuedAt:{type:Number,required:true},expiresAt:{type:Number,required:true},
      attempts:{type:Number,required:true,min:0,max:5},consumedAt:{type:Number,default:null},
      digest:{type:String,match:/^[a-f0-9]{64}$/},
      state:{type:String,enum:['sending','accepted','failed','verified','locked'],required:true}
    },{_id:false,strict:'throw'}),select:false,default:undefined},
    sessionVersion:{type:Number,default:0,min:0},
    workflowFence:{type:Number,default:0,min:0},
    disabled:{type:Boolean,default:false},
    loginKey:{type:String,immutable:true,default:undefined},
    mfaEnabled:{type:Boolean,default:false},
    mfaCipher:{type:String,select:false,default:undefined},
    mfaLastStep:{type:Number,min:-1,default:-1},
    mfaEnabledAt:{type:Date,default:null},
    accountSecurityEvents:{type:[new mongoose.Schema({kind:{type:String,enum:['password_changed','passkey_registered','passkey_removed','passkey_login'],required:true},at:{type:Date,required:true}},{_id:false,strict:'throw'})],default:undefined},
    email:{
        type:String,
        required:true
    },
    password:{
        type:String,
        required:true
    },
},{
    timestamps:true,autoIndex:false
});
adminSchema.index({loginKey:1},{unique:true,partialFilterExpression:{loginKey:{$type:"string"}}});
module.exports=mongoose.model("Admin",adminSchema)
