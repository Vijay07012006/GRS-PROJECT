const mongoose =require("mongoose")

const adminSchema =mongoose.Schema({
    sessionVersion:{type:Number,default:0,min:0},
    workflowFence:{type:Number,default:0,min:0},
    disabled:{type:Boolean,default:false},
    loginKey:{type:String,immutable:true,default:undefined},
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