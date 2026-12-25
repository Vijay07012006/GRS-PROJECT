const mongoose =require("mongoose")

const adminSchema =mongoose.Schema({
    sessionVersion:{type:Number,default:0,min:0},
    workflowFence:{type:Number,default:0,min:0},
    disabled:{type:Boolean,default:false},
    email:{
        type:String,
        required:true
    },
    password:{
        type:String,
        required:true
    },
},{
    timestamps:true
});
module.exports=mongoose.model("Admin",adminSchema)