const mongoose = require("mongoose");

const studentSchema = mongoose.Schema(
  {
    sessionVersion:{type:Number,default:0,min:0},
    workflowFence:{type:Number,default:0,min:0},
    disabled:{type:Boolean,default:false},
    mfaEnabled:{type:Boolean,default:false},
    mfaCipher:{type:String,select:false,default:undefined},
    mfaLastStep:{type:Number,min:-1,default:-1,validate:Number.isSafeInteger},
    mfaEnabledAt:{type:Date,default:null},
    verifiedEnrollmentAt:{type:Date,default:null},
    loginKey:{type:String,immutable:true,default:undefined},
    departmentId:{type:mongoose.Schema.Types.ObjectId,ref:"InstitutionUnit",immutable:true,default:undefined},
    name: {
      type: String,
      required: true,
    },
    fatherName: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    email: {
      type: String,
      required: true,
    },
    gender: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    password: {
      type: String,
      required: true,
    },
    address: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    mobile: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    dob: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    sessionId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Session",
    },
    pincode: {
      type: String,
      required: function(){return typeof this.loginKey!=="string";},
    },
    course: {
      type: String,
      default: "N/A",
    },
    collageId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Collage",
    },
    picture: {
      type: String,
    },
  },
  {
    timestamps: true,
    autoIndex:false,
  },
);
studentSchema.index({loginKey:1},{unique:true,partialFilterExpression:{loginKey:{$type:"string"}}});
studentSchema.index({collageId:1,departmentId:1,disabled:1});
module.exports = mongoose.model("Student", studentSchema);
