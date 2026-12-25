const mongoose = require("mongoose");

const studentSchema = mongoose.Schema(
  {
    sessionVersion:{type:Number,default:0,min:0},
    workflowFence:{type:Number,default:0,min:0},
    disabled:{type:Boolean,default:false},
    verifiedEnrollmentAt:{type:Date,default:null},
    name: {
      type: String,
      required: true,
    },
    fatherName: {
      type: String,
      required: true,
    },
    email: {
      type: String,
      required: true,
    },
    gender: {
      type: String,
      required: true,
    },
    password: {
      type: String,
      required: true,
    },
    address: {
      type: String,
      required: true,
    },
    mobile: {
      type: String,
      required: true,
    },
    dob: {
      type: String,
      required: true,
    },
    sessionId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Session",
    },
    pincode: {
      type: String,
      required: true,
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
  },
);
module.exports = mongoose.model("Student", studentSchema);
