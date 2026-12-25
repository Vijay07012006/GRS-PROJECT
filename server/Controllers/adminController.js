const Admin = require("../model/Admin");
const bcrypt = require("bcrypt");
const {workflowEnabled}=require("../workflow/feature");
const {setSessionCookie,clearSessionCookie}=require("../middleware/sessionCookie");
const {signSession,versionFilter}=require("../middleware/auth");
const {normalizeStaffEmail,syntheticKey}=require("../identity/policy");
const {staffLoginReady}=require("../identity/repository");
const {requiresMfa}=require("../identity/mfa-crypto");
const {createMfaService}=require("../identity/mfa-service"),{createMfaRepository}=require("../identity/mfa-repository");

// ==========================
// Login Admin
// ==========================
exports.loginAdmin = async (req, res) => {
  try {
    const { email, password } = req.body ?? {};
    if(typeof email !== "string" || typeof password !== "string" || !email || !password || email.length > 254 || Buffer.byteLength(password) > 72) return res.status(400).json({msg:"Invalid credentials"});
    if(typeof process.env.JWT_SECRET !== "string" || process.env.JWT_SECRET.length < 32) return res.status(503).json({msg:"Authentication unavailable"});

    let filter={email};
    if(workflowEnabled()){const key=normalizeStaffEmail(email);if(!syntheticKey(key))return res.status(401).json({msg:"Invalid credentials"});if(!await staffLoginReady())return res.status(503).json({msg:"Authentication unavailable"});filter={loginKey:key};}
    const admin = await Admin.findOne(filter);

    if (!admin || admin.disabled===true || (workflowEnabled()&&(admin.loginKey!==filter.loginKey||admin.email!==filter.loginKey))||(!workflowEnabled()&&(typeof admin.loginKey==='string'||admin.mfaEnabled===true))) {
      return res.status(401).json({
        msg: "Invalid credentials",
      });
    }

    const isMatch = await bcrypt.compare(password, admin.password);

    if (!isMatch) {
      return res.status(401).json({
        msg: "Invalid credentials",
      });
    }

    if(workflowEnabled()&&(requiresMfa()||admin.mfaEnabled===true)){
      clearSessionCookie(res);
      try{const challenge=await createMfaService(createMfaRepository()).start(admin);return res.status(202).json(challenge);}catch{return res.status(503).json({msg:"Authentication unavailable"});}
    }
    const token=signSession(admin,"Admin");

    setSessionCookie(res,token,"Admin");
    res.json({
      msg: "Login Successfully",
      workflowEnabled:workflowEnabled(),
      role: "Admin",
      id: admin._id,
    });

  } catch (err) {
    console.error("Admin login failed");

    res.status(500).json({
      msg: "Try again later",
    });
  }
};
// ==========================
// Change Admin Password
// ==========================
exports.changeAdminPassword = async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body ?? {};

    if (typeof oldPassword !== "string" || !oldPassword || Buffer.byteLength(oldPassword)>72 || typeof newPassword !== "string" || newPassword.length<16 || Buffer.byteLength(newPassword)>72) {
      return res.status(400).json({ msg: "Use a new password of at least 16 characters (maximum 72 bytes)." });
    }

    // ✅ .select("+password") add kiya
    const admin = await Admin.findById(req.adminId).select("+password");
    
    if (!admin) {
      return res.status(404).json({ msg: "Admin nahi mila" });
    }

    const isMatch = await bcrypt.compare(oldPassword, admin.password);
    if (!isMatch) {
      return res.status(400).json({ msg: "Old password galat hai" });
    }

    const result=await Admin.findOneAndUpdate({_id:admin._id,password:admin.password,...versionFilter(admin)},{$set:{password:await bcrypt.hash(newPassword,10)},$inc:{sessionVersion:1}},{returnDocument:"after",runValidators:true});
    if(!result)return res.status(409).json({msg:"Account changed; sign in again"});

    clearSessionCookie(res);
    res.json({ msg: "Password updated. Sign in again." });

  } catch (err) {
    console.error("Admin operation failed");
    res.status(500).json({ msg: "Server Error" });
  }
};

exports.logoutAdmin=async(req,res)=>{
 try{await Admin.updateOne({_id:req.auth.id,...versionFilter({sessionVersion:req.auth.sessionVersion})},{$inc:{sessionVersion:1}});clearSessionCookie(res);return res.json({msg:"Signed out"});}
 catch{return res.status(503).json({msg:"Sign-out could not be confirmed"});}
};
