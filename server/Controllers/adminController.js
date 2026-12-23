const Admin = require("../model/Admin");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

// ==========================
// Login Admin
// ==========================
exports.loginAdmin = async (req, res) => {
  try {
    const { email, password } = req.body ?? {};
    if(typeof email !== "string" || typeof password !== "string" || !email || !password || email.length > 254 || Buffer.byteLength(password) > 72) return res.status(400).json({msg:"Invalid credentials"});
    if(typeof process.env.JWT_SECRET !== "string" || process.env.JWT_SECRET.length < 32) return res.status(503).json({msg:"Authentication unavailable"});

    const admin = await Admin.findOne({ email });

    if (!admin) {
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

    const token = jwt.sign(
      {
        id: admin._id,
        role: "Admin",
      },
      process.env.JWT_SECRET,
      {
        expiresIn: "1d", algorithm: "HS256",
      }
    );

    res.json({
      msg: "Login Successfully",
      token,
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

    admin.password = await bcrypt.hash(newPassword, 10);
    await admin.save();

    res.json({ msg: "Password successfully update ho gaya!" });

  } catch (err) {
    console.error("Admin operation failed");
    res.status(500).json({ msg: "Server Error" });
  }
};
