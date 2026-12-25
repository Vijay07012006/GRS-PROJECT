
const Student = require("../model/student");
const UserLog = require("../model/userLog");
const bcrypt = require("bcrypt");
const {workflowEnabled}=require("../workflow/feature");
const {setSessionCookie,clearSessionCookie}=require("../middleware/sessionCookie");
const {signSession,versionFilter}=require("../middleware/auth");
const {normalizeStaffEmail,syntheticKey,strongPassword}=require("../identity/policy");
const {studentLoginReady}=require("../identity/student-enrollment-repository");
const {requiresStudentMfa}=require('../identity/mfa-crypto');
const {createStudentMfaService}=require('../identity/student-mfa-service');
const {createStudentMfaRepository}=require('../identity/student-mfa-repository');
const StudentSecurityEvent=require("../model/StudentSecurityEvent");

// GET all students
const getStudents = async (req, res) => {
    try {
        const data = await Student.find({loginKey:{$not:{$type:'string'}}}).select('name course email mobile gender collageId sessionId createdAt').limit(500);
        res.json({ msg: "Student fetched", data });
    } catch (err) {
        res.status(500).json({ msg: "Fetch nahi hua" });
    }
};

// REGISTER
const registerStudent = async (req, res) => {
    try {
        if(process.env.PUBLIC_REGISTRATION_ENABLED!=="true")return res.status(503).json({msg:"Enrollment is disabled; contact the institution."});
        const { email, password } = req.body ?? {};
        if(typeof email!=="string"||typeof password!=="string"||!email||email.length>254||password.length<12||Buffer.byteLength(password)>72||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({msg:"Valid email and a password of at least 12 characters required"});

        if (!email || !password) {
            return res.status(400).json({ msg: "All fields required" });
        }

        const normalizedEmail=email.trim().toLowerCase();
        const exist = await Student.findOne({ email:normalizedEmail });
        if (exist) {
            return res.status(400).json({ msg: "Email already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const student = new Student({
            ...Object.fromEntries(["name","fatherName","email","gender","address","mobile","dob","sessionId","pincode","course","collageId","picture"].filter(key=>typeof req.body[key]==="string").map(key=>[key,req.body[key]])),
            email:normalizedEmail,
            password: hashedPassword,
        });

        await student.save();

        res.status(201).json({
            msg: "Student added successfully",
            studentId: student._id,
            name: student.name
        });

    } catch (err) {
        res.status(500).json({ msg: "Student not added" });
    }
};

// LOGIN
const loginStudent = async (req, res) => {
    try {
        const { email, password } = req.body ?? {};
        if(typeof email!=="string"||typeof password!=="string"||!email||email.length>254||!password||Buffer.byteLength(password)>72)return res.status(400).json({msg:"Invalid credentials"});

        let filter={$or:[{email},{mobile:email}]};
        const pilot=workflowEnabled();
        if(pilot){const key=normalizeStaffEmail(email);if(!syntheticKey(key))return res.status(401).json({msg:"Invalid credentials"});if(!await studentLoginReady())return res.status(503).json({msg:"Authentication unavailable"});filter={loginKey:key};}
        const student=await Student.findOne(filter);

        if (!student || student.disabled===true || (pilot&&(student.loginKey!==filter.loginKey||student.email!==filter.loginKey||!(student.verifiedEnrollmentAt instanceof Date)||!Number.isFinite(student.verifiedEnrollmentAt.valueOf())||student.verifiedEnrollmentAt>new Date())) || (!pilot&&(typeof student.loginKey==='string'||student.mfaEnabled===true))) {
            return res.status(401).json({ msg: "Invalid credentials" });
        }

        const isMatch = await bcrypt.compare(password, student.password);
        if (!isMatch) {
            return res.status(401).json({ msg: "Invalid credentials" });
        }

        if(typeof process.env.JWT_SECRET!=="string"||process.env.JWT_SECRET.length<32)return res.status(503).json({msg:"Authentication unavailable"});
        if(pilot&&(requiresStudentMfa()||student.mfaEnabled===true)){
            clearSessionCookie(res);
            try{return res.status(202).json(await createStudentMfaService(createStudentMfaRepository()).start(student));}
            catch{return res.status(503).json({msg:'Authentication unavailable'});}
        }
        const token=signSession(student,"Student");

        // Pilot telemetry is privacy-minimized; legacy behavior is unchanged.
        try {
            if(pilot)await StudentSecurityEvent.create({accountId:student._id,kind:'login',at:new Date()});
            else await UserLog.create({
                userId: student._id,
                userName: student.name,
                userEmail: student.email,
                action: "login",
                ipAddress: req.ip || "unknown"
            });
        } catch (logErr) {
            console.log("Audit event unavailable");
        }

        setSessionCookie(res,token,"Student");
        res.json({ 
            msg: "Login successful",
            workflowEnabled:workflowEnabled(),
            studentId: student._id,
            name: student.name,
            ...(pilot?{}:{email:student.email})
        });

    } catch (err) {
        res.status(500).json({ msg: "Server error" });
    }
};
// UPDATE PROFILE
const updateProfile = async (req, res) => {
    try {
        const { studentId, name } = req.body;
        if (!studentId || typeof name!=="string" || !name.trim() || name.length>120) {
            return res.status(400).json({ msg: "studentId aur name required hai" });
        }
        await Student.findByIdAndUpdate(studentId, { name });
        res.json({ msg: "Profile updated successfully" });
    } catch (err) {
        res.status(500).json({ msg: "Profile update nahi ho saka" });
    }
};

// CHANGE PASSWORD
const changePassword = async (req, res) => {
    try {
        const { studentId, oldPassword, newPassword } = req.body;
        if (!studentId || typeof oldPassword!=="string"||Buffer.byteLength(oldPassword)>72||typeof newPassword!=="string"||newPassword.length<12||Buffer.byteLength(newPassword)>72||(workflowEnabled()&&!strongPassword(newPassword))) {
            return res.status(400).json({ msg: "Sab fields required hain" });
        }
        const student = await Student.findById(studentId);
        if (!student) {
            return res.status(404).json({ msg: "Student nahi mila" });
        }
        const isMatch = await bcrypt.compare(oldPassword, student.password);
        if (!isMatch) {
            return res.status(400).json({ msg: "Purana password galat hai" });
        }
        const updated=await Student.findOneAndUpdate({_id:student._id,password:student.password,...versionFilter(student)},{$set:{password:await bcrypt.hash(newPassword,workflowEnabled()?12:10)},$inc:{sessionVersion:1}},{returnDocument:"after",runValidators:true});
        if(!updated)return res.status(409).json({msg:"Account changed; sign in again"});
        clearSessionCookie(res);
        res.json({ msg: "Password changed successfully" });
    } catch (err) {
        res.status(500).json({ msg: "Password change nahi ho saka" });
    }
};

// LOGOUT
const logoutStudent = async (req, res) => {
    try {
        const userId=req.auth.id;
        const student=await Student.findOneAndUpdate({_id:userId,...versionFilter({sessionVersion:req.auth.sessionVersion})},{$inc:{sessionVersion:1}},{returnDocument:"after"});
        if(!student)return res.status(404).json({msg:"Student not found"});
        const userName=student.name,userEmail=student.email;
        if (userId) {
            try {
                if(workflowEnabled())await StudentSecurityEvent.create({accountId:userId,kind:'logout',at:new Date()});
                else await UserLog.create({
                    userId,
                    userName: userName || "Student",
                    userEmail: userEmail || "",
                    action: "logout",
                    ipAddress: req.ip || "unknown"
                });
            } catch (logErr) {
                console.log("Audit event unavailable");
            }
        }
        clearSessionCookie(res);
        res.json({ msg: "Logout successful" });
    } catch (err) {
        res.status(500).json({ msg: "Logout failed" });
    }
};

module.exports = {
    getStudents,
    registerStudent,
    loginStudent,
    updateProfile,
    changePassword,
    logoutStudent
};