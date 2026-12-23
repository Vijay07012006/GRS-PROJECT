const {requireRole,ownStudent}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const {
    getStudents,
    registerStudent,
    loginStudent,
    updateProfile,      // ✅ add karo
    changePassword,      // ✅ add karo
    logoutStudent
} = require("../Controllers/studentController");

// GET all students
router.get("/", requireRole("Admin"), getStudents);

// REGISTER student
router.post("/register", registerStudent);

// LOGIN student
router.post("/login", loginStudent);

// ✅ NAYE ROUTES
router.put("/update-profile", requireRole("Student"), ownStudent("body","studentId"), updateProfile);
router.post("/change-password", requireRole("Student"), ownStudent("body","studentId"), changePassword);
router.post("/logout", requireRole("Student"), ownStudent("body","userId"), logoutStudent);

module.exports = router;