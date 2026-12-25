const {requirePermission,ownStudent}=require("../middleware/auth");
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
router.get("/", requirePermission("student:list"), getStudents);

// REGISTER student
router.post("/register", registerStudent);

// LOGIN student
router.post("/login", loginStudent);

// ✅ NAYE ROUTES
router.put("/update-profile", requirePermission("profile:update-own"), ownStudent("body","studentId"), updateProfile);
router.post("/change-password", requirePermission("session:student"), ownStudent("body","studentId"), changePassword);
router.post("/logout", requirePermission("session:student"), ownStudent("body","userId"), logoutStudent);

module.exports = router;