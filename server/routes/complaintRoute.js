const {requireRole,ownStudent}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const {
    getStudentComplaints,
    getAllComplaints,
    addComplaint,
    updateComplaint,
    deleteComplaint
} = require("../Controllers/complaintController");

// GET - Student complaints
router.get("/student/:studentId", requireRole("Student"), ownStudent("params","studentId"), getStudentComplaints);

// GET - All complaints (admin)
router.get("/", requireRole("Admin"), getAllComplaints);

// POST - Add complaint
router.post("/", requireRole("Student"), ownStudent("body","studentId"), addComplaint);

// PATCH - Update complaint
router.patch("/:id", requireRole("Admin"), updateComplaint);

// DELETE - complaint
router.delete("/:id", requireRole("Admin"), deleteComplaint);

module.exports = router;