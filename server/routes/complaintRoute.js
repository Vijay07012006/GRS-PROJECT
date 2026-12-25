const {validObjectId,requirePermission,ownStudent}=require("../middleware/auth");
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
router.get("/student/:studentId", requirePermission("complaint:read-own"), ownStudent("params","studentId"), getStudentComplaints);

// GET - All complaints (admin)
router.get("/", requirePermission("complaint:read-all"), getAllComplaints);

// POST - Add complaint
router.post("/", requirePermission("complaint:create-own"), ownStudent("body","studentId"), addComplaint);

// PATCH - Update complaint
router.patch("/:id", requirePermission("complaint:update"), validObjectId("id"), updateComplaint);

// DELETE - complaint
router.delete("/:id", requirePermission("complaint:delete"), validObjectId("id"), deleteComplaint);

module.exports = router;