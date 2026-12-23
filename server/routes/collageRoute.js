const {requireRole}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const { getAllCollages, addCollage, updateCollage, deleteCollage } = require("../Controllers/collageController");

// GET all colleges
router.get("/", getAllCollages);

// POST add college
router.post("/", requireRole("Admin"), addCollage);

// PUT update college
router.put("/:id", requireRole("Admin"), updateCollage);

// DELETE college
router.delete("/:id", requireRole("Admin"), deleteCollage);

module.exports = router;