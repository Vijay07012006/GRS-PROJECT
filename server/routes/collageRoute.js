const {catalogBody}=require("../middleware/catalogValidation");
const {validObjectId,requirePermission}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const { getAllCollages, addCollage, updateCollage, deleteCollage } = require("../Controllers/collageController");

// GET all colleges
router.get("/", getAllCollages);

// POST add college
router.post("/", requirePermission("catalog:manage"), catalogBody("college","create"), addCollage);

// PUT update college
router.put("/:id", requirePermission("catalog:manage"), validObjectId("id"), catalogBody("college","update"), updateCollage);

// DELETE college
router.delete("/:id", requirePermission("catalog:manage"), validObjectId("id"), deleteCollage);

module.exports = router;