const express = require("express");
const router = express.Router();
const { loginAdmin, changeAdminPassword } = require("../Controllers/adminController");
const requireAdmin = require("../middleware/requireAdmin");

// Administrator provisioning is deliberately unavailable over HTTP.
router.post("/login", loginAdmin);
router.post("/change-password", requireAdmin, changeAdminPassword);
module.exports = router;
