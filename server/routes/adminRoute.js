const express = require("express");
const router = express.Router();
const { loginAdmin, changeAdminPassword, logoutAdmin } = require("../Controllers/adminController");
const requireAdmin = require("../middleware/requireAdmin");

// Administrator provisioning is deliberately unavailable over HTTP.
router.post("/login", loginAdmin);
router.post("/change-password", requireAdmin, changeAdminPassword);
router.post("/logout",requireAdmin,logoutAdmin);
module.exports = router;
