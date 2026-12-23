const {requireRole,ownStudent}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const { createPost, getPosts, addReply, adminReply, deletePost } = require("../Controllers/forumController");

router.get("/posts", requireRole("Admin","Student"), getPosts);                    // Dono fetch karte hain
router.post("/posts", requireRole("Student"), ownStudent("body","studentId"), createPost);                 // student post karta hai
router.post("/posts/:id/reply", requireRole("Student"), ownStudent("body","studentId"), addReply);         // student reply
router.post("/posts/:id/admin-reply", requireRole("Admin"), adminReply); // ✅ admin reply / clear
router.delete("/posts/:id", requireRole("Admin"), deletePost);           // ✅ admin delete

module.exports = router;
