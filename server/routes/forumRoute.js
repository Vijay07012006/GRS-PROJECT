const {validObjectId,requirePermission,ownStudent}=require("../middleware/auth");
const express = require("express");
const router = express.Router();
const { createPost, getPosts, addReply, adminReply, deletePost } = require("../Controllers/forumController");

router.get("/posts", requirePermission("forum:read"), getPosts);                    // Dono fetch karte hain
router.post("/posts", requirePermission("forum:write-own"), ownStudent("body","studentId"), createPost);                 // student post karta hai
router.post("/posts/:id/reply", requirePermission("forum:write-own"), validObjectId("id"), ownStudent("body","studentId"), addReply);         // student reply
router.post("/posts/:id/admin-reply", requirePermission("forum:moderate"), validObjectId("id"), adminReply); // ✅ admin reply / clear
router.delete("/posts/:id", requirePermission("forum:moderate"), validObjectId("id"), deletePost);           // ✅ admin delete

module.exports = router;
