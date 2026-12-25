const Forum = require('../model/forumModel');
const Student=require('../model/student');

// Get all posts
const getPosts = async (req, res) => {
  try {
    const posts = await Forum.find()
      .populate('postedBy', 'name')
      .sort({ createdAt: -1 });
    res.status(200).json({ success: true, data: posts });
  } catch (error) {
    res.status(500).json({ success: false, message: "Operation failed" });
  }
};

// Create post (student)
const createPost = async (req, res) => {
  try {
    const { title, content } = req.body;
    const student=await Student.findById(req.auth.id).select("name");
    if(!student)return res.status(404).json({success:false,message:"Student not found"});
    if (typeof title!=="string"||!title.trim()||title.length>160||typeof content!=="string"||content.length>5000) return res.status(400).json({ success: false, message: "Title is required" });

    const newPost = await Forum.create({
      title,
      content: content || "",
      authorName: student.name || "Student",
      postedBy: req.auth.id,
    });
    res.status(201).json({ success: true, data: newPost });
  } catch (error) {
    res.status(500).json({ success: false, message: "Operation failed" });
  }
};

// Student reply
const addReply = async (req, res) => {
  try {
    const { id } = req.params;
    const { reply } = req.body;
    const student=await Student.findById(req.auth.id).select("name");
    if(!student)return res.status(404).json({success:false,message:"Student not found"});
    if (typeof reply!=="string"||!reply.trim()||reply.length>2000) return res.status(400).json({ success: false, message: "Reply required" });

    const post = await Forum.findByIdAndUpdate(
      id,
      { $push: { replies: { authorName: student.name || "Student", reply, isAdmin: false } } },
      {returnDocument:"after",runValidators:true}
    );
    if (!post) return res.status(404).json({ success: false, message: "Post not found" });
    res.status(200).json({ success: true, data: post });
  } catch (error) {
    res.status(500).json({ success: false, message: "Operation failed" });
  }
};

// ✅ Admin reply / issue clear
const adminReply = async (req, res) => {
  try {
    const { id } = req.params;
    const { reply } = req.body;
    if (typeof reply!=="string"||!reply.trim()||reply.length>2000) return res.status(400).json({ success: false, message: "Reply required" });

    const post = await Forum.findByIdAndUpdate(
      id,
      {
        $push: {
          replies: {
            authorName: "Admin",
            reply,
            isAdmin: true
          }
        },
        status: "resolved"  // ✅ issue clear mark
      },
      {returnDocument:"after",runValidators:true}
    );
    if (!post) return res.status(404).json({ success: false, message: "Post not found" });
    res.status(200).json({ success: true, data: post });
  } catch (error) {
    res.status(500).json({ success: false, message: "Operation failed" });
  }
};

// ✅ Delete post (admin)
const deletePost = async (req, res) => {
  try {
    const post = await Forum.findByIdAndDelete(req.params.id);
    if (!post) return res.status(404).json({ success: false, message: "Post not found" });
    res.status(200).json({ success: true, message: "Post deleted" });
  } catch (error) {
    res.status(500).json({ success: false, message: "Operation failed" });
  }
};

module.exports = { createPost, getPosts, addReply, adminReply, deletePost };