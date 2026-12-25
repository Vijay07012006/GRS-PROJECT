const UserLog = require("../model/userLog");

// GET all logs (admin ke liye)
const getLogs = async (req, res) => {
  try {
    const logs = await UserLog.find().select("userName userEmail action createdAt").sort({ createdAt: -1 }).limit(500);
    res.json({ msg: "Logs fetched", data: logs });
  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Logs fetch nahi hue" });
  }
};

// POST - log entry 
const createLog = async (req, res) => {
  try {
    const { userId, userName, userEmail, action, ipAddress } = req.body;
    const log = new UserLog({ userId, userName, userEmail, action, ipAddress });
    await log.save();
    res.json({ msg: "Log saved" });
  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Log save nahi hua" });
  }
};

module.exports = {
    getLogs,
    createLog
};