
const Session = require("../model/session");

// GET all sessions
const getSessions = async (req, res) => {
    try {
        const data = await Session.find().sort({ createdAt: -1 });
        res.json({ msg: "Sessions fetched", data });
    } catch (err) {
        res.status(500).json({ msg: "Fetch failed" });
    }
};

// POST add session
const createSession = async (req, res) => {
    try {
        const data = new Session(Object.fromEntries(['name', 'description', 'isActive'].filter(key=>typeof req.body?.[key]===(key==="isActive"?"boolean":"string")).map(key=>[key,req.body[key]])));
        await data.save();
        res.json({ msg: "Session added", data });
    } catch (err) {
        res.status(500).json({ msg: "Add failed" });
    }
};

// PATCH update session
const updateSession = async (req, res) => {
    try {
        const data = await Session.findByIdAndUpdate(
            req.params.id, Object.fromEntries(['name', 'description', 'isActive'].filter(key=>typeof req.body?.[key]===(key==="isActive"?"boolean":"string")).map(key=>[key,req.body[key]])), {returnDocument:"after",runValidators:true}
        );
        if(!data)return res.status(404).json({msg:"Session not found"});
        res.json({ msg: "Session updated", data });
    } catch (err) {
        res.status(500).json({ msg: "Update failed" });
    }
};

// DELETE session
const deleteSession = async (req, res) => {
    try {
        if(!await Session.findByIdAndDelete(req.params.id))return res.status(404).json({msg:"Session not found"});
        res.json({ msg: "Session deleted" });
    } catch (err) {
        res.status(500).json({ msg: "Delete failed" });
    }
};

module.exports = {
    getSessions,
    createSession,
    updateSession,
    deleteSession
};